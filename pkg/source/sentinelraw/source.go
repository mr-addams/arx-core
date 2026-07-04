// ========================== Module pkg/source/sentinelraw ================================
//
//	SentinelRawSource — receiving-side counterpart of arxsentinel's raw-forward
//	pipeline (Flow 004 transport, see arxsentinel RawLineFormatter). It reads
//	bare JSON-encoded *parser.LogEntry bytes from an NCS queue (same ncs://<name>
//	addressing as pkg/source/sentinel), decodes them into a core-owned
//	*parser.LogEntry, and emits a *plugin.Event via parser.WrapLogEntry for
//	the downstream pipeline.
//
//	Wire format: json.Marshal(*parser.LogEntry) — a bare struct dump with no
//	envelope wrapper. The transport Envelope (Source/SourceType/Stream/
//	Timestamp) is reconstructed at the receiving source from queue identity
//	and observation time. See DECISIONS.md D3/D4 for the envelope ownership
//	rule and the rationale for keeping the wire format bare.
//
//	Architectural role vs. pkg/source/sentinel:
//	  pkg/source/sentinel/    — INPUT : NCS → pipeline (opaque ThreatEvent, product-owned)
//	  pkg/source/sentinelraw/ — INPUT : NCS → pipeline (decoded *LogEntry, core-owned)
//
//	The two sources are deliberately separate packages (DECISIONS.md D1): they
//	have different payload contracts (opaque vs. core-decoded) and conflating
//	them in one struct would require a runtime type switch and re-introduce
//	the core/product ambiguity that Gate B (Flow 083) closed.
//
//	WHAT IS HERE:
//	  - SentinelRawSource struct — Pop-Loop from NCS → *parser.LogEntry → *plugin.Event
//	  - New() / NewWithQueue() — constructors (test-injectable)
//	  - Run() — main loop: q.Pop(ctx) → JSON decode → WrapLogEntry → non-blocking send
//	  - Name(), Close(), Stats() — Source interface
//
//	WHAT IS NOT HERE:
//	  - Manifest() — defined in manifest.go
//	  - init()/registration — defined in register.go
//	  - NCS lifecycle (executor.AttachWriter/DetachReader)
//	  - Product-side schema for ThreatEvent (lives in cmd/arxsentinel/internal/threat/)
//
//	CONFIGURATION:
//	  cfg.Addr has the form "ncs://<queue-name>" — the name of a queue already
//	  registered in NCS by a writer (the producing pipeline's sink). Empty or
//	  invalid address → error from New().
//
//	Boundary invariant: pkg/source/sentinelraw does NOT import any product
//	package (cmd/arxsentinel/...). Its decode target is *parser.LogEntry, a
//	core type (pkg/parser/types.go, stdlib-only). This matches the rule that
//	ThreatEvent-related decoding happens in the product, not in core — but
//	here, because LogEntry is core-owned, decoding it inside core is the
//	symmetric counterpart of json.Marshal(*LogEntry) on the producer side
//	(DECISIONS.md D2).
package sentinelraw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mr-addams/arx-core/pkg/executor/queue"
	"github.com/mr-addams/arx-core/pkg/ncs"
	"github.com/mr-addams/arx-core/pkg/parser"
	"github.com/mr-addams/arx-core/pkg/plugin"
)

// addrScheme — prefix that identifies an NCS address inside cfg.Addr.
const addrScheme = "ncs://"

// SentinelRawSource reads JSON-encoded *parser.LogEntry bytes from an NCS
// queue and delivers them as *plugin.Event down the pipeline.
//
// Lifecycle:
//  1. main.go (or the pipeline builder) calls executor.AttachWriter(name, ...)
//     on the producer side — the sink registers the queue in NCS BEFORE this
//     source starts.
//  2. New() / NewWithQueue() calls executor.AttachReader(name) to obtain a
//     queue.Queue for reading.
//  3. Run() loops on Pop(ctx) until ctx is cancelled or the queue is closed.
//  4. Close() is a no-op: queue lifecycle is owned by the writer side.
type SentinelRawSource struct {
	name  string
	q     queue.Queue
	logFn func(tag, msg, level string)

	linesRead   atomic.Int64
	parseErrors atomic.Int64
	dropped     atomic.Int64
}

// New creates a SentinelRawSource and attaches it to the NCS as a reader.
// addr has the form "ncs://<queue-name>" and must match the name used by
// executor.AttachWriter on the producing side. logFn may be nil.
func New(addr string, logFn func(tag, msg, level string)) (*SentinelRawSource, error) {
	name, err := parseAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("sentinel-raw source: %w", err)
	}
	q, err := ncs.AttachReader(name)
	if err != nil {
		return nil, fmt.Errorf("sentinel-raw source %q: %w", name, err)
	}
	return newWithQueue(name, q, logFn), nil
}

// NewWithQueue is a constructor that takes an explicit queue.Queue injection.
// Used by unit tests so they can drive the Pop loop without touching the
// global NCS singleton.
func NewWithQueue(name string, q queue.Queue, logFn func(tag, msg, level string)) *SentinelRawSource {
	return newWithQueue(name, q, logFn)
}

// newWithQueue is the private constructor shared by New and NewWithQueue.
func newWithQueue(name string, q queue.Queue, logFn func(tag, msg, level string)) *SentinelRawSource {
	return &SentinelRawSource{
		name:  name,
		q:     q,
		logFn: logFn,
	}
}

// parseAddr extracts the queue name from an ncs://<name> address. Returns an
// error on missing scheme, empty name, or empty address. Kept unexported
// because it is an internal contract of this package — sibling
// pkg/source/sentinel has its own identical helper (per DECISIONS.md D1, the
// packages are deliberately separate rather than sharing a helper).
func parseAddr(addr string) (name string, err error) {
	if !strings.HasPrefix(addr, addrScheme) {
		return "", fmt.Errorf("invalid sentinel-raw address %q: expected %q scheme", addr, addrScheme)
	}
	name = strings.TrimPrefix(addr, addrScheme)
	if name == "" {
		return "", fmt.Errorf("invalid sentinel-raw address %q: queue name is empty", addr)
	}
	return name, nil
}

// Name returns the plugin's identity, scoped by the queue it reads from.
// Format: "sentinel-raw:<queue-name>". Mirrors pkg/source/sentinel.Name.
func (s *SentinelRawSource) Name() string { return "sentinel-raw:" + s.name }

// Close is a no-op: the queue's lifecycle is owned by the writer side, same
// contract as pkg/source/sentinel.Close. Idempotent and panic-free.
func (s *SentinelRawSource) Close() error { return nil }

// Stats returns a snapshot of the source's atomic counters. Read-only, safe
// to call concurrently with Run.
func (s *SentinelRawSource) Stats() plugin.SourceStats {
	return plugin.SourceStats{
		LinesRead:   s.linesRead.Load(),
		ParseErrors: s.parseErrors.Load(),
		Dropped:     s.dropped.Load(),
	}
}

// Run spins the Pop loop until the context is cancelled or the queue is
// closed.
//
// Behaviour:
//   - On each iteration we call q.Pop(ctx). If ctx is cancelled — exit with nil.
//   - If the queue is closed (ErrQueueClosed) — exit with nil.
//   - Other Pop errors are logged (if logFn is set) and the loop continues
//     after a short backoff, matching pkg/source/sentinel.Run.
//   - The popped JSON bytes are decoded into a *parser.LogEntry. The
//     decoder is json.Unmarshal, which doubles as the validity check — see
//     the decode-step comment below for why we intentionally deviate from
//     the sibling's `json.Valid`-then-pass-as-RawMessage pattern.
//   - A successfully decoded entry is wrapped via parser.WrapLogEntry into a
//     *plugin.Event with the transport Envelope filled in. Envelope.Level is
//     left empty — the downstream scoring step assigns it (DECISIONS.md D3,
//     envelope ownership rule).
//   - If `out` is full, the event is dropped and Dropped is incremented
//     (identical to pkg/source/sentinel).
func (s *SentinelRawSource) Run(ctx context.Context, out chan<- *plugin.Event) error {
	for {
		payload, err := s.q.Pop(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			if errors.Is(err, queue.ErrQueueClosed) {
				return nil
			}
			if s.logFn != nil {
				s.logFn("SENTINEL-RAW", fmt.Sprintf("queue.Pop error: %v", err), "error")
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}

		s.linesRead.Add(1)

		// Decode step: json.Unmarshal into a *parser.LogEntry is the single
		// validation + decode pass. This is an intentional deviation from
		// pkg/source/sentinel, which uses json.Valid + json.RawMessage because
		// it keeps the payload opaque (Gate B / RESOLVED-D). Here we DO decode
		// (DECISIONS.md D2), so calling json.Valid first would be redundant
		// work — Unmarshal already returns a precise decode error on the
		// first byte that fails to parse. The wire format is bare
		// json.Marshal(*parser.LogEntry) (DECISIONS.md D4), so the decoder
		// shape matches the producer shape symmetrically.
		var le parser.LogEntry
		if err := json.Unmarshal(payload, &le); err != nil {
			s.parseErrors.Add(1)
			if s.logFn != nil {
				s.logFn("SENTINEL-RAW",
					fmt.Sprintf("invalid JSON payload (%d bytes): %v", len(payload), err),
					"debug")
			}
			continue
		}

		// Wrap step: build the transport Envelope and route through
		// parser.WrapLogEntry, the single sanctioned LogEntry↔Event
		// conversion point (event_bridge.go). Level is left empty per the
		// envelope ownership rule; Stream is filled later by the engine from
		// EventContext; Source/SourceType identify this source.
		env := plugin.Envelope{
			Timestamp:  time.Now().UTC(),
			Source:     "sentinel-raw:" + s.name,
			SourceType: "sentinel-raw",
			Level:      "", // downstream scoring fills later
		}
		ev := parser.WrapLogEntry(&le, env)

		// Emit step: non-blocking send. Identical to the sibling — a full
		// downstream channel means we drop the event and increment Dropped
		// rather than back-pressuring the NCS queue (which would amplify
		// back-pressure across the whole raw-forward pipeline).
		select {
		case out <- ev:
		default:
			s.dropped.Add(1)
		}
	}
}
