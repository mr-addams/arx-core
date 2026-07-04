// ========================== Module pkg/source/sentinel ==================================
//
//	SentinelSource — обратное направление по отношению к pkg/sink/sentinel/:
//	читает ThreatEvent (JSON-encoded) из Named Channel Switch (NCS) через
//	executor.AttachReader и доставляет их в pipeline как *plugin.Event.
//
//	Архитектурная роль:
//	  pkg/sink/sentinel/   — OUTPUT: pipeline → NCS   (уже есть, не трогаем)
//	  pkg/source/sentinel/ — INPUT : NCS     → pipeline (этот пакет)
//
//	Два плагина разнесены по разным директориям в полном соответствии
//	с source/sink-разделением arxsentinel, но разделяют общий протокол —
//	JSON-encoded ThreatEvent bytes, opaque to core.
//
//	Use case: один pipeline пишет события в NCS через sentinel-threat sink,
//	другой pipeline читает их из того же NCS через этот sentinel source.
//	Позволяет строить plugin-only цепочки (Pipeline A → NCS → Pipeline B).
//
//	WHAT IS HERE:
//	  - SentinelSource struct — Pop-Loop из NCS → ThreatEvent → *plugin.Event → pipeline
//	  - New() / NewWithQueue() — конструкторы (для тестов inject queue.Queue)
//	  - Run() — главный цикл: q.Pop(ctx) → JSON-decode → non-blocking send
//	  - Name(), Close(), Stats() — Source interface
//
//	WHAT IS NOT HERE:
//	  - Manifest() — вынесен в manifest.go
//	  - init()/registration — вынесено в register.go
//	  - NCS lifecycle (executor.AttachWriter/DetachReader)
//	  - ThreatEvent serialization (FormatSentinelThreat in cmd/arxsentinel/internal/threat/format)
//
//	CONFIGURATION:
//	  cfg.Addr имеет формата "ncs://<queue-name>" — имя зарегистрированной
//	  в NCS очереди. Пустой или невалидный адрес → ошибка в New().
//
//	MODE (Flow 006 — pluggable payload-codec registry):
//	  cfg.Mode selects the payload contract, mirroring the sink-side
//	  format: raw-line convention (one type, a parameter selects behaviour,
//	  rather than a second near-identical plugin). Each mode is a
//	  PayloadCodec registered by name via RegisterMode — NOT a hardcoded
//	  if/else branch in Run(). This package ships two built-in modes
//	  (registered in this file's init()):
//	    modeThreat ("threat") — opaque passthrough: payload is wrapped as
//	                 json.RawMessage, undecoded (product-owned ThreatEvent).
//	                 This is the resolved mode when cfg.Mode is empty — kept
//	                 as the YAML default so existing "type: sentinel" configs
//	                 (no mode: field) are unaffected, but the empty string is
//	                 never compared against directly in Go code: resolveMode
//	                 resolves it to the named constant once, at construction.
//	    modeRaw    ("raw")    — payload is JSON-decoded into *parser.LogEntry
//	                 (a core type) and wrapped via parser.WrapLogEntry — the
//	                 receiving side of arxsentinel's raw-forward pipeline
//	                 (Flow 004 transport / Flow 093 product pipeline).
//	  Any other cfg.Mode value is rejected by New() as a config error
//	  (fail-fast), UNLESS a package (core or product) has registered a codec
//	  under that name via RegisterMode before New() is called.
//
//	  Why a registry instead of two hardcoded modes: sentinel is meant to
//	  become the general inter-instance/inter-core protocol as the product
//	  grows toward distributed IoT networks — the set of payload shapes it
//	  needs to carry (control-plane commands, cross-instance metrics, IoT
//	  telemetry, ...) is not fully known today, and each new shape decodes
//	  into its own type. RegisterMode lets any future package add a mode via
//	  its own init(), without editing this file's Run() again — the same
//	  extensibility shape as pkgsource.Register for source types. MQTT
//	  (planned) is a separate source/sink/processor trio, not a sentinel
//	  mode — but a future "bridge MQTT payload through sentinel" use case,
//	  if it ever arises, would plug in as one more RegisterMode call, not a
//	  rewrite of this package.
//
//	Gate B (Flow 083 / Task 3.3 / RESOLVED-D strategy II):
//	  The source no longer JSON-decodes the wire payload into the core
//	  (the product-owned ThreatEvent was migrated out of arx-core into
//	  cmd/arxsentinel/internal/threat/).
//	  Instead the raw queue bytes are wrapped as a json.RawMessage in
//	  Event.Payload — opaque to core, decoded by the product-side
//	  consumer (cmd/arxsentinel/queue_event_source.Pop and the threat
//	  formatter impls). Boundary invariant: arx-core/pkg/source/sentinel
//	  does NOT import cmd/arxsentinel/internal/threat.
//
//	  Wire shape (the JSON object layout emitted by FormatSentinelThreat):
//	  {ts, ip, score, level, modules, reason, source}. Encoded into
//	  json.RawMessage and carried verbatim into Event.Payload; the
//	  envelope (Source / SourceType / Stream / Timestamp) is filled
//	  from queue metadata and observation time. Level on the envelope
//	  is left empty here — the downstream scoring step assigns it later.
package sentinel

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
	"github.com/mr-addams/arx-core/pkg/pluginregistry"
)

// addrScheme — префикс, выделяющий NCS-адрес из cfg.Addr.
const addrScheme = "ncs://"

// Named built-in modes. modeThreat is the resolved mode when cfg.Mode is ""
// (see resolveMode) — the empty string is never compared against directly
// anywhere in this file. Additional modes (built-in or external) are added
// via RegisterMode, not by extending this const block — see MODE in the
// package doc comment.
const (
	modeThreat = "threat" // opaque ThreatEvent passthrough (resolved default)
	modeRaw    = "raw"    // decoded *parser.LogEntry via parser.WrapLogEntry
)

// PayloadCodec decodes one NCS wire payload into a *plugin.Event for a given
// sentinel mode. sourceName is the source's identity (SentinelSource.name),
// used to stamp Envelope.Source ("sentinel:" + sourceName) — the codec is
// responsible for building the full Envelope (Timestamp/Source/SourceType),
// leaving Envelope.Level empty (downstream scoring assigns it later).
//
// Kept pure — bytes in, Event or error out. Run() owns the side effects
// (linesRead/parseErrors/dropped counters, logFn calls); codecs never touch
// SentinelSource state directly, so they can be unit-tested in isolation and
// registered from any package without a *SentinelSource in scope.
type PayloadCodec func(sourceName string, payload []byte) (*plugin.Event, error)

// modeRegistry stores the PayloadCodec for each registered mode name. Reuses
// the same generic core (pkg/pluginregistry) that pkg/source's own Factory
// registry is built on — consistent extensibility shape across the codebase.
// The manifest slot (second type param) is unused here (struct{}): a mode
// codec has no separate static metadata beyond SentinelSource's own
// Manifest(), which does not vary by mode (see manifest.go).
var modeRegistry = pluginregistry.NewRegistry[PayloadCodec, struct{}]()

// RegisterMode registers a PayloadCodec under name, making it a valid value
// for cfg.Mode / the mode argument to New() and NewWithQueue(). Call from an
// init() in any package (core or product) that needs sentinel to carry a new
// payload shape — no changes to this file are required. Panics on duplicate
// registration (programmer error, caught at startup), matching every other
// registry in this codebase (pkg/source.Register, pkg/sink.Register, ...).
func RegisterMode(name string, codec PayloadCodec) {
	modeRegistry.Register(name, codec)
}

func init() {
	RegisterMode(modeThreat, opaqueCodec)
	RegisterMode(modeRaw, rawCodec)
}

// resolveMode maps the YAML-facing cfg.Mode string onto a registered mode
// name. "" resolves to modeThreat — the empty string stays accepted so
// pre-existing "type: sentinel" configs (no mode: field) keep their current
// behaviour unchanged. Any name not present in modeRegistry is a config
// error (fail-fast) — this includes typos AND modes that exist conceptually
// but whose RegisterMode call hasn't run yet (e.g. the registering package
// was never imported), which is the correct failure: an unimported codec
// cannot decode anything.
func resolveMode(cfgMode string) (string, error) {
	name := cfgMode
	if name == "" {
		name = modeThreat
	}
	if _, ok := modeRegistry.Get(name); !ok {
		return "", fmt.Errorf("unknown mode %q (registered modes: %v)", cfgMode, modeRegistry.Names())
	}
	return name, nil
}

// SentinelSource читает JSON-encoded payload из NCS и доставляет их как
// *plugin.Event в pipeline. Payload-контракт зависит от mode (см. MODE в
// доккомментарии пакета): modeThreat — opaque ThreatEvent passthrough;
// modeRaw — decoded *parser.LogEntry via parser.WrapLogEntry.
//
// Жизненный цикл:
//  1. main.go (или pipeline builder) вызывает executor.AttachWriter(name, ...) —
//     pipeline-sink регистрирует очередь в NCS ДО запуска источника.
//  2. New() / NewWithQueue() вызывает executor.AttachReader(name) —
//     получает Queue.Queue для чтения.
//  3. Run() крутит Pop(ctx) в цикле, пока ctx не отменён или очередь не закрыта.
//  4. Close() — no-op: queue lifecycle принадлежит sink/writer'у.
type SentinelSource struct {
	name  string
	mode  string // always modeThreat or modeRaw — never "" (see resolveMode)
	q     queue.Queue
	logFn func(tag, msg, level string)

	linesRead   atomic.Int64
	parseErrors atomic.Int64
	dropped     atomic.Int64
}

// New создаёт SentinelSource и регистрирует его в NCS как reader.
// addr имеет формат "ncs://<queue-name>" — должен совпадать с именем в executor.AttachWriter.
// mode — см. resolveMode(); любое нераспознанное значение — ошибка конфигурации
// (fail-fast). logFn может быть nil.
func New(addr string, mode string, logFn func(tag, msg, level string)) (*SentinelSource, error) {
	name, err := parseAddr(addr)
	if err != nil {
		return nil, fmt.Errorf("sentinel source: %w", err)
	}
	resolved, err := resolveMode(mode)
	if err != nil {
		return nil, fmt.Errorf("sentinel source %q: %w", name, err)
	}
	q, err := ncs.AttachReader(name)
	if err != nil {
		return nil, fmt.Errorf("sentinel source %q: %w", name, err)
	}
	return newWithQueue(name, q, resolved, logFn), nil
}

// NewWithQueue — конструктор с явной инъекцией Queue.
// Используется в unit-тестах. mode — см. resolveMode(); принимает те же
// значения что и New() ("" тоже разрешено — resolves к modeThreat).
func NewWithQueue(name string, q queue.Queue, mode string, logFn func(tag, msg, level string)) *SentinelSource {
	resolved, err := resolveMode(mode)
	if err != nil {
		// Test-only constructor: an unresolvable mode is a test-authoring bug,
		// not a runtime condition — panic surfaces it immediately at the
		// call site instead of silently falling back to a mode the test
		// didn't ask for.
		panic("sentinel.NewWithQueue: " + err.Error())
	}
	return newWithQueue(name, q, resolved, logFn)
}

func newWithQueue(name string, q queue.Queue, mode string, logFn func(tag, msg, level string)) *SentinelSource {
	return &SentinelSource{
		name:  name,
		mode:  mode,
		q:     q,
		logFn: logFn,
	}
}

func parseAddr(addr string) (name string, err error) {
	if !strings.HasPrefix(addr, addrScheme) {
		return "", fmt.Errorf("invalid sentinel address %q: expected %q scheme", addr, addrScheme)
	}
	name = strings.TrimPrefix(addr, addrScheme)
	if name == "" {
		return "", fmt.Errorf("invalid sentinel address %q: queue name is empty", addr)
	}
	return name, nil
}

func (s *SentinelSource) Name() string { return "sentinel:" + s.name }

func (s *SentinelSource) Close() error { return nil }

func (s *SentinelSource) Stats() plugin.SourceStats {
	return plugin.SourceStats{
		LinesRead:   s.linesRead.Load(),
		ParseErrors: s.parseErrors.Load(),
		Dropped:     s.dropped.Load(),
	}
}

// Run крутит Pop-цикл до отмены контекста или закрытия очереди.
//
// Поведение:
//   - На каждой итерации делается q.Pop(ctx). Если ctx отменён — выходим с nil.
//   - Если очередь закрыта (ErrQueueClosed) — выходим с nil.
//   - Другие ошибки Pop логируются (если logFn задан) и цикл продолжается.
//   - Полученные JSON-байты оборачиваются как json.RawMessage и несутся в
//     Event.Payload (core остаётся opaque — не type-asserts и не интерпретирует).
//   - Envelope (Source/SourceType/Stream/Timestamp) заполняется из queue-метаданных.
//     Level на envelope оставлен пустым — продуктовый скорер присваивает его
//     после скоринга (RESOLVED-Q1a envelope ownership).
//   - Если `out` полон — event отбрасывается и инкрементируется Dropped.
//
// Gate B (Flow 083 / Task 3.3 / RESOLVED-D): the wire payload is carried
// opaquely as json.RawMessage; the product-side consumer
// (cmd/arxsentinel/queue_event_source.Pop or a threat formatter impl)
// JSON-decodes it into threat.ThreatEvent. Core has no knowledge of the
// payload type (RESOLVED-Q3b — generic payload).
func (s *SentinelSource) Run(ctx context.Context, out chan<- *plugin.Event) error {
	// s.mode is guaranteed registered by resolveMode() at construction time
	// (New/NewWithQueue), so this Get cannot fail in practice — the error
	// path is defense-in-depth against a future refactor that constructs
	// SentinelSource without going through resolveMode.
	codec, ok := modeRegistry.Get(s.mode)
	if !ok {
		return fmt.Errorf("sentinel source %q: mode %q not registered", s.name, s.mode)
	}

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
				s.logFn("SENTINEL", fmt.Sprintf("queue.Pop error: %v", err), "error")
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}

		s.linesRead.Add(1)

		ev, err := codec(s.name, payload)
		if err != nil {
			s.parseErrors.Add(1)
			if s.logFn != nil {
				s.logFn("SENTINEL", fmt.Sprintf("mode=%s decode error (%d bytes): %v", s.mode, len(payload), err), "debug")
			}
			continue
		}

		select {
		case out <- ev:
		default:
			s.dropped.Add(1)
		}
	}
}

// opaqueCodec implements modeThreat: the bytes are validated as JSON and
// passed through verbatim as json.RawMessage — the product consumer (e.g.
// cmd/arxsentinel's ThreatEvent decoder) owns the concrete schema (Gate B /
// RESOLVED-D). Registered under modeThreat in this file's init().
func opaqueCodec(sourceName string, payload []byte) (*plugin.Event, error) {
	if !json.Valid(payload) {
		return nil, fmt.Errorf("invalid JSON payload (%d bytes)", len(payload))
	}
	return &plugin.Event{
		Envelope: plugin.Envelope{
			Timestamp:  time.Now().UTC(),
			Source:     "sentinel:" + sourceName,
			SourceType: "sentinel",
			Level:      "", // downstream scoring fills later
		},
		Payload: json.RawMessage(payload),
	}, nil
}

// rawCodec implements modeRaw: the bytes are the bare
// json.Marshal(*parser.LogEntry) wire format produced by arxsentinel's
// raw-forward pipeline. json.Unmarshal both decodes and validates in one
// pass — a separate json.Valid probe (as opaqueCodec does) would be
// redundant work here, since Unmarshal already reports a precise decode
// error on the first offending byte. Registered under modeRaw in this
// file's init().
func rawCodec(sourceName string, payload []byte) (*plugin.Event, error) {
	var le parser.LogEntry
	if err := json.Unmarshal(payload, &le); err != nil {
		return nil, fmt.Errorf("invalid raw-forward JSON payload (%d bytes): %w", len(payload), err)
	}
	env := plugin.Envelope{
		Timestamp:  time.Now().UTC(),
		Source:     "sentinel:" + sourceName,
		SourceType: "sentinel",
		Level:      "", // downstream scoring fills later
	}
	return parser.WrapLogEntry(&le, env), nil
}
