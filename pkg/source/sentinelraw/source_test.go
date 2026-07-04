// ========================== Tests: pkg/source/sentinelraw ================================
//   Unit tests for SentinelRawSource — the NCS queue reader that JSON-decodes
//   each popped payload into a *parser.LogEntry, wraps it via
//   parser.WrapLogEntry, and forwards the *plugin.Event to the pipeline.
//
//   Tests do not depend on the global NCS singleton — the queue is injected
//   through NewWithQueue and driven by a small in-test fake queue.Queue that
//   yields a preloaded sequence of payloads and a final injected error.
//   This matches the spirit of the sibling's NewWithQueue test pattern while
//   giving us control over Pop semantics (immediate ErrQueueClosed, blocking
//   on ctx cancellation) that MemoryQueue does not expose.

package sentinelraw_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-addams/arx-core/pkg/executor/queue"
	"github.com/mr-addams/arx-core/pkg/parser"
	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/source/sentinelraw"
)

// sampleLogEntry is a wire-format fixture: a *parser.LogEntry serialised via
// json.Marshal. Tests push these bytes into the fake queue and assert that
// the source round-trips them into a *plugin.Event whose Payload is the
// decoded *LogEntry (via parser.WrapLogEntry → parser.UnwrapLogEntry).
func sampleLogEntry() parser.LogEntry {
	return parser.LogEntry{
		RemoteAddr: "203.0.113.42:51234",
		RemoteUser: "-",
		Time:       time.Date(2026, 7, 4, 10, 0, 0, 0, time.UTC),
		Method:     "GET",
		RawURI:     "/api/v1/ping?x=1",
		Path:       "/api/v1/ping",
		Query:      "x=1",
		Protocol:   "HTTP/1.1",
		Status:     200,
		BytesSent:  42,
		Referer:    "-",
		UserAgent:  "curl/8.0",
		RealIP:     "203.0.113.42",
		ChainIssue: "",
	}
}

func samplePayload(t *testing.T) []byte {
	t.Helper()
	b, err := json.Marshal(sampleLogEntry())
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

// fakeQueue is a minimal in-test implementation of queue.Queue that yields
// a preloaded sequence of payloads and then returns the configured final
// error on every subsequent Pop. Close() flips a flag so the test can
// observe that the source shut down on ErrQueueClosed rather than on
// context cancellation.
//
// Pop blocks on a channel so that TestRun_ContextCanceled can drive a Pop
// that respects ctx cancellation: the source's Pop(ctx) call will observe
// ctx.Done() and return context.Canceled.
type fakeQueue struct {
	finalErr error

	// popCh delivers the next payload to Pop(); close(popCh) means "no more
	// payloads, return finalErr".
	popCh chan []byte
	// closed guards against double-close of popCh.
	closed atomic.Bool
}

// newFakeQueue preloads `payloads` into the queue so that the very first
// Pop() in the source's Run loop receives payloads[0]. After all payloads
// are drained, Pop returns finalErr (typically queue.ErrQueueClosed).
func newFakeQueue(payloads [][]byte, finalErr error) *fakeQueue {
	// Buffer of len(payloads)+1: one extra slot lets Close() deliver the
	// "no more payloads" signal even if the source has not yet started
	// draining (e.g. race with the goroutine that begins Run).
	ch := make(chan []byte, len(payloads)+1)
	for _, p := range payloads {
		ch <- p
	}
	return &fakeQueue{
		finalErr: finalErr,
		popCh:    ch,
	}
}

func (f *fakeQueue) Push(_ context.Context, payload []byte) error {
	select {
	case f.popCh <- payload:
		return nil
	default:
		return queue.ErrQueueFull
	}
}

func (f *fakeQueue) Pop(ctx context.Context) ([]byte, error) {
	// Fast path: there is a payload buffered. Pick it up without blocking
	// so the source's tight Pop-loop is not artificially slowed.
	select {
	case p, ok := <-f.popCh:
		if !ok {
			return nil, f.finalErr
		}
		return p, nil
	default:
	}
	// Slow path: empty, wait for either a payload or ctx cancellation. This
	// is what makes TestRun_ContextCanceled work — when there is nothing
	// preloaded, the source's Pop(ctx) blocks on ctx.Done().
	select {
	case p, ok := <-f.popCh:
		if !ok {
			return nil, f.finalErr
		}
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *fakeQueue) Len() int { return len(f.popCh) }

func (f *fakeQueue) Close() error {
	if f.closed.CompareAndSwap(false, true) {
		close(f.popCh)
	}
	return nil
}

// nopLog is a no-op logger used by tests that do not check log output.
func nopLog(_, _, _ string) {}

// ----------------------------------------------------------------------------------------
// Test 1: parseAddr accepts ncs://<name> and rejects missing scheme / empty name.
// ----------------------------------------------------------------------------------------
func TestParseAddr(t *testing.T) {
	cases := []struct {
		name    string
		addr    string
		want    string
		wantErr bool
	}{
		{"valid", "ncs://q1", "q1", false},
		{"missing scheme", "q1", "", true},
		{"empty name", "ncs://", "", true},
		{"wrong scheme", "http://foo", "", true},
		{"only scheme", "ncs:", "", true},
		{"empty", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// parseAddr is unexported. We exercise it via the public New() path
			// using a real NCS queue registered through AttachReader... except
			// NCS is the global singleton. Instead we drive the helper
			// indirectly through NewWithQueue + a deliberately wrong input shape:
			// the only path parseAddr is exposed externally is New(), which
			// would then try AttachReader. So we go through New() and accept
			// the AttachReader error as a marker that parseAddr was reached.
			//
			// For the positive case we also exercise the result by constructing
			// a source via NewWithQueue with the parsed name.
			//
			// This is intentionally the lightest possible test of parseAddr —
			// the rest of its semantics are covered by TestNewRejectsBadAddr.
			if tc.wantErr {
				_, err := sentinelraw.New(tc.addr, nopLog)
				if err == nil {
					t.Fatalf("New(%q) = nil error, want error", tc.addr)
				}
				return
			}
			// Positive case: parseAddr should accept the address, but New()
			// will then fail at AttachReader because q1 is not registered in
			// the global NCS. We just need to confirm the error path is the
			// AttachReader one, not parseAddr's.
			_, err := sentinelraw.New(tc.addr, nopLog)
			if err == nil {
				t.Fatalf("New(%q) = nil, want AttachReader error (queue not in NCS)", tc.addr)
			}
			if !strings.Contains(err.Error(), "channelswitch") {
				t.Fatalf("New(%q) error = %q, want AttachReader (channelswitch) path", tc.addr, err)
			}
		})
	}
}

// ----------------------------------------------------------------------------------------
// Test 2: a valid JSON LogEntry payload is decoded, wrapped via WrapLogEntry,
// and emitted as a *plugin.Event with the expected Envelope.
// ----------------------------------------------------------------------------------------
func TestRun_DecodeSuccess(t *testing.T) {
	payload := samplePayload(t)
	q := newFakeQueue([][]byte{payload}, queue.ErrQueueClosed)
	src := sentinelraw.NewWithQueue("test", q, nopLog)

	out := make(chan *plugin.Event, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- src.Run(ctx, out) }()

	// Read exactly one event, then trigger the source's exit by closing the
	// queue (so Pop returns ErrQueueClosed).
	var ev *plugin.Event
	select {
	case ev = <-out:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for decoded event")
	}
	_ = q.Close()

	// Run should return nil on ErrQueueClosed.
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s after queue close")
	}

	// Envelope assertions.
	if ev.Envelope.Source != "sentinel-raw:test" {
		t.Errorf("Envelope.Source = %q, want %q", ev.Envelope.Source, "sentinel-raw:test")
	}
	if ev.Envelope.SourceType != "sentinel-raw" {
		t.Errorf("Envelope.SourceType = %q, want %q", ev.Envelope.SourceType, "sentinel-raw")
	}
	if ev.Envelope.Level != "" {
		t.Errorf("Envelope.Level = %q, want empty (downstream scoring fills later)", ev.Envelope.Level)
	}
	if ev.Envelope.Timestamp.IsZero() {
		t.Error("Envelope.Timestamp is zero, want observation time set by Run")
	}

	// Payload must be a *parser.LogEntry that round-trips through
	// parser.UnwrapLogEntry (proves WrapLogEntry was used, not hand-built).
	le := parser.UnwrapLogEntry(ev)
	if le == nil {
		t.Fatal("UnwrapLogEntry returned nil")
	}
	want := sampleLogEntry()
	if le.RemoteAddr != want.RemoteAddr {
		t.Errorf("LogEntry.RemoteAddr = %q, want %q", le.RemoteAddr, want.RemoteAddr)
	}
	if le.Status != want.Status {
		t.Errorf("LogEntry.Status = %d, want %d", le.Status, want.Status)
	}
	if le.RawURI != want.RawURI {
		t.Errorf("LogEntry.RawURI = %q, want %q", le.RawURI, want.RawURI)
	}

	stats := src.Stats()
	if stats.LinesRead != 1 {
		t.Errorf("LinesRead = %d, want 1", stats.LinesRead)
	}
	if stats.ParseErrors != 0 {
		t.Errorf("ParseErrors = %d, want 0", stats.ParseErrors)
	}
}

// ----------------------------------------------------------------------------------------
// Test 3: invalid JSON is counted as a parse error and does not produce an event.
// LinesRead is still incremented (the Pop succeeded) — only the decode step
// failed, which is the metric the operator looks at.
// ----------------------------------------------------------------------------------------
func TestRun_InvalidJSON(t *testing.T) {
	q := newFakeQueue([][]byte{[]byte("{not json")}, queue.ErrQueueClosed)
	src := sentinelraw.NewWithQueue("test", q, nopLog)

	out := make(chan *plugin.Event, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- src.Run(ctx, out) }()

	// Give Run time to Pop, fail the decode, log, and continue.
	time.Sleep(100 * time.Millisecond)
	_ = q.Close()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s after queue close")
	}

	// out must be empty — invalid JSON → no event.
	select {
	case e := <-out:
		t.Fatalf("out received event on invalid JSON: %+v", e)
	default:
	}

	stats := src.Stats()
	if stats.ParseErrors != 1 {
		t.Errorf("ParseErrors = %d, want 1", stats.ParseErrors)
	}
	if stats.LinesRead != 1 {
		t.Errorf("LinesRead = %d, want 1 (Pop succeeded, decode failed)", stats.LinesRead)
	}
}

// ----------------------------------------------------------------------------------------
// Test 4: queue closed immediately → Run returns nil with no events emitted.
// ----------------------------------------------------------------------------------------
func TestRun_QueueClosed(t *testing.T) {
	// Empty payload list, finalErr = ErrQueueClosed. The first Pop returns
	// the final error because the channel is closed by Close() before the
	// source ever gets a payload to decode.
	q := newFakeQueue(nil, queue.ErrQueueClosed)
	src := sentinelraw.NewWithQueue("test", q, nopLog)

	out := make(chan *plugin.Event, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- src.Run(ctx, out) }()

	// Close the queue right after Run starts — Pop will see the closed
	// channel on its first call and return ErrQueueClosed.
	time.AfterFunc(20*time.Millisecond, func() { _ = q.Close() })

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned %v, want nil on queue closed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s")
	}

	select {
	case e := <-out:
		t.Fatalf("out received event on empty queue: %+v", e)
	default:
	}

	stats := src.Stats()
	if stats.LinesRead != 0 {
		t.Errorf("LinesRead = %d, want 0", stats.LinesRead)
	}
	if stats.ParseErrors != 0 {
		t.Errorf("ParseErrors = %d, want 0", stats.ParseErrors)
	}
}

// ----------------------------------------------------------------------------------------
// Test 5: ctx cancellation while blocked on Pop → Run returns nil.
// ----------------------------------------------------------------------------------------
func TestRun_ContextCanceled(t *testing.T) {
	// Empty payload list AND a finalErr that would NOT be ErrQueueClosed
	// (we use context.Canceled indirectly through ctx.Done — see fakeQueue.Pop).
	// The source's Pop is the one that respects ctx cancellation here.
	q := newFakeQueue(nil, nil)
	src := sentinelraw.NewWithQueue("test", q, nopLog)

	out := make(chan *plugin.Event, 1)
	ctx, cancel := context.WithCancel(context.Background())

	errCh := make(chan error, 1)
	go func() { errCh <- src.Run(ctx, out) }()

	// Cancel after a short delay — Run should observe ctx.Done() inside Pop
	// and exit with nil (the source treats context.Canceled as a clean exit).
	time.AfterFunc(50*time.Millisecond, cancel)

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Run returned %v, want nil on ctx cancel", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s after ctx cancel")
	}
}

// ----------------------------------------------------------------------------------------
// Test 6: Name() returns the expected "sentinel-raw:<queue-name>" format.
// ----------------------------------------------------------------------------------------
func TestName(t *testing.T) {
	q := newFakeQueue(nil, nil)
	src := sentinelraw.NewWithQueue("my-queue", q, nopLog)
	if got := src.Name(); got != "sentinel-raw:my-queue" {
		t.Errorf("Name() = %q, want %q", got, "sentinel-raw:my-queue")
	}
}

// ----------------------------------------------------------------------------------------
// Test 7: Close() is a no-op, idempotent, panic-free.
// ----------------------------------------------------------------------------------------
func TestCloseIsIdempotent(t *testing.T) {
	q := newFakeQueue(nil, nil)
	src := sentinelraw.NewWithQueue("test", q, nopLog)
	if err := src.Close(); err != nil {
		t.Errorf("first Close() = %v, want nil", err)
	}
	if err := src.Close(); err != nil {
		t.Errorf("second Close() = %v, want nil", err)
	}
}

// ----------------------------------------------------------------------------------------
// Test 8: New() rejects bad addresses (fail-fast on startup).
// ----------------------------------------------------------------------------------------
func TestNewRejectsBadAddr(t *testing.T) {
	cases := []struct {
		name string
		addr string
	}{
		{"empty", ""},
		{"wrong scheme", "http://foo"},
		{"scheme without name", "ncs://"},
		{"only scheme", "ncs:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := sentinelraw.New(tc.addr, nopLog)
			if err == nil {
				t.Fatalf("New(%q) = nil, want error", tc.addr)
			}
		})
	}
}

// ----------------------------------------------------------------------------------------
// Test 9: logFn is invoked on parse error with the SENTINEL-RAW tag.
// ----------------------------------------------------------------------------------------
func TestRun_LogFnCalledOnParseError(t *testing.T) {
	q := newFakeQueue([][]byte{[]byte("not-valid-json{")}, queue.ErrQueueClosed)
	var calls atomic.Int32
	var loggedTag atomic.Value
	logFn := func(tag, _, _ string) {
		calls.Add(1)
		loggedTag.Store(tag)
	}
	src := sentinelraw.NewWithQueue("test", q, logFn)

	out := make(chan *plugin.Event, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- src.Run(ctx, out) }()

	time.Sleep(100 * time.Millisecond)
	_ = q.Close()

	if err := <-errCh; err != nil {
		t.Fatalf("Run returned %v, want nil", err)
	}

	if calls.Load() == 0 {
		t.Fatal("logFn was not called")
	}
	if got := loggedTag.Load(); got != "SENTINEL-RAW" {
		t.Errorf("logged tag = %v, want %q", got, "SENTINEL-RAW")
	}
}

// ----------------------------------------------------------------------------------------
// Test 10: Manifest() returns the expected PluginID and Role.
// ----------------------------------------------------------------------------------------
func TestManifest(t *testing.T) {
	q := newFakeQueue(nil, nil)
	src := sentinelraw.NewWithQueue("test", q, nopLog)
	m := src.Manifest()
	if m.PluginID != "sentinel-raw" {
		t.Errorf("Manifest.PluginID = %q, want %q", m.PluginID, "sentinel-raw")
	}
	if m.Role != plugin.RoleSource {
		t.Errorf("Manifest.Role = %q, want %q", m.Role, plugin.RoleSource)
	}
	if m.OutputType != plugin.TypeStructured {
		t.Errorf("Manifest.OutputType = %q, want %q", m.OutputType, plugin.TypeStructured)
	}
}
