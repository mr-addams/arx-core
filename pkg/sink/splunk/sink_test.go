// ========================== Module: pkg/sink/splunk — Tests =================================
//   Unit tests for the Splunk HEC HTTP-push sink. The tests stand up an
//   httptest.Server that emulates POST /services/collector/event: it honours
//   Content-Encoding: gzip, decodes the body as a STREAM of concatenated JSON
//   objects (the HEC event-stream framing — no wrapping array, no separators),
//   records the request count, the cumulative decoded-object count across all
//   requests, the most recent Content-Encoding / Authorization headers, and
//   the most recent decoded object, then responds with 200 OK.
//
//   Why httptest and not a fake interface (mirrors the loki precedent):
//   the Splunk sink holds a *http.Client and points it at cfg.url. The natural
//   boundary is the network — replacing http.Client with an interface would
//   couple the production code to a test-only seam. httptest gives us a
//   real loopback server with no production code changes.
//
//   Why a streaming JSON decoder in the mock (the key difference from Loki):
//   HEC's event-stream body is N concatenated JSON objects with no wrapping
//   array. A single json.Unmarshal on the whole body fails once N > 1
//   (trailing data after the first top-level value). The mock uses
//   json.NewDecoder in a Decode-until-EOF loop — the standard idiomatic
//   way to read multiple top-level values from a stream in encoding/json.
//   This same technique is reused by TestPostBatch_EventStreamFraming to
//   lock the framing choice in independently of the mock.
//
//   Coverage (mirrors Task 9.5 in flow 009 / TASKS.md):
//     - parseConfig: empty URL, empty token, nil formatter (via NewSink),
//       bad scheme.
//     - Write: batch_size triggers a single POST with N decoded objects.
//     - Write: flush_interval triggers a POST when batch_size is not reached.
//     - Write: timestamp is encoded as a JSON number, NOT a string
//       (Decision 4 in flow 010 / DECISIONS.md) — opposite of Loki.
//     - postBatch: the body is genuinely concatenated, not array-wrapped
//       (splits via streaming decoder; single Unmarshal must fail).
//     - postBatch: gzip path sets Content-Encoding and gunzip yields JSON.
//     - postBatch: "Authorization: Splunk <token>" header (NOT Basic/Bearer).
//     - postBatch: static sourceType/source/index/host are stamped on every
//       event; when none configured, none of the four keys are present.
//     - Close: final flush of any buffered lines (no batch_size, no timer).
//     - Close: idempotent (second Close is a no-op, no panic).
//     - Manifest: static PluginID/Role/InputType/OutputType.
//     - Stats: success increments EventsWritten; 500 from the mock increments
//       Errors and Dropped but NOT EventsWritten.
//
//   Integration tests against a real Splunk (Docker / testcontainers) live in
//   pkg/sink/splunk/sink_integration_test.go and are gated by the
//   `-tags integration` build tag (mirrors the mqtt / loki convention).

package splunk

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
	"github.com/mr-addams/arx-core/pkg/sink/format"
)

// ========================== Fake / mock helpers ===========================================

// staticFormatter — a minimal Formatter returning a fixed byte slice. The
// sink calls Format on every Write; this is the only contract the sink
// relies on (see pkg/sink/format).
type staticFormatter struct {
	out []byte
	err error
}

func (f staticFormatter) Format(_ *plugin.Event) ([]byte, error) { return f.out, f.err }

// splunkMock — httptest-backed fake of the Splunk HEC /services/collector/event
// endpoint.
//
// Tracks every received request: total request count, cumulative decoded-object
// count (sum of JSON values split from the event-stream body across all
// requests), the most recent Content-Encoding / Authorization headers, the
// most recent raw body (post-decompression), and the most recent DECODED
// single-object view of the last event in that body (so tests can assert on
// the "time" / "event" / "sourcetype" / etc. keys without re-parsing).
//
// Failure mode is controlled by statusCode (defaults to 200 — HEC's typical
// success). Concurrency: the mock is safe for concurrent use. The sink's
// flushLoop and the test goroutine may both touch the server, so all mutable
// state sits behind a mutex.
type splunkMock struct {
	mu sync.Mutex

	requestCount     int
	totalObjectCount int

	lastContentEncoding string
	lastAuthorization   string
	lastBody            []byte
	lastObject          map[string]json.RawMessage

	statusCode int
}

func newSplunkMock() *splunkMock {
	return &splunkMock{statusCode: http.StatusOK}
}

func (m *splunkMock) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		// Honor Content-Encoding: gzip.
		if enc := r.Header.Get("Content-Encoding"); enc == "gzip" {
			gr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				http.Error(w, "gzip: "+err.Error(), http.StatusBadRequest)
				return
			}
			body, err = io.ReadAll(gr)
			if err != nil {
				http.Error(w, "gunzip: "+err.Error(), http.StatusBadRequest)
				return
			}
		}

		// Stream-decode the HEC event-stream body: N top-level JSON
		// values concatenated, no wrapping array, no separators. A
		// single json.Unmarshal would fail at the second object;
		// json.Decoder's Decode loop reads values until io.EOF — the
		// idiomatic way to handle concatenated JSON.
		dec := json.NewDecoder(bytes.NewReader(body))
		var (
			objCount   int
			lastObject map[string]json.RawMessage
		)
		for {
			var obj map[string]json.RawMessage
			if err := dec.Decode(&obj); err != nil {
				if err == io.EOF {
					break
				}
				http.Error(w, "json: "+err.Error(), http.StatusBadRequest)
				return
			}
			objCount++
			lastObject = obj
		}

		m.mu.Lock()
		m.requestCount++
		m.totalObjectCount += objCount
		m.lastContentEncoding = r.Header.Get("Content-Encoding")
		m.lastAuthorization = r.Header.Get("Authorization")
		// Copy body — the request buffer may be reused.
		m.lastBody = append([]byte(nil), body...)
		m.lastObject = lastObject
		status := m.statusCode
		m.mu.Unlock()

		w.WriteHeader(status)
		_, _ = w.Write(nil)
	})
}

func (m *splunkMock) getRequestCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requestCount
}

func (m *splunkMock) getTotalObjectCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.totalObjectCount
}

// lastHeadersAndBody returns the most recent Content-Encoding, Authorization,
// raw body, and decoded last-object. The body and object are copied so the
// caller can use them after subsequent requests.
func (m *splunkMock) lastHeadersAndBody() (encoding, auth string, body []byte, obj map[string]json.RawMessage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	encoding = m.lastContentEncoding
	auth = m.lastAuthorization
	body = append([]byte(nil), m.lastBody...)
	if m.lastObject != nil {
		obj = make(map[string]json.RawMessage, len(m.lastObject))
		for k, v := range m.lastObject {
			obj[k] = append([]byte(nil), v...)
		}
	}
	return
}

// setStatusCode flips the mock to return a custom status (e.g. 500 for the
// failed-flush subtest). Caller should ensure no request is in flight.
func (m *splunkMock) setStatusCode(code int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusCode = code
}

// baseCfg returns a minimal valid SinkConfig pointing at srv.URL. Tests
// that exercise auth / gzip / static-fields / batching override specific
// fields.
func baseCfg(srvURL string) pkgsink.SinkConfig {
	return pkgsink.SinkConfig{
		Type:        "splunk",
		SplunkURL:   srvURL,
		SplunkToken: "test-token",
	}
}

func newEvent() *plugin.Event {
	return &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "test", "info", time.Now()),
		Payload:  "test-payload",
	}
}

// newTestSink wires a Sink against srv and registers t.Cleanup to Close it.
// Returns the sink (caller must NOT close manually — though Close is
// idempotent so duplicate calls are harmless).
func newTestSink(t *testing.T, cfg pkgsink.SinkConfig) *Sink {
	t.Helper()
	s, err := NewSink(cfg, staticFormatter{out: []byte("test-line")})
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// ========================== Tests ==========================================================

// TestNewSink_RequiredFields — parseConfig errors are propagated by NewSink.
// Covers the four required-field failure modes the brief lists.
//
// Note: empty_token REPLACES Loki's empty_labels — Splunk HEC has no
// equivalent of Loki's stream labels; the HEC token is the sole auth
// credential.
func TestNewSink_RequiredFields(t *testing.T) {
	t.Run("empty_url", func(t *testing.T) {
		cfg := pkgsink.SinkConfig{
			Type:        "splunk",
			SplunkURL:   "",
			SplunkToken: "x",
		}
		if _, err := NewSink(cfg, staticFormatter{out: []byte("x")}); err == nil {
			t.Fatal("expected error for empty SplunkURL, got nil")
		}
	})

	t.Run("empty_token", func(t *testing.T) {
		cfg := pkgsink.SinkConfig{
			Type:        "splunk",
			SplunkURL:   "http://localhost:8088",
			SplunkToken: "",
		}
		if _, err := NewSink(cfg, staticFormatter{out: []byte("x")}); err == nil {
			t.Fatal("expected error for empty SplunkToken, got nil")
		}
	})

	t.Run("nil_formatter", func(t *testing.T) {
		cfg := pkgsink.SinkConfig{
			Type:        "splunk",
			SplunkURL:   "http://localhost:8088",
			SplunkToken: "x",
		}
		if _, err := NewSink(cfg, nil); err == nil {
			t.Fatal("expected error for nil formatter, got nil")
		}
	})

	t.Run("bad_scheme", func(t *testing.T) {
		// parseConfig rejects URLs without http:// or https://.
		cfg := pkgsink.SinkConfig{
			Type:        "splunk",
			SplunkURL:   "tcp://localhost:8088",
			SplunkToken: "x",
		}
		if _, err := NewSink(cfg, staticFormatter{out: []byte("x")}); err == nil {
			t.Fatal("expected error for non-http(s) scheme, got nil")
		}
	})
}

// TestWrite_BatchSizeTrigger — KEY invariant: N Writes with batchSize=N
// produce EXACTLY ONE HTTP POST containing N decoded JSON objects, not N
// separate requests.
func TestWrite_BatchSizeTrigger(t *testing.T) {
	mock := newSplunkMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.SplunkBatchSize = 3
	cfg.SplunkFlushInterval = "1h" // disable the timer path; we want batch_size to fire.
	s := newTestSink(t, cfg)

	for i := 0; i < 3; i++ {
		if err := s.Write(context.Background(), newEvent()); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	if got := mock.getRequestCount(); got != 1 {
		t.Errorf("request count: got %d, want 1 (3 Writes with batchSize=3 must produce ONE POST)", got)
	}
	if got := mock.getTotalObjectCount(); got != 3 {
		t.Errorf("decoded-object count: got %d, want 3 (the 3 buffered events must appear as 3 JSON objects in the one request)", got)
	}
	if got := s.Stats().EventsWritten; got != 3 {
		t.Errorf("EventsWritten: got %d, want 3", got)
	}
}

// TestWrite_FlushIntervalTrigger — when batchSize is too large to fire,
// the flush_interval timer drives the POST. We use a short interval
// (50ms) and wait for the timer.
func TestWrite_FlushIntervalTrigger(t *testing.T) {
	mock := newSplunkMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.SplunkBatchSize = 100 // unreachable in this test
	cfg.SplunkFlushInterval = "50ms"
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// The flushLoop ticker fires every 50ms. Allow generous slack for
	// CI jitter (up to 2s) but fail fast on the typical case.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mock.getRequestCount() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := mock.getRequestCount(); got != 1 {
		t.Fatalf("request count: got %d, want 1 (timer-driven flush did not fire within 2s)", got)
	}
	if got := mock.getTotalObjectCount(); got != 1 {
		t.Errorf("decoded-object count: got %d, want 1", got)
	}
	if got := s.Stats().EventsWritten; got != 1 {
		t.Errorf("EventsWritten: got %d, want 1", got)
	}
}

// TestWrite_TimestampAsNumber — CRITICAL (Decision 4 in flow 010):
// Splunk HEC expects "time" as a fractional-seconds NUMBER, not a JSON
// string (Loki requires the opposite). We set a deterministic timestamp,
// write a single event with batchSize=1, decode the lone object from the
// mock, and assert (1) the raw "time" token is NOT a JSON string
// (leading byte != '"'), (2) the numeric value round-trips back to
// float64(unixNano)/1e9, and (3) the formatted string at 3 decimal
// places matches strconv.FormatFloat(want, 'f', 3, 64).
func TestWrite_TimestampAsNumber(t *testing.T) {
	mock := newSplunkMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.SplunkBatchSize = 1
	cfg.SplunkFlushInterval = "1h"
	s := newTestSink(t, cfg)

	// Deterministic timestamp: 2024-06-07T15:49:37Z + nanos. Whole-second
	// value keeps the expected-formatted-string check exact.
	ts := time.Unix(0, 1717777777000000000)
	ev := &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "test", "info", ts),
		Payload:  "x",
	}
	if err := s.Write(context.Background(), ev); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_, _, _, obj := mock.lastHeadersAndBody()
	if len(obj) == 0 {
		t.Fatal("mock did not record a decoded object")
	}

	// 1) The raw "time" token must be a JSON number, not a string.
	timeToken, ok := obj["time"]
	if !ok {
		t.Fatalf("decoded object missing 'time' key; got: %v", obj)
	}
	if len(timeToken) == 0 {
		t.Fatal("'time' token is empty")
	}
	if timeToken[0] == '"' {
		t.Fatalf("'time' is a JSON STRING; Splunk HEC requires a fractional-seconds NUMBER (Decision 4); got raw token: %s", timeToken)
	}

	// 2) Round-trip the numeric value back to float64 and compare to
	//    the expected fractional seconds.
	var typed map[string]any
	if err := json.Unmarshal(mustReencode(obj), &typed); err != nil {
		t.Fatalf("typed decode of last object: %v", err)
	}
	gotTime, ok := typed["time"].(float64)
	if !ok {
		t.Fatalf("'time' did not decode to float64; got %T (raw token: %s)", typed["time"], timeToken)
	}
	want := float64(ts.UnixNano()) / 1e9
	// Decimal-second precision is 3 places (see sink.go FormatFloat 'f', 3),
	// so an epsilon of 1e-3 is the tightest meaningful bound.
	if math.Abs(gotTime-want) > 1e-3 {
		t.Errorf("'time' value: got %v, want %v (within 1e-3)", gotTime, want)
	}

	// 3) The formatted string at 3 decimal places must match.
	wantStr := strconv.FormatFloat(want, 'f', 3, 64)
	gotStr := strconv.FormatFloat(gotTime, 'f', 3, 64)
	if wantStr != gotStr {
		t.Errorf("formatted 'time' at 3 decimals: got %q, want %q (raw token: %s)", gotStr, wantStr, timeToken)
	}
}

// mustReencode serializes a decoded-object view back to bytes so we can
// run a second typed Unmarshal against it (json.Unmarshal from a
// map[string]json.RawMessage keeps the numbers as RawMessage; the typed
// pass is what gives us a real float64).
func mustReencode(obj map[string]json.RawMessage) []byte {
	b, err := json.Marshal(obj)
	if err != nil {
		panic("mustReencode: " + err.Error())
	}
	return b
}

// TestPostBatch_EventStreamFraming — locks in Decision 4 framing choice:
// the request body is N concatenated JSON objects, NOT a single
// array-wrapped value. We verify two things independently of the mock's
// internal counters:
//
//  1. A single json.Unmarshal(body, &v) into `any` MUST fail with
//     "invalid character ..." — proving the body is not a single
//     array-wrapped value (json.Unmarshal handles a top-level array
//     fine, so success here would mean the framing had drifted to
//     `[obj, obj]`).
//
//  2. The same body, fed through a streaming json.Decoder loop until
//     io.EOF, MUST yield exactly 2 objects — proving the body genuinely
//     splits into N values.
func TestPostBatch_EventStreamFraming(t *testing.T) {
	mock := newSplunkMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.SplunkBatchSize = 2
	cfg.SplunkFlushInterval = "1h"
	s := newTestSink(t, cfg)

	for i := 0; i < 2; i++ {
		if err := s.Write(context.Background(), newEvent()); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	_, _, body, _ := mock.lastHeadersAndBody()
	if len(body) == 0 {
		t.Fatal("mock did not record a body")
	}

	// (1) Single Unmarshal must fail — concatenated objects are not a
	// single top-level value, so encoding/json rejects the second one
	// as "invalid character '{' after top-level value".
	var v any
	err := json.Unmarshal(body, &v)
	if err == nil {
		t.Fatalf("json.Unmarshal on the whole body SUCCEEDED — the body is not a single top-level value; if this is an array, framing has drifted away from Decision 4 (concatenated, not wrapped). body: %s", body)
	}
	if !strings.Contains(err.Error(), "invalid character") {
		t.Errorf("expected an 'invalid character' error from single Unmarshal on concatenated bodies, got: %v", err)
	}

	// (2) Streaming decoder must yield exactly 2 objects.
	dec := json.NewDecoder(bytes.NewReader(body))
	var n int
	for {
		var obj map[string]json.RawMessage
		if derr := dec.Decode(&obj); derr != nil {
			if derr == io.EOF {
				break
			}
			t.Fatalf("streaming decode failed: %v", derr)
		}
		n++
	}
	if n != 2 {
		t.Errorf("streaming-decoded object count: got %d, want 2", n)
	}
}

// TestPostBatch_Gzip — when SplunkGzip is true, the request carries
// Content-Encoding: gzip and the body gunzips to a JSON event-stream
// (decodeable via the streaming loop into the expected number of objects).
func TestPostBatch_Gzip(t *testing.T) {
	mock := newSplunkMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.SplunkBatchSize = 1
	cfg.SplunkFlushInterval = "1h"
	cfg.SplunkGzip = true
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	encoding, _, body, _ := mock.lastHeadersAndBody()
	if encoding != "gzip" {
		t.Errorf("Content-Encoding: got %q, want %q", encoding, "gzip")
	}
	if len(body) == 0 {
		t.Fatal("decoded body is empty — gzip was not decompressed by the mock")
	}
	// The post-decompression body must split into 1 JSON object via
	// the streaming decoder (the HEC event-stream shape).
	dec := json.NewDecoder(bytes.NewReader(body))
	var n int
	for {
		var obj map[string]json.RawMessage
		if derr := dec.Decode(&obj); derr != nil {
			if derr == io.EOF {
				break
			}
			t.Fatalf("streaming decode of gunzipped body: %v", derr)
		}
		n++
	}
	if n != 1 {
		t.Errorf("gunzipped decoded-object count: got %d, want 1", n)
	}
}

// TestPostBatch_Auth — Splunk-specific auth: "Authorization: Splunk <token>".
// Replaces Loki's Basic-Auth test — the literal keyword is "Splunk "
// (with trailing space), not "Basic " or "Bearer ".
func TestPostBatch_Auth(t *testing.T) {
	mock := newSplunkMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	const token = "splunk-hec-test-token-xyz"
	cfg := baseCfg(srv.URL)
	cfg.SplunkToken = token
	cfg.SplunkBatchSize = 1
	cfg.SplunkFlushInterval = "1h"
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_, auth, _, _ := mock.lastHeadersAndBody()
	wantAuth := "Splunk " + token
	if auth != wantAuth {
		t.Errorf("Authorization: got %q, want %q (HEC requires the literal 'Splunk ' keyword, not Basic/Bearer)", auth, wantAuth)
	}
	if strings.HasPrefix(auth, "Basic ") || strings.HasPrefix(auth, "Bearer ") {
		t.Errorf("Authorization uses wrong scheme: got %q", auth)
	}
}

// TestPostBatch_StaticFields — Splunk-specific static fields. The HEC
// event object supports optional "sourcetype" / "source" / "index" /
// "host" keys. When configured in SinkConfig, every event carries them;
// when none are configured, NONE of the four keys appear in the object
// (omitted, not empty-string — that is the whole point of the omission
// logic in buildEventObject).
func TestPostBatch_StaticFields(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		mock := newSplunkMock()
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		cfg.SplunkSourceType = "_json"
		cfg.SplunkSource = "arxsentinel"
		cfg.SplunkIndex = "main"
		cfg.SplunkHost = "edge-1"
		cfg.SplunkBatchSize = 1
		cfg.SplunkFlushInterval = "1h"
		s := newTestSink(t, cfg)

		if err := s.Write(context.Background(), newEvent()); err != nil {
			t.Fatalf("Write: %v", err)
		}

		_, _, _, obj := mock.lastHeadersAndBody()
		if len(obj) == 0 {
			t.Fatal("mock did not record a decoded object")
		}
		want := map[string]string{
			"sourcetype": "_json",
			"source":     "arxsentinel",
			"index":      "main",
			"host":       "edge-1",
		}
		for k, v := range want {
			got, ok := obj[k]
			if !ok {
				t.Errorf("object missing key %q; got: %v", k, obj)
				continue
			}
			var gotStr string
			if err := json.Unmarshal(got, &gotStr); err != nil {
				t.Errorf("key %q did not unmarshal as string (raw: %s): %v", k, got, err)
				continue
			}
			if gotStr != v {
				t.Errorf("key %q: got %q, want %q", k, gotStr, v)
			}
		}
	})

	t.Run("none_configured", func(t *testing.T) {
		mock := newSplunkMock()
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		// All four static fields deliberately unset.
		cfg.SplunkBatchSize = 1
		cfg.SplunkFlushInterval = "1h"
		s := newTestSink(t, cfg)

		if err := s.Write(context.Background(), newEvent()); err != nil {
			t.Fatalf("Write: %v", err)
		}

		_, _, _, obj := mock.lastHeadersAndBody()
		if len(obj) == 0 {
			t.Fatal("mock did not record a decoded object")
		}
		for _, k := range []string{"sourcetype", "source", "index", "host"} {
			if v, ok := obj[k]; ok {
				t.Errorf("key %q should be OMITTED when not configured, but appears in object (raw: %s)", k, v)
			}
		}
	})
}

// TestClose_FinalFlush — neither batch_size nor the timer is reached,
// but Close() must flush the buffered line before returning.
func TestClose_FinalFlush(t *testing.T) {
	mock := newSplunkMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.SplunkBatchSize = 100      // unreachable
	cfg.SplunkFlushInterval = "1h" // unreachable
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// No flush yet (1 < 100 and no timer fire).
	if got := mock.getRequestCount(); got != 0 {
		t.Fatalf("precondition violated: mock already saw %d request(s) before Close", got)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if got := mock.getRequestCount(); got != 1 {
		t.Errorf("request count after Close: got %d, want 1 (Close must final-flush the buffer)", got)
	}
	if got := mock.getTotalObjectCount(); got != 1 {
		t.Errorf("decoded-object count after Close: got %d, want 1", got)
	}
	if got := s.Stats().EventsWritten; got != 1 {
		t.Errorf("EventsWritten after Close: got %d, want 1", got)
	}
}

// TestClose_Idempotent — second Close must not panic, must not push
// duplicate data.
func TestClose_Idempotent(t *testing.T) {
	mock := newSplunkMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.SplunkBatchSize = 100
	cfg.SplunkFlushInterval = "1h"
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	// Second Close: nothing in the buffer, no panic.
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v (expected nil / no-op)", err)
	}
	if got := mock.getRequestCount(); got != 1 {
		t.Errorf("request count: got %d, want 1 (second Close must not push duplicates)", got)
	}
}

// TestManifest — static manifest fields match the loki / mqtt test
// pattern. PluginID distinguishes this sink from its peers.
func TestManifest(t *testing.T) {
	m := (&Sink{}).Manifest()
	if m.PluginID != "splunk" {
		t.Errorf("PluginID: got %q, want %q", m.PluginID, "splunk")
	}
	if m.Role != plugin.RoleSink {
		t.Errorf("Role: got %v, want %v", m.Role, plugin.RoleSink)
	}
	if m.InputType != plugin.TypeScoredEvent {
		t.Errorf("InputType: got %v, want %v", m.InputType, plugin.TypeScoredEvent)
	}
	if m.OutputType != plugin.TypeNone {
		t.Errorf("OutputType: got %v, want %v", m.OutputType, plugin.TypeNone)
	}
}

// TestStats — on success EventsWritten grows, on a 500 the sink
// increments Errors and Dropped but NOT EventsWritten. The semantic
// matches the loki / mqtt sinks exactly (mirrors Task 9.5).
func TestStats(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		mock := newSplunkMock()
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		cfg.SplunkBatchSize = 1
		cfg.SplunkFlushInterval = "1h"
		s := newTestSink(t, cfg)

		if err := s.Write(context.Background(), newEvent()); err != nil {
			t.Fatalf("Write: %v", err)
		}
		st := s.Stats()
		if st.EventsWritten != 1 {
			t.Errorf("EventsWritten: got %d, want 1", st.EventsWritten)
		}
		if st.Errors != 0 {
			t.Errorf("Errors: got %d, want 0", st.Errors)
		}
		if st.Dropped != 0 {
			t.Errorf("Dropped: got %d, want 0", st.Dropped)
		}
	})

	t.Run("failed_flush", func(t *testing.T) {
		mock := newSplunkMock()
		mock.setStatusCode(http.StatusInternalServerError)
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		cfg.SplunkBatchSize = 1
		cfg.SplunkFlushInterval = "1h"
		s := newTestSink(t, cfg)

		err := s.Write(context.Background(), newEvent())
		if err == nil {
			t.Fatal("Write: expected error from 500 response, got nil")
		}
		st := s.Stats()
		if st.EventsWritten != 0 {
			t.Errorf("EventsWritten: got %d, want 0 (flush failed, no successful writes)", st.EventsWritten)
		}
		if st.Errors != 1 {
			t.Errorf("Errors: got %d, want 1", st.Errors)
		}
		if st.Dropped != 1 {
			t.Errorf("Dropped: got %d, want 1 (1 line was in the failed batch)", st.Dropped)
		}
	})
}

// Confirm at compile time that staticFormatter satisfies format.Formatter.
// Catches drift if the interface gains methods.
var _ format.Formatter = staticFormatter{}
