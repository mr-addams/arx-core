// ========================== Module: pkg/sink/loki — Tests =================================
//   Unit tests for the Loki HTTP-push sink. The tests stand up an httptest.Server
//   that emulates POST /loki/api/v1/push: it decodes the body (gunzip if
//   Content-Encoding: gzip, then JSON), records the request count, the total
//   number of values across all requests (for the batching invariant), and
//   the auth/encoding/tenant headers, then responds with 204 No Content.
//
//   Why httptest and not a fake interface (unlike pkg/sink/mqtt):
//   the Loki sink holds a *http.Client and points it at cfg.url. The natural
//   boundary is the network — replacing http.Client with an interface would
//   couple the production code to a test-only seam. httptest gives us a
//   real loopback server with no production code changes.
//
//   Coverage (mirrors Task 9.5 in flow 009 / TASKS.md):
//     - parseConfig: empty URL, empty labels, nil formatter (via NewSink).
//     - Write: batch_size triggers a single POST with N values (N >= 1).
//     - Write: flush_interval triggers a POST when batch_size is not reached.
//     - Write: timestamp is encoded as a JSON string (not a number).
//     - postBatch: gzip path sets Content-Encoding and gunzip yields JSON.
//     - postBatch: Basic Auth header is set when username/password configured.
//     - postBatch: X-Scope-OrgID header is set when tenant ID configured.
//     - Close: final flush of any buffered lines (no batch_size, no timer).
//     - Close: idempotent (second Close is a no-op, no panic).
//     - Manifest: static PluginID/Role/InputType/OutputType.
//     - Stats: success increments EventsWritten; 500 from the mock increments
//       Errors and Dropped but NOT EventsWritten.
//
//   Integration tests against a real Loki (Docker / testcontainers) live in
//   pkg/sink/loki/sink_integration_test.go and are gated by the
//   `-tags integration` build tag (mirrors the mqtt convention from flow 008).

package loki

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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

// lokiMock — httptest-backed fake of the Loki /loki/api/v1/push endpoint.
//
// Tracks every received request: total request count, cumulative value
// count (sum of len(streams[*].values[*]) across all requests), the most
// recent Content-Encoding / Authorization / X-Scope-OrgID headers, and
// the most recent decoded body. Failure mode is controlled by statusCode
// (defaults to 204 — Loki's typical success).
//
// Concurrency: the mock is safe for concurrent use. The sink's flushLoop
// and the test goroutine may both touch the server, so all mutable state
// sits behind a mutex.
type lokiMock struct {
	mu sync.Mutex

	requestCount    int
	totalValueCount int

	lastContentEncoding string
	lastAuthorization   string
	lastXScopeOrgID     string
	lastBody            []byte

	statusCode int
}

func newLokiMock() *lokiMock {
	return &lokiMock{statusCode: http.StatusNoContent}
}

func (m *lokiMock) handler() http.Handler {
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
		// Honor Content-Encoding: gzip (Decision 6).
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
		// Count values across all streams/values in this request. We
		// decode into a generic shape so the mock stays agnostic of
		// the exact stream layout the sink chose.
		var parsed struct {
			Streams []struct {
				Values [][]json.RawMessage `json:"values"`
			} `json:"streams"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			http.Error(w, "json: "+err.Error(), http.StatusBadRequest)
			return
		}
		valueCount := 0
		for _, s := range parsed.Streams {
			valueCount += len(s.Values)
		}

		m.mu.Lock()
		m.requestCount++
		m.totalValueCount += valueCount
		m.lastContentEncoding = r.Header.Get("Content-Encoding")
		m.lastAuthorization = r.Header.Get("Authorization")
		m.lastXScopeOrgID = r.Header.Get("X-Scope-OrgID")
		// Copy body — the request buffer may be reused.
		m.lastBody = append([]byte(nil), body...)
		status := m.statusCode
		m.mu.Unlock()

		w.WriteHeader(status)
		_, _ = w.Write(nil)
	})
}

func (m *lokiMock) getRequestCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requestCount
}

func (m *lokiMock) getTotalValueCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.totalValueCount
}

func (m *lokiMock) lastHeaders() (encoding, auth, tenant string, body []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	encoding = m.lastContentEncoding
	auth = m.lastAuthorization
	tenant = m.lastXScopeOrgID
	body = append([]byte(nil), m.lastBody...)
	return
}

// setStatusCode flips the mock to return a custom status (e.g. 500 for the
// failed-flush subtest). Caller should ensure no request is in flight.
func (m *lokiMock) setStatusCode(code int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusCode = code
}

// baseCfg returns a minimal valid SinkConfig pointing at srv.URL. Tests
// that exercise auth / gzip / tenant / batching override specific fields.
func baseCfg(srvURL string) pkgsink.SinkConfig {
	return pkgsink.SinkConfig{
		Type:       "loki",
		LokiURL:    srvURL,
		LokiLabels: map[string]string{"job": "arxsentinel-test"},
	}
}

func newEvent() *plugin.Event {
	return &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "test", "info", time.Now()),
		Payload:  "test-payload",
	}
}

// newTestSink wires a Sink against srv and registers t.Cleanup to Close it.
// Returns the sink (caller must NOT close manually).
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
// Covers the three required-field failure modes the brief lists.
func TestNewSink_RequiredFields(t *testing.T) {
	t.Run("empty_url", func(t *testing.T) {
		cfg := pkgsink.SinkConfig{
			Type:       "loki",
			LokiURL:    "",
			LokiLabels: map[string]string{"job": "x"},
		}
		if _, err := NewSink(cfg, staticFormatter{out: []byte("x")}); err == nil {
			t.Fatal("expected error for empty LokiURL, got nil")
		}
	})

	t.Run("empty_labels", func(t *testing.T) {
		cfg := pkgsink.SinkConfig{
			Type:       "loki",
			LokiURL:    "http://localhost:3100",
			LokiLabels: nil,
		}
		if _, err := NewSink(cfg, staticFormatter{out: []byte("x")}); err == nil {
			t.Fatal("expected error for empty LokiLabels, got nil")
		}
	})

	t.Run("nil_formatter", func(t *testing.T) {
		cfg := pkgsink.SinkConfig{
			Type:       "loki",
			LokiURL:    "http://localhost:3100",
			LokiLabels: map[string]string{"job": "x"},
		}
		if _, err := NewSink(cfg, nil); err == nil {
			t.Fatal("expected error for nil formatter, got nil")
		}
	})

	t.Run("bad_scheme", func(t *testing.T) {
		// parseConfig also rejects URLs without http:// or https:// — this
		// is a fourth path worth covering while we're here.
		cfg := pkgsink.SinkConfig{
			Type:       "loki",
			LokiURL:    "tcp://localhost:3100",
			LokiLabels: map[string]string{"job": "x"},
		}
		if _, err := NewSink(cfg, staticFormatter{out: []byte("x")}); err == nil {
			t.Fatal("expected error for non-http(s) scheme, got nil")
		}
	})
}

// TestWrite_BatchSizeTrigger — KEY invariant: N Writes with batchSize=N
// produce EXACTLY ONE HTTP POST with N values, not N separate requests.
func TestWrite_BatchSizeTrigger(t *testing.T) {
	mock := newLokiMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.LokiBatchSize = 3
	cfg.LokiFlushInterval = "1h" // disable the timer path; we want batch_size to fire.
	s := newTestSink(t, cfg)

	for i := 0; i < 3; i++ {
		if err := s.Write(context.Background(), newEvent()); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	if got := mock.getRequestCount(); got != 1 {
		t.Errorf("request count: got %d, want 1 (3 Writes with batchSize=3 must produce ONE POST)", got)
	}
	if got := mock.getTotalValueCount(); got != 3 {
		t.Errorf("total values across all requests: got %d, want 3 (the 3 buffered lines must be flushed together)", got)
	}
	if got := s.Stats().EventsWritten; got != 3 {
		t.Errorf("EventsWritten: got %d, want 3", got)
	}
}

// TestWrite_FlushIntervalTrigger — when batchSize is too large to fire,
// the flush_interval timer drives the POST. We use a short interval
// (50ms) and wait for the timer.
func TestWrite_FlushIntervalTrigger(t *testing.T) {
	mock := newLokiMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.LokiBatchSize = 100 // unreachable in this test
	cfg.LokiFlushInterval = "50ms"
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
	if got := mock.getTotalValueCount(); got != 1 {
		t.Errorf("total values: got %d, want 1", got)
	}
	if got := s.Stats().EventsWritten; got != 1 {
		t.Errorf("EventsWritten: got %d, want 1", got)
	}
}

// TestWrite_TimestampAsString — CRITICAL: Loki returns 400 if the
// timestamp in a values-tuple is a JSON number, not a string (Decision 2).
// We decode the body and check the actual JSON type of the timestamp
// element.
func TestWrite_TimestampAsString(t *testing.T) {
	mock := newLokiMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.LokiBatchSize = 1
	cfg.LokiFlushInterval = "1h"
	s := newTestSink(t, cfg)

	// Set a deterministic timestamp so the assertion is exact.
	ts := time.Unix(0, 1717777777000000000) // 2024-06-07T15:49:37Z + nanos
	ev := &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "test", "info", ts),
		Payload:  "x",
	}
	if err := s.Write(context.Background(), ev); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_, _, _, body := mock.lastHeaders()
	if len(body) == 0 {
		t.Fatal("mock did not record a body")
	}

	// Decode the body using a typed shape that mirrors what Loki expects.
	var parsed struct {
		Streams []struct {
			Stream map[string]string   `json:"stream"`
			Values [][]json.RawMessage `json:"values"`
		} `json:"streams"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("decode body: %v\nbody: %s", err, body)
	}
	if len(parsed.Streams) != 1 {
		t.Fatalf("streams: got %d, want 1", len(parsed.Streams))
	}
	if len(parsed.Streams[0].Values) != 1 {
		t.Fatalf("values: got %d, want 1", len(parsed.Streams[0].Values))
	}
	if len(parsed.Streams[0].Values[0]) != 2 {
		t.Fatalf("values[0] tuple length: got %d, want 2 (timestamp + line)", len(parsed.Streams[0].Values[0]))
	}

	// The actual assertion: index 0 is the timestamp and it must be a
	// JSON STRING, not a number. We detect by checking the leading
	// byte of the raw token — a string opens with `"`, a number with
	// a digit or `-`.
	tsToken := parsed.Streams[0].Values[0][0]
	if len(tsToken) == 0 {
		t.Fatal("timestamp token is empty")
	}
	if tsToken[0] != '"' {
		t.Fatalf("timestamp is NOT a JSON string (Loki would reject with 400); got raw token: %s", tsToken)
	}
	// Verify it parses to the original UnixNano and back to the same time.
	var tsStr string
	if err := json.Unmarshal(tsToken, &tsStr); err != nil {
		t.Fatalf("timestamp did not unmarshal as string: %v", err)
	}
	var tsInt int64
	if _, err := fmt.Sscan(tsStr, &tsInt); err != nil {
		t.Fatalf("timestamp string %q did not parse as int: %v", tsStr, err)
	}
	if tsInt != ts.UnixNano() {
		t.Errorf("timestamp value: got %d, want %d", tsInt, ts.UnixNano())
	}
}

// TestPostBatch_Gzip — when LokiGzip is true, the request carries
// Content-Encoding: gzip and the body gunzips to valid JSON.
func TestPostBatch_Gzip(t *testing.T) {
	mock := newLokiMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.LokiBatchSize = 1
	cfg.LokiFlushInterval = "1h"
	cfg.LokiGzip = true
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	encoding, _, _, body := mock.lastHeaders()
	if encoding != "gzip" {
		t.Errorf("Content-Encoding: got %q, want %q", encoding, "gzip")
	}
	if len(body) == 0 {
		t.Fatal("decoded body is empty — gzip was not decompressed by the mock")
	}
	// Body must be valid JSON (gunzip already happened in the mock handler).
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("gunzipped body is not valid JSON: %v\nbody: %s", err, body)
	}
	if _, ok := parsed["streams"]; !ok {
		t.Errorf("gunzipped JSON missing 'streams' key; got: %s", body)
	}
}

// TestPostBatch_BasicAuth — both username and password set → Authorization
// header is a proper Basic credential.
func TestPostBatch_BasicAuth(t *testing.T) {
	mock := newLokiMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.LokiBatchSize = 1
	cfg.LokiFlushInterval = "1h"
	cfg.LokiUsername = "instance-42"
	cfg.LokiPassword = "api-key-secret"
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_, auth, _, _ := mock.lastHeaders()
	if !strings.HasPrefix(auth, "Basic ") {
		t.Fatalf("Authorization: got %q, want prefix %q", auth, "Basic ")
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
	if err != nil {
		t.Fatalf("decode Basic credential: %v", err)
	}
	if got := string(decoded); got != "instance-42:api-key-secret" {
		t.Errorf("Basic credential: got %q, want %q", got, "instance-42:api-key-secret")
	}
}

// TestPostBatch_TenantID — LokiTenantID set → X-Scope-OrgID header matches.
func TestPostBatch_TenantID(t *testing.T) {
	mock := newLokiMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.LokiBatchSize = 1
	cfg.LokiFlushInterval = "1h"
	cfg.LokiTenantID = "tenant-abc-123"
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_, _, tenant, _ := mock.lastHeaders()
	if tenant != "tenant-abc-123" {
		t.Errorf("X-Scope-OrgID: got %q, want %q", tenant, "tenant-abc-123")
	}
}

// TestClose_FinalFlush — neither batch_size nor the timer is reached,
// but Close() must flush the buffered line before returning.
func TestClose_FinalFlush(t *testing.T) {
	mock := newLokiMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.LokiBatchSize = 100      // unreachable
	cfg.LokiFlushInterval = "1h" // unreachable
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
	if got := mock.getTotalValueCount(); got != 1 {
		t.Errorf("total values after Close: got %d, want 1", got)
	}
	if got := s.Stats().EventsWritten; got != 1 {
		t.Errorf("EventsWritten after Close: got %d, want 1", got)
	}
}

// TestClose_Idempotent — second Close must not panic, must not push
// duplicate data.
func TestClose_Idempotent(t *testing.T) {
	mock := newLokiMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.LokiBatchSize = 100
	cfg.LokiFlushInterval = "1h"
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

// TestManifest — static manifest fields match the mqtt test pattern.
func TestManifest(t *testing.T) {
	m := (&Sink{}).Manifest()
	if m.PluginID != "loki" {
		t.Errorf("PluginID: got %q, want %q", m.PluginID, "loki")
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
// increments Errors and Dropped but NOT EventsWritten.
func TestStats(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		mock := newLokiMock()
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		cfg.LokiBatchSize = 1
		cfg.LokiFlushInterval = "1h"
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
		mock := newLokiMock()
		mock.setStatusCode(http.StatusInternalServerError)
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		cfg.LokiBatchSize = 1
		cfg.LokiFlushInterval = "1h"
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
