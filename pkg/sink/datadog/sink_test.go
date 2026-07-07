// ========================== Module: pkg/sink/datadog — Tests ================================
//   Unit tests for the Datadog Logs API v2 HTTP-push sink. The tests stand up
//   an httptest.Server that emulates POST {url}/api/v2/logs: it honours
//   Content-Encoding: gzip, decodes the body as a plain JSON ARRAY of log
//   objects (Datadog's framing — distinct from Loki's {"streams":[...]} envelope
//   and Splunk's concatenated-objects stream), records the request count, the
//   cumulative decoded-object count across all requests, the most recent
//   Content-Encoding / DD-API-KEY / Authorization headers, and the most recent
//   decoded array of log objects, then responds with 200 OK.
//
//   Why httptest and not a fake interface (mirrors the loki / splunk precedent):
//   the Datadog sink holds a *http.Client and points it at cfg.url. The natural
//   boundary is the network — replacing http.Client with an interface would
//   couple the production code to a test-only seam. httptest gives us a real
//   loopback server with no production code changes.
//
//   Why the body is a plain JSON array (the key difference from Splunk):
//   Datadog's POST /api/v2/logs expects a top-level array of log objects,
//   so json.Unmarshal(body, &[]map[string]any{}) works directly — no streaming
//   decoder is needed (compare with splunkMock, which uses json.Decoder in a
//   Decode-until-EOF loop to read concatenated top-level objects). This same
//   technique is reused by TestPostBatch_JSONArrayFraming to lock the framing
//   choice in independently of the mock's internal counters.
//
//   Coverage (mirrors Task 9.5 in flow 009 / Task 10.6 in flow 010 / TASKS.md):
//     - parseConfig: empty URL, empty API key, nil formatter (via NewSink),
//       bad scheme, batch_size > 1000 (Datadog's hard external limit).
//     - Write: batch_size triggers a single POST with N decoded objects.
//     - Write: flush_interval triggers a POST when batch_size is not reached.
//     - Write: timestamp is OMITTED when Envelope.Timestamp is zero, and is
//       included as integer milliseconds (UnixMilli) when non-zero
//       (opposite of Loki's mandatory string and Splunk's mandatory number).
//     - postBatch: the body is genuinely a JSON ARRAY — `[` prefix, `]`
//       suffix, decodes into []map[string]any with the expected length.
//     - postBatch: gzip path sets Content-Encoding and gunzip yields JSON.
//     - postBatch: "DD-API-KEY: <key>" custom header is set AND
//       "Authorization" is empty (Datadog's auth scheme is a custom header
//       only — no Basic, no Bearer, no Authorization).
//     - postBatch: static ddsource / ddtags / hostname / service are stamped
//       on every event; when none configured, NONE of the four keys appear
//       in the object.
//     - Close: final flush of any buffered lines (no batch_size, no timer).
//     - Close: idempotent (second Close is a no-op, no panic).
//     - Manifest: static PluginID/Role/InputType/OutputType.
//     - Stats: success increments EventsWritten; 500 from the mock increments
//       Errors and Dropped but NOT EventsWritten.
//
//   Integration tests against a real Datadog (testcontainers / docker) live in
//   pkg/sink/datadog/sink_integration_test.go and are gated by the
//   `-tags integration` build tag (mirrors the mqtt / loki / splunk convention).

package datadog

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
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

// datadogMock — httptest-backed fake of the Datadog Logs API v2
// POST {url}/api/v2/logs endpoint.
//
// Tracks every received request: total request count, cumulative decoded-object
// count (sum of len(lastObjects) across all requests), the most recent
// Content-Encoding / DD-API-KEY / Authorization headers, and the most recent
// raw body (post-decompression) and its decoded view as []map[string]any.
//
// Failure mode is controlled by statusCode (defaults to 200 — Datadog's
// typical success). Concurrency: the mock is safe for concurrent use. The
// sink's flushLoop and the test goroutine may both touch the server, so all
// mutable state sits behind a mutex.
type datadogMock struct {
	mu sync.Mutex

	requestCount     int
	totalObjectCount int

	lastContentEncoding string
	lastDDAPIKey        string
	lastAuthorization   string
	lastBody            []byte
	lastObjects         []map[string]any

	statusCode int
}

func newDatadogMock() *datadogMock {
	return &datadogMock{statusCode: http.StatusOK}
}

func (m *datadogMock) handler() http.Handler {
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

		// Datadog body is a plain JSON ARRAY of log objects — unlike
		// Splunk's concatenated framing, a single json.Unmarshal into
		// a slice works directly.
		var arr []map[string]any
		if err := json.Unmarshal(body, &arr); err != nil {
			http.Error(w, "json: "+err.Error(), http.StatusBadRequest)
			return
		}

		m.mu.Lock()
		m.requestCount++
		m.totalObjectCount += len(arr)
		m.lastContentEncoding = r.Header.Get("Content-Encoding")
		m.lastDDAPIKey = r.Header.Get("DD-API-KEY")
		m.lastAuthorization = r.Header.Get("Authorization")
		// Copy body and decoded view — the request buffer may be reused.
		m.lastBody = append([]byte(nil), body...)
		objs := make([]map[string]any, len(arr))
		for i, o := range arr {
			copyObj := make(map[string]any, len(o))
			for k, v := range o {
				copyObj[k] = v
			}
			objs[i] = copyObj
		}
		m.lastObjects = objs
		status := m.statusCode
		m.mu.Unlock()

		w.WriteHeader(status)
		_, _ = w.Write(nil)
	})
}

func (m *datadogMock) getRequestCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requestCount
}

func (m *datadogMock) getTotalObjectCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.totalObjectCount
}

// lastHeadersAndBody returns the most recent Content-Encoding, DD-API-KEY,
// Authorization, raw body, and decoded log-objects. The body and object
// slices are copied so the caller can use them after subsequent requests.
func (m *datadogMock) lastHeadersAndBody() (encoding, ddAPIKey, auth string, body []byte, objs []map[string]any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	encoding = m.lastContentEncoding
	ddAPIKey = m.lastDDAPIKey
	auth = m.lastAuthorization
	body = append([]byte(nil), m.lastBody...)
	if m.lastObjects != nil {
		objs = make([]map[string]any, len(m.lastObjects))
		for i, o := range m.lastObjects {
			copyObj := make(map[string]any, len(o))
			for k, v := range o {
				copyObj[k] = v
			}
			objs[i] = copyObj
		}
	}
	return
}

// setStatusCode flips the mock to return a custom status (e.g. 500 for the
// failed-flush subtest). Caller should ensure no request is in flight.
func (m *datadogMock) setStatusCode(code int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusCode = code
}

// baseCfg returns a minimal valid SinkConfig pointing at srv.URL. Tests
// that exercise auth / gzip / static-fields / batching override specific
// fields.
func baseCfg(srvURL string) pkgsink.SinkConfig {
	return pkgsink.SinkConfig{
		Type:          "datadog",
		DatadogURL:    srvURL,
		DatadogAPIKey: "test-api-key",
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
// Note: empty_api_key REPLACES Splunk's empty_token — Datadog has no
// equivalent of HEC's "Authorization: Splunk <token>"; the API key is sent
// as the custom header "DD-API-KEY".
func TestNewSink_RequiredFields(t *testing.T) {
	t.Run("empty_url", func(t *testing.T) {
		cfg := pkgsink.SinkConfig{
			Type:          "datadog",
			DatadogURL:    "",
			DatadogAPIKey: "x",
		}
		if _, err := NewSink(cfg, staticFormatter{out: []byte("x")}); err == nil {
			t.Fatal("expected error for empty DatadogURL, got nil")
		}
	})

	t.Run("empty_api_key", func(t *testing.T) {
		cfg := pkgsink.SinkConfig{
			Type:          "datadog",
			DatadogURL:    "http://localhost:8088",
			DatadogAPIKey: "",
		}
		if _, err := NewSink(cfg, staticFormatter{out: []byte("x")}); err == nil {
			t.Fatal("expected error for empty DatadogAPIKey, got nil")
		}
	})

	t.Run("nil_formatter", func(t *testing.T) {
		cfg := pkgsink.SinkConfig{
			Type:          "datadog",
			DatadogURL:    "http://localhost:8088",
			DatadogAPIKey: "x",
		}
		if _, err := NewSink(cfg, nil); err == nil {
			t.Fatal("expected error for nil formatter, got nil")
		}
	})

	t.Run("bad_scheme", func(t *testing.T) {
		// parseConfig rejects URLs without http:// or https://.
		cfg := pkgsink.SinkConfig{
			Type:          "datadog",
			DatadogURL:    "tcp://localhost:8088",
			DatadogAPIKey: "x",
		}
		if _, err := NewSink(cfg, staticFormatter{out: []byte("x")}); err == nil {
			t.Fatal("expected error for non-http(s) scheme, got nil")
		}
	})
}

// TestWrite_BatchSizeTrigger — KEY invariant: N Writes with batchSize=N
// produce EXACTLY ONE HTTP POST containing N decoded log objects, not N
// separate requests.
func TestWrite_BatchSizeTrigger(t *testing.T) {
	mock := newDatadogMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.DatadogBatchSize = 3
	cfg.DatadogFlushInterval = "1h" // disable the timer path; we want batch_size to fire.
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
	mock := newDatadogMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.DatadogBatchSize = 100 // unreachable in this test
	cfg.DatadogFlushInterval = "50ms"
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

// TestPostBatch_JSONArrayFraming — locks in Datadog's framing choice: the
// request body is a JSON ARRAY of log objects, NOT Splunk-style concatenated
// objects and NOT Loki's {"streams":[...]} envelope. We verify two things
// independently of the mock's internal counters:
//
//  1. The raw captured body MUST start with `[` and end with `]` (after
//     trimming whitespace) — proving the body is array-wrapped, not a
//     stream of standalone values (Splunk-style would start with `{`).
//
//  2. json.Unmarshal into []map[string]any MUST succeed with exactly 2
//     elements — proving the body genuinely decodes as a 2-object array.
func TestPostBatch_JSONArrayFraming(t *testing.T) {
	mock := newDatadogMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.DatadogBatchSize = 2
	cfg.DatadogFlushInterval = "1h"
	s := newTestSink(t, cfg)

	for i := 0; i < 2; i++ {
		if err := s.Write(context.Background(), newEvent()); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	_, _, _, body, _ := mock.lastHeadersAndBody()
	if len(body) == 0 {
		t.Fatal("mock did not record a body")
	}

	// (1) The body, after trimming whitespace, MUST start with `[` and
	// end with `]` — this is the structural assertion that distinguishes
	// Datadog's array framing from Splunk's concatenated-object framing
	// (which would start with `{`).
	trimmed := bytes.TrimSpace(body)
	if !bytes.HasPrefix(trimmed, []byte("[")) {
		t.Fatalf("body does not start with '['; Datadog requires a JSON ARRAY (Decision 8). body: %s", body)
	}
	if !bytes.HasSuffix(trimmed, []byte("]")) {
		t.Fatalf("body does not end with ']'; Datadog requires a JSON ARRAY (Decision 8). body: %s", body)
	}

	// (2) The same body, fed through json.Unmarshal as []map[string]any,
	// MUST yield exactly 2 elements — proving the body genuinely decodes
	// as a 2-object array.
	var arr []map[string]any
	if err := json.Unmarshal(body, &arr); err != nil {
		t.Fatalf("body did not unmarshal as []map[string]any: %v\nbody: %s", err, body)
	}
	if len(arr) != 2 {
		t.Errorf("unmarshalled object count: got %d, want 2", len(arr))
	}
}

// TestWrite_TimestampOmittedWhenZero — CRITICAL: Datadog's "timestamp" field
// is OPTIONAL. When Envelope.Timestamp is the zero value, the sink MUST
// OMIT the "timestamp" key entirely (not emit 0, which Datadog would
// interpret as 1970-01-01T00:00:00.000Z). This is the opposite of Loki
// (mandatory string) and Splunk (mandatory number): Datadog's is optional
// and must be omitted, not zero-valued.
func TestWrite_TimestampOmittedWhenZero(t *testing.T) {
	mock := newDatadogMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.DatadogBatchSize = 1
	cfg.DatadogFlushInterval = "1h"
	s := newTestSink(t, cfg)

	// Envelope.Timestamp is the zero value time.Time{}.
	ev := &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "test", "info", time.Time{}),
		Payload:  "x",
	}
	if err := s.Write(context.Background(), ev); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_, _, _, _, objs := mock.lastHeadersAndBody()
	if len(objs) != 1 {
		t.Fatalf("decoded-object count: got %d, want 1", len(objs))
	}
	if _, ok := objs[0]["timestamp"]; ok {
		t.Errorf("object MUST NOT contain a 'timestamp' key when Envelope.Timestamp is zero (Datadog would interpret 0 as the Unix epoch); got: %v", objs[0])
	}
}

// TestWrite_TimestampPresentWhenNonZero — when Envelope.Timestamp is non-zero,
// the sink MUST include "timestamp" as UnixMilli() (integer milliseconds —
// no fractional-second ambiguity like Splunk's case, so an exact equality
// check is correct here). encoding/json decodes JSON numbers into float64 by
// default for `any` targets, so we compare the decoded float64 to the
// expected int64 cast back — safe for integer millisecond values (well
// below 2^53).
func TestWrite_TimestampPresentWhenNonZero(t *testing.T) {
	mock := newDatadogMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.DatadogBatchSize = 1
	cfg.DatadogFlushInterval = "1h"
	s := newTestSink(t, cfg)

	// Deterministic timestamp: 2024-06-07T15:49:37Z (no nanos, keeps
	// the millisecond value an exact round number).
	ts := time.Unix(1717777777, 0)
	ev := &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "test", "info", ts),
		Payload:  "x",
	}
	if err := s.Write(context.Background(), ev); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_, _, _, _, objs := mock.lastHeadersAndBody()
	if len(objs) != 1 {
		t.Fatalf("decoded-object count: got %d, want 1", len(objs))
	}
	raw, ok := objs[0]["timestamp"]
	if !ok {
		t.Fatalf("object missing 'timestamp' key; got: %v", objs[0])
	}
	// encoding/json decodes JSON numbers into float64 for `any` targets.
	gotMillis, ok := raw.(float64)
	if !ok {
		t.Fatalf("'timestamp' did not decode to float64; got %T (raw: %v)", raw, raw)
	}
	wantMillis := float64(ts.UnixMilli())
	if gotMillis != wantMillis {
		t.Errorf("'timestamp' value: got %v, want %v (exact integer-millisecond match expected)", gotMillis, wantMillis)
	}
}

// TestPostBatch_Gzip — when DatadogGzip is true, the request carries
// Content-Encoding: gzip and the body gunzips to a JSON array of log
// objects (decodable as []map[string]any with the expected length).
func TestPostBatch_Gzip(t *testing.T) {
	mock := newDatadogMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.DatadogBatchSize = 1
	cfg.DatadogFlushInterval = "1h"
	cfg.DatadogGzip = true
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	encoding, _, _, body, _ := mock.lastHeadersAndBody()
	if encoding != "gzip" {
		t.Errorf("Content-Encoding: got %q, want %q", encoding, "gzip")
	}
	if len(body) == 0 {
		t.Fatal("decoded body is empty — gzip was not decompressed by the mock")
	}
	// The post-decompression body must decode as a JSON array of 1 log
	// object (the Datadog array framing).
	var arr []map[string]any
	if err := json.Unmarshal(body, &arr); err != nil {
		t.Fatalf("gunzipped body is not a valid JSON array: %v\nbody: %s", err, body)
	}
	if len(arr) != 1 {
		t.Errorf("gunzipped array length: got %d, want 1", len(arr))
	}
}

// TestPostBatch_DDAPIKeyHeader — Datadog-specific auth: the custom
// "DD-API-KEY" header is set with the configured API key, AND the
// standard "Authorization" header is explicitly empty (Datadog's auth
// scheme is a custom header only — no Basic, no Bearer, no Authorization).
// Guards against an accidental copy-paste of Splunk's "Authorization:
// Splunk <token>" or Loki's Basic-Auth logic.
func TestPostBatch_DDAPIKeyHeader(t *testing.T) {
	mock := newDatadogMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	const apiKey = "dd-api-key-test-xyz"
	cfg := baseCfg(srv.URL)
	cfg.DatadogAPIKey = apiKey
	cfg.DatadogBatchSize = 1
	cfg.DatadogFlushInterval = "1h"
	s := newTestSink(t, cfg)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}

	_, ddAPIKey, auth, _, _ := mock.lastHeadersAndBody()
	if ddAPIKey != apiKey {
		t.Errorf("DD-API-KEY: got %q, want %q (Datadog requires the custom 'DD-API-KEY' header, not Basic/Bearer/Authorization)", ddAPIKey, apiKey)
	}
	if auth != "" {
		t.Errorf("Authorization header MUST be empty for Datadog; got %q (Datadog's auth scheme is a custom header only)", auth)
	}
	if strings.HasPrefix(ddAPIKey, "Basic ") || strings.HasPrefix(ddAPIKey, "Bearer ") || strings.HasPrefix(ddAPIKey, "Splunk ") {
		t.Errorf("DD-API-KEY uses wrong scheme: got %q", ddAPIKey)
	}
}

// TestPostBatch_StaticFields — Datadog-specific static fields. The log
// object supports optional "ddsource" / "ddtags" / "hostname" / "service"
// keys. When configured in SinkConfig, every event carries them; when none
// are configured, NONE of the four keys appear in the object (omitted, not
// empty-string — that is the whole point of the omission logic in
// buildLogObject).
//
// "ddtags" is sent as a single configured string (Datadog's own format —
// the API itself splits on commas), NOT pre-split into a map.
func TestPostBatch_StaticFields(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		mock := newDatadogMock()
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		cfg.DatadogSource = "arxsentinel"
		cfg.DatadogTags = "env:prod,team:sre"
		cfg.DatadogHostname = "edge-1"
		cfg.DatadogService = "core-api"
		cfg.DatadogBatchSize = 1
		cfg.DatadogFlushInterval = "1h"
		s := newTestSink(t, cfg)

		if err := s.Write(context.Background(), newEvent()); err != nil {
			t.Fatalf("Write: %v", err)
		}

		_, _, _, _, objs := mock.lastHeadersAndBody()
		if len(objs) != 1 {
			t.Fatalf("decoded-object count: got %d, want 1", len(objs))
		}
		obj := objs[0]
		want := map[string]string{
			"ddsource": "arxsentinel",
			"ddtags":   "env:prod,team:sre",
			"hostname": "edge-1",
			"service":  "core-api",
		}
		for k, v := range want {
			got, ok := obj[k]
			if !ok {
				t.Errorf("object missing key %q; got: %v", k, obj)
				continue
			}
			gotStr, ok := got.(string)
			if !ok {
				t.Errorf("key %q: got %T, want string (raw: %v)", k, got, got)
				continue
			}
			if gotStr != v {
				t.Errorf("key %q: got %q, want %q", k, gotStr, v)
			}
		}
	})

	t.Run("none_configured", func(t *testing.T) {
		mock := newDatadogMock()
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		// All four static fields deliberately unset.
		cfg.DatadogBatchSize = 1
		cfg.DatadogFlushInterval = "1h"
		s := newTestSink(t, cfg)

		if err := s.Write(context.Background(), newEvent()); err != nil {
			t.Fatalf("Write: %v", err)
		}

		_, _, _, _, objs := mock.lastHeadersAndBody()
		if len(objs) != 1 {
			t.Fatalf("decoded-object count: got %d, want 1", len(objs))
		}
		obj := objs[0]
		for _, k := range []string{"ddsource", "ddtags", "hostname", "service"} {
			if v, ok := obj[k]; ok {
				t.Errorf("key %q should be OMITTED when not configured, but appears in object (raw: %v)", k, v)
			}
		}
	})
}

// TestClose_FinalFlush — neither batch_size nor the timer is reached,
// but Close() must flush the buffered line before returning.
func TestClose_FinalFlush(t *testing.T) {
	mock := newDatadogMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.DatadogBatchSize = 100      // unreachable
	cfg.DatadogFlushInterval = "1h" // unreachable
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
	mock := newDatadogMock()
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	cfg := baseCfg(srv.URL)
	cfg.DatadogBatchSize = 100
	cfg.DatadogFlushInterval = "1h"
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

// TestManifest — static manifest fields match the loki / splunk test
// pattern. PluginID distinguishes this sink from its peers.
func TestManifest(t *testing.T) {
	m := (&Sink{}).Manifest()
	if m.PluginID != "datadog" {
		t.Errorf("PluginID: got %q, want %q", m.PluginID, "datadog")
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
// matches the loki / splunk sinks exactly (mirrors Task 9.5).
func TestStats(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		mock := newDatadogMock()
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		cfg.DatadogBatchSize = 1
		cfg.DatadogFlushInterval = "1h"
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
		mock := newDatadogMock()
		mock.setStatusCode(http.StatusInternalServerError)
		srv := httptest.NewServer(mock.handler())
		defer srv.Close()

		cfg := baseCfg(srv.URL)
		cfg.DatadogBatchSize = 1
		cfg.DatadogFlushInterval = "1h"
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

// TestParseConfig_BatchSizeOver1000Rejected — exercises parseConfig
// directly (not NewSink/Write), confirming DatadogBatchSize=1001 produces
// an error from parseConfig containing the text "exceeds Datadog limit of
// 1000" — this locks in Decision 10's hard external limit (Datadog's
// POST /api/v2/logs accepts at most 1000 objects per request).
//
// parseConfig is unexported but reachable from this same-package test file.
func TestParseConfig_BatchSizeOver1000Rejected(t *testing.T) {
	cfg := pkgsink.SinkConfig{
		Type:             "datadog",
		DatadogURL:       "http://localhost:8088",
		DatadogAPIKey:    "x",
		DatadogBatchSize: 1001,
	}
	_, err := parseConfig(cfg)
	if err == nil {
		t.Fatal("parseConfig: expected error for DatadogBatchSize=1001, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds Datadog limit of 1000") {
		t.Errorf("parseConfig error: got %q, want it to contain %q", err.Error(), "exceeds Datadog limit of 1000")
	}
}

// Confirm at compile time that staticFormatter satisfies format.Formatter.
// Catches drift if the interface gains methods.
var _ format.Formatter = staticFormatter{}
