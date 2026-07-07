//go:build integration

// ========================== Module: Loki Sink Integration Test (Task 9.6) ================
//   End-to-end test for the Loki HTTP push sink against a real Grafana Loki
//   instance (typically grafana/loki via docker, or any Loki reachable on
//   LOKI_URL). When Loki is unavailable, the test SKIPs rather than fails —
//   the absence of a Loki instance in a plain `go test ./...` run is
//   non-fatal (mirrors the precedent set by pkg/sink/mqtt/sink_integration_test.go).
//
//   WHAT THIS FILE EXERCISES:
//     1. NewSink constructs successfully against a real Loki URL (no network
//        I/O at construction time — see sink.go NewSink comment).
//     2. Write serializes the *plugin.Event via the injected Formatter,
//        buffers it, and (with batchSize=1) triggers an immediate POST
//        /loki/api/v1/push.
//     3. The pushed line is actually queryable back out of Loki via
//        GET /loki/api/v1/query_range — the true value of an integration
//        test over the unit tests in sink_test.go, which only assert
//        against our own httptest mock's understanding of the wire format.
//
//   ENVIRONMENT:
//     LOKI_URL is read from the environment; default is
//     "http://localhost:3100". Readiness probe hits Loki's own /ready
//     endpoint with a 1-second timeout before the test proceeds.
//
//   ISOLATION:
//     Each test run uses a unique "test_id" label (8 hex chars from
//     crypto/rand) alongside a fixed "job" label, so concurrent or
//     repeated runs never collide on the same log stream.
//
//   INDEXING LAG:
//     Loki's query path can lag ingestion by a small margin. The
//     verification step retries up to 5 times with a 500ms interval
//     before failing.

package loki

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// lokiURL returns the Loki base URL for integration tests, with a
// readiness probe. Returns ("", false) and expects t.SkipNow() from the
// caller when Loki is unreachable. Mirrors mqttSinkBrokerURL's env-var +
// probe convention.
func lokiURL(t *testing.T) (string, bool) {
	t.Helper()
	raw := os.Getenv("LOKI_URL")
	if raw == "" {
		raw = "http://localhost:3100"
	}
	if _, err := url.Parse(raw); err != nil {
		t.Skipf("LOKI_URL %q is malformed: %v", raw, err)
		return "", false
	}
	client := http.Client{Timeout: 1 * time.Second}
	resp, err := client.Get(raw + "/ready")
	if err != nil {
		t.Skipf("Loki at %q not reachable: %v", raw, err)
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Skipf("Loki at %q not ready: status %d", raw, resp.StatusCode)
		return "", false
	}
	return raw, true
}

// uniqueTestID returns an 8-hex-char random suffix so concurrent/repeated
// test runs never collide on the same Loki stream. Falls back to a
// nanosecond timestamp if crypto/rand is unavailable (mirrors
// uniqueSinkTopic's fallback in the mqtt integration test).
func uniqueTestID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// integrationFormatter returns a fixed, recognisable line — the test
// queries Loki for this exact string to confirm the push round-tripped.
type integrationFormatter struct {
	line string
}

func (f integrationFormatter) Format(_ *plugin.Event) ([]byte, error) {
	return []byte(f.line), nil
}

// lokiQueryResponse models the subset of Loki's /loki/api/v1/query_range
// response shape this test needs: one stream's worth of [timestamp, line]
// value pairs.
type lokiQueryResponse struct {
	Data struct {
		Result []struct {
			Values [][]string `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

// queryLoki runs a LogQL range query against Loki and returns the flat
// list of log lines across all matched streams. start/end are Unix-nano
// timestamps, matching what the sink itself sends in a push.
func queryLoki(ctx context.Context, baseURL, logql string, start, end int64) ([]string, error) {
	q := url.Values{}
	q.Set("query", logql)
	q.Set("start", fmt.Sprintf("%d", start))
	q.Set("end", fmt.Sprintf("%d", end))
	reqURL := baseURL + "/loki/api/v1/query_range?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http do: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	var parsed lokiQueryResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	var lines []string
	for _, stream := range parsed.Data.Result {
		for _, v := range stream.Values {
			if len(v) != 2 {
				continue
			}
			lines = append(lines, v[1])
		}
	}
	return lines, nil
}

// TestLokiSinkIntegration is the Task 9.6 base test. It constructs a real
// Sink against a live Loki instance, writes one event with batchSize=1
// (so the write flushes immediately), closes the sink, and then confirms
// the line is queryable back out of Loki via the query_range API — the
// genuine round-trip that the httptest-based unit tests in sink_test.go
// cannot provide (they only prove OUR mock accepted the payload, not
// that a real Loki does).
func TestLokiSinkIntegration(t *testing.T) {
	const testTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	baseURL, ok := lokiURL(t)
	if !ok {
		t.SkipNow()
	}

	testID := uniqueTestID()
	labels := map[string]string{
		"job":     "arx-core-integration-test",
		"test_id": testID,
	}
	wantLine := "loki-integration-marker-" + testID

	sink, err := NewSink(pkgsink.SinkConfig{
		Type:              "loki",
		LokiURL:           baseURL,
		LokiLabels:        labels,
		LokiBatchSize:     1,
		LokiFlushInterval: "1h", // unreachable; batchSize=1 drives the flush
	}, integrationFormatter{line: wantLine})
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	ev := &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "loki", "info", time.Now()),
		Payload:  "this-payload-should-be-ignored-by-the-formatter",
	}
	if err := sink.Write(ctx, ev); err != nil {
		t.Fatalf("sink.Write: %v", err)
	}

	// Stats: one successful Write must be reflected immediately (the
	// flush is synchronous inside Write when batchSize is reached).
	if stats := sink.Stats(); stats.EventsWritten != 1 {
		t.Errorf("Stats().EventsWritten = %d, want 1", stats.EventsWritten)
	}
	if stats := sink.Stats(); stats.Errors != 0 {
		t.Errorf("Stats().Errors = %d, want 0", stats.Errors)
	}

	// Query Loki for our unique stream. Retry to absorb ingestion→query
	// indexing lag.
	logql := fmt.Sprintf(`{job=%q,test_id=%q}`, labels["job"], labels["test_id"])
	start := time.Now().Add(-1 * time.Minute).UnixNano()
	end := time.Now().Add(1 * time.Minute).UnixNano()

	var lines []string
	const attempts = 5
	for i := 0; i < attempts; i++ {
		lines, err = queryLoki(ctx, baseURL, logql, start, end)
		if err == nil && len(lines) > 0 {
			break
		}
		if i < attempts-1 {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if err != nil {
		t.Fatalf("queryLoki: %v", err)
	}
	if len(lines) != 1 {
		t.Fatalf("query %s: got %d line(s), want 1 (lines: %v)", logql, len(lines), lines)
	}
	if lines[0] != wantLine {
		t.Errorf("queried line = %q, want %q (push must round-trip verbatim)", lines[0], wantLine)
	}
}
