//go:build integration

// ========================== Module: Splunk Sink Integration Test (Task 10.6) ============
//   End-to-end test for the Splunk HEC HTTP push sink against a real Splunk
//   instance (typically via the official splunk/splunk docker image, or any
//   Splunk with a configured HEC listener). When Splunk is unavailable, the
//   test SKIPs rather than fails — the absence of a Splunk instance in a
//   plain `go test ./...` run is non-fatal (mirrors the precedent set by
//   pkg/sink/loki/sink_integration_test.go and pkg/sink/mqtt/sink_integration_test.go).
//
//   WHAT THIS FILE EXERCISES:
//     1. NewSink constructs successfully against a real Splunk HEC URL (no
//        network I/O at construction time — see sink.go NewSink comment).
//     2. Write serializes the *plugin.Event via the injected Formatter,
//        buffers it, and (with batchSize=1) triggers an immediate POST
//        /services/collector/event.
//     3. The pushed batch is accepted by Splunk with a 2xx response and
//        sink.Stats() reflects one successful write (eventsWritten++ runs
//        after a successful postBatch — see sink.go flush).
//
//   ENVIRONMENT:
//     SPLUNK_HEC_URL    is read from the environment; default is
//                       "http://localhost:8088".
//     SPLUNK_HEC_TOKEN  is read from the environment. Unlike the URL, the
//                       HEC token has NO default — without it, even a
//                       reachable Splunk rejects every push with 403, so
//                       the test SKIPs cleanly when the token is unset
//                       (fail-soft, same spirit as the URL-unreachable
//                       skip path).
//     Readiness probe hits Splunk HEC's own /services/collector/health
//     endpoint with a 1-second timeout before the test proceeds. HEC's
//     health endpoint is unauthenticated by design — unlike the actual
//     event endpoint, it does not require a valid token. This makes it
//     the correct probe to call here: if a human operator can reach the
//     health endpoint, the sink is plausibly going to work; if not, the
//     whole environment is broken and there is no point attempting a
//     push.
//
//   ISOLATION:
//     Each test run uses a unique marker line ("splunk-integration-marker-<id>"
//     with an 8-hex-char crypto/rand suffix) plus a recognisable
//     source/sourceType pair, so a human debugging a real Splunk instance
//     later can find the test data easily via Splunk's search UI.
//
//   WHY NO SEARCH-BACK VERIFICATION:
//     Unlike Loki, this test does NOT attempt to query the event back out
//     of Splunk's REST search API. Two reasons:
//       (a) Splunk's REST search API requires session-based auth or
//           additional credentials beyond the HEC token — a
//           search-back assertion would couple this integration test to
//           a second credential surface the sink itself does not use.
//       (b) Indexing lag before a search would find the event is
//           unpredictable in CI / local contexts (1-30s depending on
//           bucket roll, transforms, queue load).
//     The push-path assertion (HTTP 2xx + sink.Stats().EventsWritten==1)
//     is the same level of confidence this project already accepts for
//     wire-format correctness — see pkg/sink/splunk/sink_test.go for the
//     httptest-mock counterpart, and the unit-level coverage of the JSON
//     event-stream body. HEC's own ack model treats a 2xx response as
//     authoritative for "the event entered the pipeline", so the
//     EventsWritten==1 assertion after a real 2xx is sufficient signal
//     that the push succeeded.

package splunk

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// splunkHECURL returns the Splunk HEC base URL for integration tests, with a
// readiness probe. Returns ("", false) and expects t.SkipNow() from the
// caller when Splunk HEC is unreachable. Mirrors the lokiURL helper shape
// in pkg/sink/loki/sink_integration_test.go, just pointed at HEC's
// /services/collector/health endpoint instead of Loki's /ready.
func splunkHECURL(t *testing.T) (string, bool) {
	t.Helper()
	raw := os.Getenv("SPLUNK_HEC_URL")
	if raw == "" {
		raw = "http://localhost:8088"
	}
	if _, err := url.Parse(raw); err != nil {
		t.Skipf("SPLUNK_HEC_URL %q is malformed: %v", raw, err)
		return "", false
	}
	// HEC's /services/collector/health is the documented, unauthenticated
	// health endpoint — see https://docs.splunk.com/Documentation/Splunk/latest/Data/TroubleshootHTTPEventCollector
	// (returns 200 with body {"text":"HEC is healthy","code":17} when up).
	client := http.Client{Timeout: 1 * time.Second}
	resp, err := client.Get(raw + "/services/collector/health")
	if err != nil {
		t.Skipf("Splunk HEC at %q not reachable: %v", raw, err)
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Skipf("Splunk HEC at %q not ready: status %d", raw, resp.StatusCode)
		return "", false
	}
	return raw, true
}

// uniqueTestID returns an 8-hex-char random suffix so concurrent/repeated
// test runs never collide on the same marker line. Falls back to a
// nanosecond timestamp if crypto/rand is unavailable (mirrors Loki's
// uniqueTestID in the loki integration test — duplicated rather than
// shared per the established cross-package precedent: tiny test-only
// helpers like this are kept inside each sink package to avoid
// creating a test-only import surface that production code would
// have to pretend is meaningful).
func uniqueTestID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// integrationFormatter returns a fixed, recognisable line — the marker
// the test stamps into HEC so a human debugging a real Splunk instance
// can grep the data later. Mirrors Loki's integrationFormatter shape.
type integrationFormatter struct {
	line string
}

func (f integrationFormatter) Format(_ *plugin.Event) ([]byte, error) {
	return []byte(f.line), nil
}

// TestSplunkSinkIntegration is the Task 10.6 base test. It constructs a
// real Sink against a live Splunk HEC endpoint, writes one event with
// batchSize=1 (so the write flushes immediately inside Write — see
// sink.go), closes the sink, and asserts that the post-conditions of a
// successful push are visible in the sink's own Stats. This is the
// genuine round-trip that the httptest-based unit tests in
// sink_test.go cannot provide (they only prove OUR mock accepted the
// payload, not that a real Splunk HEC does).
func TestSplunkSinkIntegration(t *testing.T) {
	const testTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	baseURL, ok := splunkHECURL(t)
	if !ok {
		t.SkipNow()
	}

	// HEC token has no default — if unset, skip with a clear message.
	// (Loki has no equivalent — its equivalent is the labels map, which
	// NewSink validates; HEC's auth credential is what gates pushes
	// here, so the analogous pre-check is env-var presence.)
	token := os.Getenv("SPLUNK_HEC_TOKEN")
	if token == "" {
		t.Skipf("SPLUNK_HEC_TOKEN is required for the integration test (HEC rejects every push with 403 without a token); set it to a valid HEC token to enable this test")
	}

	testID := uniqueTestID()
	wantLine := "splunk-integration-marker-" + testID

	sink, err := NewSink(pkgsink.SinkConfig{
		Type:                "splunk",
		SplunkURL:           baseURL,
		SplunkToken:         token,
		SplunkBatchSize:     1,
		SplunkFlushInterval: "1h", // unreachable; batchSize=1 drives the flush
		SplunkSourceType:    "arx-core-integration-test",
		SplunkSource:        "arx-core-integration-test",
	}, integrationFormatter{line: wantLine})
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	ev := &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "splunk", "info", time.Now()),
		Payload:  "this-payload-should-be-ignored-by-the-formatter",
	}
	if err := sink.Write(ctx, ev); err != nil {
		t.Fatalf("sink.Write: %v", err)
	}

	// Stats: one successful Write must be reflected immediately. With
	// batchSize=1, flush is synchronous inside Write (sink.go flush
	// runs before Write returns), and eventsWritten.Add runs only on
	// a successful 2xx postBatch — so a non-zero EventsWritten after
	// Write returns is direct evidence the push reached Splunk.
	if stats := sink.Stats(); stats.EventsWritten != 1 {
		t.Errorf("Stats().EventsWritten = %d, want 1", stats.EventsWritten)
	}
	if stats := sink.Stats(); stats.Errors != 0 {
		t.Errorf("Stats().Errors = %d, want 0", stats.Errors)
	}
}
