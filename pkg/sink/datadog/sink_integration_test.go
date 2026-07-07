//go:build integration

// ========================== Module: Datadog Sink Integration Test (Task 10.13) ===========
//   End-to-end test for the Datadog HTTP push sink against a real Datadog
//   log-intake endpoint (typically http-intake.logs.datadoghq.com or one of
//   its regional variants — see Datadog's "Log Collection" / "Site
//   Endpoints" documentation). When the environment is not configured for
//   a real Datadog push, the test SKIPs rather than fails — the absence of
//   valid Datadog credentials in a plain `go test ./...` run is non-fatal
//   (mirrors the precedent set by pkg/sink/loki/sink_integration_test.go,
//   pkg/sink/splunk/sink_integration_test.go, and pkg/sink/mqtt/sink_integration_test.go).
//
//   WHAT THIS FILE EXERCISES:
//     1. NewSink constructs successfully against a real Datadog URL (no
//        network I/O at construction time — see sink.go NewSink comment).
//     2. Write serializes the *plugin.Event via the injected Formatter,
//        buffers it, and (with batchSize=1) triggers an immediate POST
//        /api/v2/logs.
//     3. The pushed batch is accepted by Datadog with a 2xx response and
//        sink.Stats() reflects one successful write (eventsWritten++ runs
//        after a successful postBatch — see sink.go flush).
//
//   ENVIRONMENT:
//     DATADOG_URL       is read from the environment. NO default — unlike
//                       Loki (which defaults to http://localhost:3100) or
//                       Splunk (which defaults to http://localhost:8088),
//                       Datadog has no meaningful local-dev endpoint. The
//                       real intake is a cloud-only SaaS host
//                       (http-intake.logs.datadoghq.com and its regional
//                       variants), so an unset DATADOG_URL cannot be
//                       defaulted to anything useful — it would either
//                       resolve to nothing or, worse, hit the public
//                       endpoint with no operator intent. The test
//                       therefore SKIPs cleanly when the variable is unset.
//     DATADOG_API_KEY   is read from the environment. NO default — Datadog
//                       rejects every push with 403 without a valid
//                       DD-API-KEY, so the test SKIPs cleanly when the
//                       variable is unset (parity with Splunk's
//                       SPLUNK_HEC_TOKEN no-default behavior, see
//                       pkg/sink/splunk/sink_integration_test.go).
//
//   READINESS MODEL — IMPORTANT (correction vs. earlier flow draft):
//     Earlier drafts of this flow (DECISIONS.md / TASKS.md) suggested
//     probing {DATADOG_URL}/api/v1/validate as a readiness check before
//     the test proceeds. This is INCORRECT and is deliberately not
//     implemented here: /api/v1/validate lives on Datadog's MAIN API host
//     (api.datadoghq.com and its regional variants), which is a DIFFERENT
//     hostname from the LOG INTAKE host our sink actually talks to
//     (http-intake.logs.datadoghq.com and its regional variants — the
//     value of DATADOG_URL). Probing {DATADOG_URL}/api/v1/validate would
//     hit the wrong host and 404 even when the environment is correctly
//     configured, defeating the whole point of a readiness check. Unlike
//     Loki's /ready or Splunk HEC's /services/collector/health, the
//     Datadog log-intake host has no dedicated, documented health/ready
//     endpoint — it is a cloud-only SaaS intake with no local-dev
//     equivalent. The skip-on-missing-env-vars model is the honest
//     replacement: it does not pretend to verify connectivity, and the
//     actual sink.Write call inside the test IS the connectivity/
//     reachability check — if the real Datadog intake is unreachable or
//     the API key is invalid, Write returns an error and the test
//     correctly t.Fatalf's. That is a genuine failure worth surfacing
//     once the operator has explicitly opted in by setting both env
//     vars, and is more useful than a fake-green "ready" check.
//
//   ISOLATION:
//     Each test run uses a unique marker line
//     ("datadog-integration-marker-<id>" with an 8-hex-char crypto/rand
//     suffix) plus a recognisable ddsource value
//     ("arx-core-integration-test"), so a human debugging a real Datadog
//     account can find the test data easily via the source facet in
//     Datadog's Logs UI.
//
//   WHY NO SEARCH-BACK VERIFICATION:
//     Unlike Loki, this test does NOT attempt to query the event back
//     out of Datadog's Logs Search API. Two reasons (parity with
//     pkg/sink/splunk/sink_integration_test.go, where the same
//     rationale applies to Splunk's REST search):
//       (a) Datadog's Logs Search API requires an Application Key — a
//           SEPARATE credential from the API Key this sink uses
//           (DD-API-KEY). Adding a search-back assertion would couple
//           this integration test to a second credential surface the
//           sink itself does not use, forcing operators to provision
//           two secrets just to run the push test.
//       (b) Indexing lag before a search would find the event is
//           unpredictable in CI / local contexts (Datadog's
//           ingestion-to-searchable window is documented as typically
//           a few seconds, but varies with region, account load, and
//           tenant-side indexing configuration).
//     The push-path assertion (HTTP 2xx + sink.Stats().EventsWritten==1)
//     is the same level of confidence this project already accepts for
//     wire-format correctness — see pkg/sink/datadog/sink_test.go for
//     the httptest-mock counterpart, and the unit-level coverage of
//     the JSON-array body. Datadog's intake treats a 2xx response as
//     authoritative for "the event entered the pipeline", so the
//     EventsWritten==1 assertion after a real 2xx is sufficient signal
//     that the push succeeded.

package datadog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// uniqueTestID returns an 8-hex-char random suffix so concurrent/repeated
// test runs never collide on the same marker line. Falls back to a
// nanosecond timestamp if crypto/rand is unavailable (mirrors Loki's
// uniqueTestID in the loki integration test and Splunk's in the splunk
// integration test — duplicated rather than shared per the established
// cross-package precedent: tiny test-only helpers like this are kept
// inside each sink package to avoid creating a test-only import
// surface that production code would have to pretend is meaningful).
func uniqueTestID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// integrationFormatter returns a fixed, recognisable line — the marker
// the test stamps into the Datadog log object so a human debugging a
// real Datadog account can find the test data later via the
// "datadog-integration-marker-" prefix in the Logs search UI. Mirrors
// Loki's and Splunk's integrationFormatter shape.
type integrationFormatter struct {
	line string
}

func (f integrationFormatter) Format(_ *plugin.Event) ([]byte, error) {
	return []byte(f.line), nil
}

// TestDatadogSinkIntegration is the Task 10.13 base test. It
// constructs a real Sink against a live Datadog log-intake endpoint,
// writes one event with batchSize=1 (so the write flushes immediately
// inside Write — see sink.go), closes the sink, and asserts that the
// post-conditions of a successful push are visible in the sink's own
// Stats. This is the genuine round-trip that the httptest-based unit
// tests in sink_test.go cannot provide (they only prove OUR mock
// accepted the payload, not that a real Datadog intake does).
func TestDatadogSinkIntegration(t *testing.T) {
	const testTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	// Skip model: both env vars are required. Unlike Loki (defaults
	// to localhost:3100 and probes /ready) or Splunk (defaults to
	// localhost:8088 and probes /services/collector/health), the
	// Datadog log intake is a cloud-only SaaS with no local-dev
	// equivalent and no dedicated health endpoint — see the file-
	// level READINESS MODEL comment above for the full rationale
	// and the reasoning behind deliberately NOT probing
	// /api/v1/validate.
	ddURL := os.Getenv("DATADOG_URL")
	if ddURL == "" {
		t.Skipf("DATADOG_URL is required for the integration test (Datadog has no local-dev log-intake equivalent; supply the real regional intake URL, e.g. https://http-intake.logs.datadoghq.com) to enable this test")
	}
	ddAPIKey := os.Getenv("DATADOG_API_KEY")
	if ddAPIKey == "" {
		t.Skipf("DATADOG_API_KEY is required for the integration test (Datadog rejects every push with 403 without a valid DD-API-KEY); set it to a valid Datadog API key to enable this test")
	}

	testID := uniqueTestID()
	wantLine := "datadog-integration-marker-" + testID

	sink, err := NewSink(pkgsink.SinkConfig{
		Type:                 "datadog",
		DatadogURL:           ddURL,
		DatadogAPIKey:        ddAPIKey,
		DatadogBatchSize:     1,    // immediate flush inside Write
		DatadogFlushInterval: "1h", // unreachable; batchSize=1 drives the flush
		DatadogSource:        "arx-core-integration-test",
	}, integrationFormatter{line: wantLine})
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	defer sink.Close()

	ev := &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "datadog", "info", time.Now()),
		Payload:  "this-payload-should-be-ignored-by-the-formatter",
	}
	if err := sink.Write(ctx, ev); err != nil {
		t.Fatalf("sink.Write: %v", err)
	}

	// Stats: one successful Write must be reflected immediately. With
	// batchSize=1, flush is synchronous inside Write (sink.go flush
	// runs before Write returns), and eventsWritten.Add runs only on
	// a successful 2xx postBatch — so a non-zero EventsWritten after
	// Write returns is direct evidence the push reached Datadog's
	// intake.
	if stats := sink.Stats(); stats.EventsWritten != 1 {
		t.Errorf("Stats().EventsWritten = %d, want 1", stats.EventsWritten)
	}
	if stats := sink.Stats(); stats.Errors != 0 {
		t.Errorf("Stats().Errors = %d, want 0", stats.Errors)
	}
}
