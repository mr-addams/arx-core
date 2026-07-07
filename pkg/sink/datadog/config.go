// ========================== Datadog sink: config ==========================
//
// Parsing and validation of the Datadog sink configuration.
//
// Task 10.9 (Flow 010). This file is data shape only: it turns
// pkgsink.SinkConfig into a normalized parsedConfig and catches
// configuration errors before the sink starts sending HTTP requests.
//
// Decisions that affect the contents of this file:
//   • Decision 10  — maxBatchSize = 1000 (Datadog's external limit on
//     POST /api/v2/logs). Exceeding it → parseConfig error, not a clamp
//     and not a silent split. The error message names the limit explicitly.
//   • Decision 11  — DatadogGzip defaults to false (operator opt-in),
//     parity with Loki/Splunk. Datadog recommends gzip, but this is a
//     deliberate decision: compatibility with the operator's existing
//     configs and predictable traffic.
//   • Decision 13  — the URL is set as a whole (including the regional
//     host), the parser only checks the http:// or https:// prefix.
//
// NOT here:
//   • HTTP/network logic (Task 10.10).
//   • Sink registration in the registry (Task 10.10).
//   • README (separate task).
//
// Coupled TLS fields: DatadogTLSCert ↔ DatadogTLSKey (both or neither),
// DatadogCACert is independent. Same scheme as in loki/config.go and
// splunk/config.go.
//
// The DatadogTags field is stored as a single comma-separated string
// ("env:prod,team:sre") — this is Datadog's own format for ddtags.
// In sink.go it will be copied into the log object's ddtags field
// as-is; splitting it into a map/slice is Datadog API's concern, not ours.

package datadog

import (
	"fmt"
	"strings"
	"time"

	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// -------------------------- Constants ---------------------------------

const (
	// defaultBatchSize is used when the operator hasn't set
	// DatadogBatchSize. 100 matches Splunk's default
	// (see splunk/config.go) and is a reasonable trade-off between
	// latency and per-request overhead.
	defaultBatchSize = 100

	// defaultFlushInterval is the batch flush period when the operator
	// hasn't set DatadogFlushInterval. 5 seconds matches Splunk.
	defaultFlushInterval = 5 * time.Second

	// maxBatchSize is Datadog's hard external limit: POST /api/v2/logs
	// accepts at most 1000 objects per request (see Datadog API
	// docs, /api/v2/logs endpoint). Exceeding the limit would result in
	// an HTTP 400 from Datadog; it's better to catch this at startup as
	// a configuration error (Decision 10) than to silently split the
	// batch across multiple POSTs and lose atomicity.
	maxBatchSize = 1000
)

// -------------------------- Parsed config ---------------------------

// parsedConfig is the internal normalized form of the Datadog sink
// configuration. Parsed once at sink startup from pkgsink.SinkConfig;
// passed by pointer throughout the sink logic afterwards.
type parsedConfig struct {
	url           string
	apiKey        string
	source        string
	tags          string
	hostname      string
	service       string
	batchSize     int
	flushInterval time.Duration
	gzip          bool
	tlsCert       string
	tlsKey        string
	caCert        string
}

// -------------------------- Parsing ---------------------------------------

// parseConfig turns pkgsink.SinkConfig (a flat struct with the
// Datadog* fields from registry.go) into a normalized *parsedConfig
// and validates the required fields.
//
// Field semantics and error messages mirror splunk/config.go and
// loki/config.go: the "datadog sink: " prefix, references to the
// specific config field, wording clear to the operator.
func parseConfig(cfg pkgsink.SinkConfig) (*parsedConfig, error) {
	// --- URL: required + valid scheme.
	if cfg.DatadogURL == "" {
		return nil, fmt.Errorf("datadog sink: datadog_url is required")
	}
	if !strings.HasPrefix(cfg.DatadogURL, "http://") && !strings.HasPrefix(cfg.DatadogURL, "https://") {
		return nil, fmt.Errorf("datadog sink: datadog_url %q must start with http:// or https://", cfg.DatadogURL)
	}

	// --- API key: required. Datadog rejects every request without a
	// valid DD-API-KEY (HTTP 403), so an empty key means a sink that's
	// guaranteed not to work.
	if cfg.DatadogAPIKey == "" {
		return nil, fmt.Errorf("datadog sink: datadog_api_key is required")
	}

	// --- BatchSize: 0 → default, < 0 → error, > maxBatchSize → error
	// (Decision 10: an error with an explicit message, not a silent split).
	batchSize := cfg.DatadogBatchSize
	switch {
	case batchSize == 0:
		batchSize = defaultBatchSize
	case batchSize < 0:
		return nil, fmt.Errorf("datadog sink: datadog_batch_size must be >= 0 (0 = use default %d), got %d", defaultBatchSize, batchSize)
	case batchSize > maxBatchSize:
		return nil, fmt.Errorf("datadog sink: datadog_batch_size %d exceeds Datadog limit of 1000 logs per request; configure <= 1000", batchSize)
	}

	// --- FlushInterval: empty → default, otherwise time.ParseDuration.
	// Unlike batch_size, the parse error is propagated as-is
	// (time.ParseDuration gives clear messages: "time: invalid
	// duration \"5x\""), the "datadog sink: " prefix is added by the
	// wrapper. Parity with splunk/loki: we do NOT check d <= 0 —
	// time.ParseDuration will formally accept "0" and "-1s", but in the
	// runtime loop this results in an immediate write on the first event
	// / no wait, which matches the behavior of the existing sinks. If
	// this rule is ever needed, add it in sync across all three sinks.
	flushInterval := defaultFlushInterval
	if cfg.DatadogFlushInterval != "" {
		d, err := time.ParseDuration(cfg.DatadogFlushInterval)
		if err != nil {
			return nil, fmt.Errorf("datadog sink: datadog_flush_interval %q is not a valid duration: %w", cfg.DatadogFlushInterval, err)
		}
		flushInterval = d
	}

	// --- TLS: coupled fields, both or neither. CACert is independent.
	// Same check as in loki/config.go and splunk/config.go.
	if (cfg.DatadogTLSCert == "") != (cfg.DatadogTLSKey == "") {
		return nil, fmt.Errorf("datadog sink: both datadog_tls_cert and datadog_tls_key must be set together, or neither")
	}

	return &parsedConfig{
		url:           cfg.DatadogURL,
		apiKey:        cfg.DatadogAPIKey,
		source:        cfg.DatadogSource,
		tags:          cfg.DatadogTags,
		hostname:      cfg.DatadogHostname,
		service:       cfg.DatadogService,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		gzip:          cfg.DatadogGzip,
		tlsCert:       cfg.DatadogTLSCert,
		tlsKey:        cfg.DatadogTLSKey,
		caCert:        cfg.DatadogCACert,
	}, nil
}
