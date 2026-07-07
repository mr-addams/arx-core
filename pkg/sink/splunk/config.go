// ========================== Module: pkg/sink/splunk — Configuration ======================
//   Parses and validates Splunk HEC (HTTP Event Collector) sink configuration from
//   pkgsink.SinkConfig.
//
//   WHAT IS HERE:
//     parsedConfig   — validated, defaulted runtime config for the Splunk HEC push sink.
//     parseConfig    — converts pkgsink.SinkConfig to parsedConfig; validates required
//                      fields (URL, HEC token) and applies conservative defaults for
//                      batch size and flush interval.
//
//   WHAT IS NOT HERE:
//     Sink lifecycle, HTTP client wiring, batch buffer, flush loop, Write/Close.
//     Those live in sink.go (Phase 1 / Task 10.3) and are deliberately absent here.
//
//   DEPENDENCY RULE:
//     Imports only pkg/sink (for SinkConfig) and stdlib. The HTTP client construction
//     is the job of sink.go — config is a pure data shape.
//
//   TLS — CONTRAST WITH MQTT (TD-08 RATIONALE):
//     Unlike the MQTT sink — where paho's custom dialer has to be taught TLS by
//     hand, hence the "reject ssl:// schemes" stance — the Splunk HEC sink uses the
//     Go stdlib net/http. https:// works out of the box: net/http dialer speaks
//     TLS automatically when the URL scheme is https, with certificate validation
//     performed by the default transport. Client-cert and CA-cert material (mTLS)
//     reduces to plugging a tls.Config into http.Transport.TLSClientConfig, which
//     is cheap enough to defer to sink.go without the "config knob ahead of
//     enforcement" problem that motivates TD-08 in the MQTT case.
//
//     Consequence: this file does NOT reject tls-material in the way mqtt's
//     parseConfig rejects ssl:// schemes. It only enforces consistency — if
//     SplunkTLSCert is set, SplunkTLSKey must also be set (and vice versa).
//     SplunkCACert is independent (operators may pin a private CA without using
//     a client cert — common with HEC deployments behind a self-signed cert).
//     Actual tls.Config construction is out of scope for this file and lives in
//     sink.go (Task 10.3).

package splunk

import (
	"fmt"
	"strings"
	"time"

	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// Default values for the Splunk HEC push sink. Conservative by design — operators
// can override any of these via SinkConfig.
//
// defaultBatchSize = 100 keeps each /services/collector/event request bounded well
// under common reverse-proxy body limits while amortising request overhead.
//
// defaultFlushInterval = 5s strikes a balance between write amplification (very
// short intervals → many small pushes) and operator-visible lag (very long
// intervals → near-real-time becomes batch-near-real-time).
const (
	defaultBatchSize     = 100
	defaultFlushInterval = 5 * time.Second
)

// parsedConfig holds the validated runtime configuration for a Splunk HEC push sink.
//
// Required-by-config fields: url, token.
// Defaulted:                batchSize, flushInterval.
// Optional, copied as-is:   sourceType, source, index, host, gzip, caCert, tlsCert, tlsKey.
//
// TLS fields are stored as raw paths/strings; the actual *http.Transport (and any
// *tls.Config it carries) is built in sink.go when the HTTP client is wired (out of
// scope for this file).
type parsedConfig struct {
	url    string // base URL of the Splunk HEC endpoint, e.g. "https://splunk.example.com:8088". Must carry http:// or https:// scheme.
	token  string // HEC token, sent as "Authorization: Splunk <token>". Non-empty by parseConfig invariant.
	host   string // optional static host value stamped on every event.
	index  string // optional static index name stamped on every event.
	source string // optional static source value stamped on every event.
	// sourceType is the HEC field that controls how Splunk parses the event at
	// ingest. Optional — if empty, sink.go simply omits the field from the event
	// body (HEC falls back to the token's configured default sourcetype).
	sourceType string

	batchSize     int           // max events per push request; defaults to defaultBatchSize.
	flushInterval time.Duration // max time between flushes; defaults to defaultFlushInterval.

	// Optional gzip body encoding. When true, sink.go sets Content-Encoding: gzip
	// and gzips the request body before sending. HEC's JSON-mode endpoint
	// (/services/collector/event) supports this natively.
	gzip bool

	// TLS material. All three paths are optional; when tlsCert/tlsKey are both
	// set the sink can build a tls.Config with a client certificate (mTLS).
	// caCert is the trust anchor for verifying Splunk's certificate and is
	// independent of client-cert configuration. Actual *tls.Config construction
	// is out of scope for this file and lives in sink.go (Task 10.3).
	tlsCert string
	tlsKey  string
	caCert  string
}

// parseConfig converts pkgsink.SinkConfig to parsedConfig. Validates required
// fields, applies conservative defaults, and enforces consistency between
// fields that must travel together (HEC token is mandatory; client-cert pair
// must be both-or-neither).
//
// Required fields:
//   - SplunkURL: must include an http:// or https:// scheme prefix.
//   - SplunkToken: the HEC token is mandatory. Without it the Authorization
//     header cannot be populated and Splunk rejects every request with 403.
//     This REPLACES Loki's "non-empty labels map" requirement — Splunk HEC
//     has no equivalent of Loki's stream labels, and the token is the
//     sole auth credential.
//
// Optional fields (safe defaults):
//   - SplunkBatchSize: 0 → defaultBatchSize; negative → error.
//   - SplunkFlushInterval: empty → defaultFlushInterval; otherwise parsed via
//     time.ParseDuration (errors propagate).
//   - SplunkGzip: copied as-is, no validation.
//   - SplunkSourceType / SplunkSource / SplunkIndex / SplunkHost: copied as-is,
//     no validation. Empty means "omit from the event body at postBatch time"
//     (that logic is Task 10.3, not this file).
//
// Coupled fields (both or neither):
//
//   - SplunkTLSCert / SplunkTLSKey: if one is set the other must also be set.
//     A half-configured client cert is always a configuration error, never
//     the operator's intent.
//
//     SplunkCACert is INDEPENDENT — operators can pin a private CA without
//     enabling client-cert auth, and vice versa. Pinning a CA is in fact the
//     common case for HEC deployments that sit behind a self-signed-cert
//     reverse proxy.
//
// TLS material is stored as raw paths; the actual *tls.Config is built in
// sink.go (Task 10.3). This file does not validate file existence or readability
// — that belongs to sink.go where the transport is constructed.
func parseConfig(cfg pkgsink.SinkConfig) (*parsedConfig, error) {
	if cfg.SplunkURL == "" {
		return nil, fmt.Errorf("splunk sink: splunk_url is required")
	}
	if !strings.HasPrefix(cfg.SplunkURL, "http://") && !strings.HasPrefix(cfg.SplunkURL, "https://") {
		return nil, fmt.Errorf("splunk sink: splunk_url %q must start with http:// or https://", cfg.SplunkURL)
	}

	if cfg.SplunkToken == "" {
		return nil, fmt.Errorf("splunk sink: splunk_token is required (HEC authentication token; without it Splunk rejects every request with 403)")
	}

	batchSize := cfg.SplunkBatchSize
	if batchSize == 0 {
		batchSize = defaultBatchSize
	}
	if batchSize < 0 {
		return nil, fmt.Errorf("splunk sink: splunk_batch_size must be >= 0 (0 = use default %d), got %d", defaultBatchSize, batchSize)
	}

	flushInterval := defaultFlushInterval
	if cfg.SplunkFlushInterval != "" {
		d, err := time.ParseDuration(cfg.SplunkFlushInterval)
		if err != nil {
			return nil, fmt.Errorf("splunk sink: splunk_flush_interval %q is not a valid duration: %w", cfg.SplunkFlushInterval, err)
		}
		flushInterval = d
	}

	// Client-cert auth (mTLS): coupled. The same rationale as Loki's Basic-Auth
	// check — a half-configured client cert is always a configuration error,
	// never the operator's intent. caCert is deliberately NOT checked here: an
	// operator may pin a private CA without enabling client-cert auth (in fact
	// this is the common case for HEC behind a self-signed-cert reverse proxy).
	if (cfg.SplunkTLSCert == "") != (cfg.SplunkTLSKey == "") {
		return nil, fmt.Errorf("splunk sink: both splunk_tls_cert and splunk_tls_key must be set together, or neither")
	}

	return &parsedConfig{
		url:           cfg.SplunkURL,
		token:         cfg.SplunkToken,
		sourceType:    cfg.SplunkSourceType,
		source:        cfg.SplunkSource,
		index:         cfg.SplunkIndex,
		host:          cfg.SplunkHost,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		gzip:          cfg.SplunkGzip,
		tlsCert:       cfg.SplunkTLSCert,
		tlsKey:        cfg.SplunkTLSKey,
		caCert:        cfg.SplunkCACert,
	}, nil
}
