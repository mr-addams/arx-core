// ========================== Module: pkg/sink/loki — Configuration ========================
//   Parses and validates Loki sink configuration from pkgsink.SinkConfig.
//
//   WHAT IS HERE:
//     parsedConfig   — validated, defaulted runtime config for the Loki HTTP push sink.
//     parseConfig    — converts pkgsink.SinkConfig to parsedConfig; validates required
//                      fields (URL, labels) and applies conservative defaults for batch
//                      size and flush interval.
//
//   WHAT IS NOT HERE:
//     Sink lifecycle, HTTP client wiring, batch buffer, flush loop, Write/Close.
//     Those live in sink.go (Phase 1 / Task 9.3) and are deliberately absent here.
//
//   DEPENDENCY RULE:
//     Imports only pkg/sink (for SinkConfig) and stdlib. The HTTP client construction
//     is the job of sink.go — config is a pure data shape.
//
//   TLS — CONTRAST WITH MQTT (TD-08 RATIONALE):
//     Unlike the MQTT sink — where paho's custom dialer has to be taught TLS by
//     hand, hence the "reject ssl:// schemes" stance — the Loki sink uses the
//     Go stdlib net/http. https:// works out of the box: net/http dialer speaks
//     TLS automatically when the URL scheme is https, with certificate validation
//     performed by the default transport. Client-cert and CA-cert material (mTLS)
//     reduces to plugging a tls.Config into http.Transport.TLSClientConfig, which
//     is cheap enough to defer to sink.go without the "config knob ahead of
//     enforcement" problem that motivates TD-08 in the MQTT case.
//
//     Consequence: this file does NOT reject tls-material in the way mqtt's
//     parseConfig rejects ssl:// schemes. It only enforces consistency — if
//     LokiTLSCert is set, LokiTLSKey must also be set (and vice versa). LokiCACert
//     is independent (operators may pin a private CA without using a client cert).
//     Actual tls.Config construction is out of scope for this file and lives in
//     sink.go (Task 9.3).

package loki

import (
	"fmt"
	"strings"
	"time"

	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// Default values for the Loki HTTP push sink. Conservative by design — operators
// can override any of these via SinkConfig.
//
// defaultBatchSize = 100 keeps each /loki/api/v1/push request bounded well under
// common reverse-proxy body limits while amortising request overhead.
//
// defaultFlushInterval = 5s strikes a balance between write amplification (very
// short intervals → many small pushes) and operator-visible lag (very long
// intervals → near-real-time becomes batch-near-real-time).
const (
	defaultBatchSize     = 100
	defaultFlushInterval = 5 * time.Second
)

// parsedConfig holds the validated runtime configuration for a Loki push sink.
//
// All fields are required-by-config (url, labels) or have safe defaults
// (batchSize, flushInterval, gzip, credentials, TLS). TLS fields are stored as
// raw paths/strings; the actual *http.Transport (and any *tls.Config it carries)
// is built in sink.go when the HTTP client is wired (out of scope for this file).
type parsedConfig struct {
	url           string            // base URL of the Loki push endpoint, e.g. "https://loki.example.com:3100". Must carry http:// or https:// scheme.
	labels        map[string]string // static set of stream labels sent with every push; non-empty by parseConfig invariant.
	batchSize     int               // max log lines per push request; defaults to defaultBatchSize.
	flushInterval time.Duration     // max time between flushes; defaults to defaultFlushInterval.

	// Optional X-Scope-OrgID header value (multi-tenant Loki deployments).
	tenantID string

	// Optional HTTP Basic Auth credentials. Both fields are stored by value —
	// the sink is a thin library wrapper, secret-management policy is the
	// product's concern. If one is set, the other must also be set.
	username string
	password string

	// Optional gzip body encoding. When true, sink.go sets Content-Encoding: gzip
	// and gzips the request body before sending.
	gzip bool

	// TLS material. All three paths are optional; when tlsCert/tlsKey are both
	// set the sink can build a tls.Config with a client certificate (mTLS).
	// caCert is the trust anchor for verifying Loki's certificate and is
	// independent of client-cert configuration. Actual *tls.Config construction
	// is out of scope for this file and lives in sink.go (Task 9.3).
	tlsCert string
	tlsKey  string
	caCert  string
}

// parseConfig converts pkgsink.SinkConfig to parsedConfig. Validates required
// fields, applies conservative defaults, and enforces consistency between
// fields that must travel together (Basic Auth pair, client-cert pair).
//
// Required fields:
//   - LokiURL: must include an http:// or https:// scheme prefix.
//   - LokiLabels: must be a non-empty map — Loki's /loki/api/v1/push rejects
//     streams with zero labels at the API level.
//
// Optional fields (safe defaults):
//   - LokiBatchSize: 0 → defaultBatchSize; negative → error.
//   - LokiFlushInterval: empty → defaultFlushInterval; otherwise parsed via
//     time.ParseDuration (errors propagate).
//   - LokiGzip: copied as-is.
//   - LokiTenantID: copied as-is.
//
// Coupled fields (both or neither):
//
//   - LokiUsername / LokiPassword: if one is set the other must also be set.
//
//   - LokiTLSCert / LokiTLSKey: if one is set the other must also be set.
//
//     LokiCACert is INDEPENDENT — operators can pin a private CA without enabling
//     client-cert auth, and vice versa.
//
// TLS material is stored as raw paths; the actual *tls.Config is built in
// sink.go (Task 9.3). This file does not validate file existence or readability
// — that belongs to sink.go where the transport is constructed.
func parseConfig(cfg pkgsink.SinkConfig) (*parsedConfig, error) {
	if cfg.LokiURL == "" {
		return nil, fmt.Errorf("loki sink: loki_url is required")
	}
	if !strings.HasPrefix(cfg.LokiURL, "http://") && !strings.HasPrefix(cfg.LokiURL, "https://") {
		return nil, fmt.Errorf("loki sink: loki_url %q must start with http:// or https://", cfg.LokiURL)
	}

	if len(cfg.LokiLabels) == 0 {
		return nil, fmt.Errorf("loki sink: loki_labels is required and must be non-empty (Loki rejects streams without at least one label)")
	}

	batchSize := cfg.LokiBatchSize
	if batchSize == 0 {
		batchSize = defaultBatchSize
	}
	if batchSize < 0 {
		return nil, fmt.Errorf("loki sink: loki_batch_size must be >= 0 (0 = use default %d), got %d", defaultBatchSize, batchSize)
	}

	flushInterval := defaultFlushInterval
	if cfg.LokiFlushInterval != "" {
		d, err := time.ParseDuration(cfg.LokiFlushInterval)
		if err != nil {
			return nil, fmt.Errorf("loki sink: loki_flush_interval %q is not a valid duration: %w", cfg.LokiFlushInterval, err)
		}
		flushInterval = d
	}

	// Basic Auth: coupled. If only one of username/password is set, the
	// operator almost certainly made a typo — fail loudly rather than sending
	// half-configured credentials.
	if (cfg.LokiUsername == "") != (cfg.LokiPassword == "") {
		return nil, fmt.Errorf("loki sink: both loki_username and loki_password must be set together, or neither")
	}

	// Client-cert auth (mTLS): coupled. The same rationale as Basic Auth —
	// a half-configured client cert is always a configuration error, never
	// the operator's intent. caCert is deliberately NOT checked here: an
	// operator may pin a private CA without enabling client-cert auth.
	if (cfg.LokiTLSCert == "") != (cfg.LokiTLSKey == "") {
		return nil, fmt.Errorf("loki sink: both loki_tls_cert and loki_tls_key must be set together, or neither")
	}

	return &parsedConfig{
		url:           cfg.LokiURL,
		labels:        cfg.LokiLabels,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		tenantID:      cfg.LokiTenantID,
		username:      cfg.LokiUsername,
		password:      cfg.LokiPassword,
		gzip:          cfg.LokiGzip,
		tlsCert:       cfg.LokiTLSCert,
		tlsKey:        cfg.LokiTLSKey,
		caCert:        cfg.LokiCACert,
	}, nil
}
