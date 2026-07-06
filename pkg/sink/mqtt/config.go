// ========================== Module: pkg/sink/mqtt — Configuration ========================
//   Parses and validates MQTT sink configuration from pkgsink.SinkConfig.
//
//   WHAT IS HERE:
//     parsedConfig   — validated, defaulted runtime config for the MQTT client-sink.
//     parseConfig    — converts pkgsink.SinkConfig to parsedConfig; validates
//                      required fields (brokerURL, topic) and applies QoS bounds
//                      per the MQTT spec (0, 1, 2).
//
//   WHAT IS NOT HERE:
//     Sink lifecycle, paho-client wiring, Write/Close. Those live in sink.go
//     (Phase 6 / Task 6.2-6.3) and are deliberately absent here.
//
//   DEPENDENCY RULE:
//     Imports only pkg/sink (for SinkConfig) and stdlib. The paho client library
//     is imported by sink.go, NOT here — config is a pure data shape.
//
//   TD-08 NOTE:
//     TLS cert/key/CA knobs are part of parsedConfig from day one (config-level
//     surface), even though actual TLS wiring at the paho-Client level is
//     deliberately deferred to a later phase (see README and Decision 5).
//     The presence of these fields in parsedConfig is the "config knob" half
//     of TD-08; the "enforcement" half (verify-mode strictness, min-TLS-version)
//     is explicitly out of scope for Phase 6.

package mqtt

import (
	"fmt"
	"strings"

	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// Default values for the MQTT client-sink. Conservative by design — operators
// can override any of these via SinkConfig. Defaults match the cheapest
// possible profile (QoS 0, no client ID) to minimize broker-side resource
// pressure when the operator has not yet tuned the deployment.
const (
	defaultQoS = 0 // MQTT QoS 0 (at most once) — cheapest, fits a fire-and-forget sink.
)

// parsedConfig holds the validated runtime configuration for an MQTT client-sink.
//
// All fields are required-by-config (brokerURL, topic) or have safe defaults
// (qos, clientID, credentials). TLS fields are stored as paths/strings; the
// actual tls.Config is built in sink.go when the client is wired (out of scope
// for Phase 6 — see TD-08 note above).
type parsedConfig struct {
	brokerURL string // full URL with scheme, e.g. "tcp://broker:1883"
	topic     string // target topic for published events
	qos       int    // 0, 1, or 2
	clientID  string // empty = broker-assigned per MQTT 3.1.1 §3.1.3.7

	// TLS material (TD-08 config-surface). All three paths are optional; when
	// TLSCert/TLSKey are both set the sink can build a tls.Config with a
	// client certificate. CACert is the trust anchor for verifying the
	// broker's certificate (ssl:// scheme).
	tlsCert string
	tlsKey  string
	caCert  string

	// Credentials for the MQTT CONNECT packet. Both fields are stored by
	// value — the sink is a thin library wrapper, secret-management policy
	// (file permissions, secret-store integration) is the product's concern.
	username string
	password string
}

// parseConfig converts pkgsink.SinkConfig to parsedConfig. Validates required
// fields and clamps QoS to the MQTT-legal range.
//
// Required fields:
//   - brokerURL (MQTTBrokerURL): must include a URL scheme ("tcp://", "ssl://", "ws://", ...).
//   - topic     (MQTTTopic):     must be non-empty.
//
// Optional fields (safe defaults):
//   - qos:       clamped to [0, 2]; out-of-range values are rejected.
//   - clientID:  empty = broker-assigned.
//   - username / password: optional credentials for MQTT CONNECT.
//
// TLS fields (TD-08): accepted as paths/strings; enforcement is out of scope
// for Phase 6 (see README "TLS — TD-08 status" section).
func parseConfig(cfg pkgsink.SinkConfig) (*parsedConfig, error) {
	if cfg.MQTTBrokerURL == "" {
		return nil, fmt.Errorf("mqtt sink: mqtt_broker_url is required")
	}
	if !strings.Contains(cfg.MQTTBrokerURL, "://") {
		return nil, fmt.Errorf("mqtt sink: mqtt_broker_url %q must include a scheme (e.g. tcp://, ssl://)", cfg.MQTTBrokerURL)
	}
	// TLS wiring is not implemented in Phase 6 (see README "TLS — TD-08
	// status"): dialBroker always dials plain TCP. Accepting an ssl://-class
	// scheme here would silently downgrade the connection to plaintext
	// instead of failing loudly — reject it now rather than let an operator
	// discover the gap in production. Revisit once TLS is actually wired.
	if scheme := cfg.MQTTBrokerURL[:strings.Index(cfg.MQTTBrokerURL, "://")]; scheme == "ssl" || scheme == "tls" || scheme == "mqtts" {
		return nil, fmt.Errorf("mqtt sink: scheme %q is not yet supported — TLS wiring is not implemented (see README TLS — TD-08 status); use tcp:// with a TLS-terminating sidecar instead", scheme)
	}

	if cfg.MQTTTopic == "" {
		return nil, fmt.Errorf("mqtt sink: mqtt_topic is required")
	}

	qos := cfg.MQTTQoS
	if qos == 0 {
		// Zero is the default — keep it explicit so the parsed value reflects
		// what the operator asked for rather than Go's zero-value default.
		qos = defaultQoS
	}
	if qos < 0 || qos > 2 {
		return nil, fmt.Errorf("mqtt sink: mqtt_qos must be 0, 1 or 2, got %d", qos)
	}

	return &parsedConfig{
		brokerURL: cfg.MQTTBrokerURL,
		topic:     cfg.MQTTTopic,
		qos:       qos,
		clientID:  cfg.MQTTClientID,
		tlsCert:   cfg.MQTTTLSCert,
		tlsKey:    cfg.MQTTTLSKey,
		caCert:    cfg.MQTTCACert,
		username:  cfg.MQTTUsername,
		password:  cfg.MQTTPassword,
	}, nil
}
