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
//   TLS:
//     TLS cert/key/CA knobs are part of parsedConfig from day one, and the
//     actual TLS wiring is implemented in sink.go's dialBroker / buildTLSConfig
//     for broker URL schemes ssl:// / tls:// / mqtts:// (see Decision 11).
//     This is the contrast with pkg/sink/loki, where net/http handles TLS
//     automatically — here the paho client takes a raw net.Conn, so TLS is
//     applied at dial time (tls.Dial) and the resulting tls.Conn is handed to
//     paho.NewClient. paho.golang is TLS-agnostic — it does not care whether
//     the conn implements crypto/tls.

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
// TLS fields: accepted as paths/strings; the actual *tls.Config is built and
// consumed by sink.go's buildTLSConfig / dialBroker when the broker URL scheme
// is ssl:// / tls:// / mqtts://. parsedConfig itself remains a pure data
// shape — same responsibility split as pkg/sink/loki's config.go.
func parseConfig(cfg pkgsink.SinkConfig) (*parsedConfig, error) {
	if cfg.MQTTBrokerURL == "" {
		return nil, fmt.Errorf("mqtt sink: mqtt_broker_url is required")
	}
	if !strings.Contains(cfg.MQTTBrokerURL, "://") {
		return nil, fmt.Errorf("mqtt sink: mqtt_broker_url %q must include a scheme (e.g. tcp://, ssl://)", cfg.MQTTBrokerURL)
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
