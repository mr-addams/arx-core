// ========================== Module: MQTT Configuration ====================================
//   Parses and validates MQTT source configuration from pkgsource.InputConfig.
//
//   WHAT IS HERE:
//     parsedConfig       — validated, defaulted runtime config for the MQTT source.
//     parseConfig        — converts pkgsource.InputConfig to parsedConfig; applies
//                          TD-07 conservative defaults (Decision 9) when the host
//                          does not set them explicitly.
//
//   WHAT IS NOT HERE:
//     Source lifecycle, broker/client wiring, hooks. Those live in Phase 5/7
//     (broker.go, client.go) and are deliberately absent here.
//
//   DEPENDENCY RULE:
//     Imports only pkg/source (for InputConfig) and stdlib. No broker/client
//     library imports yet — those are gated by the with_mqtt_broker build tag
//     in Phase 5.

package mqtt

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

// Default values for TD-07 knobs (Flow 008 / Decision 9). Conservative by design
// — the embedded broker's Defaults would be too permissive for the PRIMARY
// ingress posture (D-3). Operators MUST set values explicitly to raise any
// limit; "unlimited" is not a valid configuration (see Decision 9).
const (
	defaultMode           = "broker"   // broker is the PRIMARY ingress; client is opt-in.
	defaultMaxConnections = 256        // TD-07: cap on concurrent client connections.
	defaultMaxPacketSize  = 256 * 1024 // TD-07: 256 KiB per PUBLISH payload.
	defaultMaxInflight    = 32         // TD-07: in-flight QoS messages per client.
	defaultConnRateLimit  = 10         // TD-07: new-connections per second.
	defaultQoS            = 0          // MQTT QoS 0 (at most once) — cheapest, fits ingest-only.
	defaultCodec          = "plain"    // passthrough opaque bytes (pkg/codec).
)

// parsedConfig holds the validated runtime configuration for an MQTT source.
//
// Fields are grouped by mode:
//   - common: applied regardless of broker/client.
//   - brokerMode: only meaningful when mode == "broker".
//   - clientMode: only meaningful when mode == "client".
//
// TD-07 knobs (maxConnections/maxPacketSize/maxInflightPerClient/connRateLimit)
// are deliberately stored as their own fields rather than read live from
// InputConfig — parse-time defaults must be observable by downstream code
// (broker_impl.go in Phase 5) without re-running the parse function.
type parsedConfig struct {
	mode string

	// Common codec routing (Decision 11). codecDefault applies to topics not
	// present in topicCodecMap; topicCodecMap entries may contain wildcards
	// (+/#) which are resolved at decode-processor time (Phase 8).
	codecDefault  string
	topicCodecMap map[string]string

	// Broker-mode fields (mode == "broker").
	listenAddr           string // host:port
	tlsCert              string
	tlsKey               string
	maxConnections       int // TD-07
	maxPacketSize        int // TD-07, bytes
	maxInflightPerClient int // TD-07
	connRateLimit        int // TD-07, connections per second

	// Client-mode fields (mode == "client").
	brokerURL string   // full URL with scheme, e.g. tcp://broker:1883
	topics    []string // at least one entry required
	qos       int      // 0, 1, or 2
	clientID  string   // empty = broker-assigned per MQTT spec
}

// parseConfig converts pkgsource.InputConfig to parsedConfig. Validates
// required fields by mode, applies TD-07 defaults (Decision 9), and rejects
// configurations that mix broker-only/client-only fields inconsistently.
//
// Required by mode:
//   - "broker": listenAddr (MQTTListenAddr).
//   - "client": brokerURL (MQTTBrokerURL) AND at least one entry in topics (MQTTTopics).
//
// When mode is empty, defaults to "broker" (PRIMARY ingress posture, Phase 5
// design). TLS is optional for both modes; when enabled, both cert and key
// must be set (mirrors the http source's HTTPS requirement).
func parseConfig(cfg pkgsource.InputConfig) (*parsedConfig, error) {
	mode := cfg.MQTTMode
	if mode == "" {
		mode = defaultMode
	}
	if mode != "broker" && mode != "client" {
		return nil, fmt.Errorf("mqtt source: mode must be %q or %q, got %q", "broker", "client", mode)
	}

	pc := &parsedConfig{
		mode:          mode,
		codecDefault:  cfg.MQTTCodecDefault,
		topicCodecMap: cfg.MQTTTopicCodecMap,
	}

	if pc.codecDefault == "" {
		pc.codecDefault = defaultCodec
	}

	// Branch on mode. Each branch validates its own required fields and
	// applies its own defaults; broker-mode and client-mode fields are
	// intentionally zero-valued in the other mode rather than validated
	// (operators can leave client-mode fields unset when running broker).
	switch mode {
	case "broker":
		if err := applyBrokerConfig(pc, cfg); err != nil {
			return nil, err
		}
	case "client":
		if err := applyClientConfig(pc, cfg); err != nil {
			return nil, err
		}
	}

	return pc, nil
}

// applyBrokerConfig fills broker-mode fields on pc and validates TLS pairing.
// TD-07 defaults are applied when the corresponding InputConfig field is
// zero-valued; the operator can opt out of the default only by setting a
// non-zero value (never "unlimited" — see Decision 9).
func applyBrokerConfig(pc *parsedConfig, cfg pkgsource.InputConfig) error {
	if cfg.MQTTListenAddr == "" {
		return fmt.Errorf("mqtt source: mqtt_listen_addr is required for broker mode")
	}
	if _, _, err := net.SplitHostPort(cfg.MQTTListenAddr); err != nil {
		return fmt.Errorf("mqtt source: invalid mqtt_listen_addr %q: %w", cfg.MQTTListenAddr, err)
	}

	pc.listenAddr = cfg.MQTTListenAddr
	pc.tlsCert = cfg.TLSCert
	pc.tlsKey = cfg.TLSKey

	// TLS pairing: when one of cert/key is set, the other must be set too.
	// This mirrors http source's behavior (https requires both tls_cert and tls_key)
	// and prevents a half-configured TLS listener at runtime.
	if (pc.tlsCert == "") != (pc.tlsKey == "") {
		return fmt.Errorf("mqtt source: tls_cert and tls_key must be set together")
	}

	// TD-07 defaults (Decision 9). Applied in-place; downstream broker
	// construction reads these values, not InputConfig.
	pc.maxConnections = cfg.MaxConnections
	if pc.maxConnections <= 0 {
		pc.maxConnections = defaultMaxConnections
	}

	pc.maxPacketSize = cfg.MQTTMaxPacketSize
	if pc.maxPacketSize <= 0 {
		pc.maxPacketSize = defaultMaxPacketSize
	}

	pc.maxInflightPerClient = cfg.MaxInflightPerClient
	if pc.maxInflightPerClient <= 0 {
		pc.maxInflightPerClient = defaultMaxInflight
	}

	pc.connRateLimit = cfg.ConnRateLimit
	if pc.connRateLimit <= 0 {
		pc.connRateLimit = defaultConnRateLimit
	}

	return nil
}

// applyClientConfig fills client-mode fields on pc. brokerURL must be
// non-empty and parseable as a URL with a scheme (tcp://, ssl://, ws://, ...);
// topics must contain at least one entry. qos is clamped to [0,2] per the
// MQTT spec; clientID is left empty when unset (broker-assigned per MQTT
// 3.1.1 §3.1.3.7).
func applyClientConfig(pc *parsedConfig, cfg pkgsource.InputConfig) error {
	if cfg.MQTTBrokerURL == "" {
		return fmt.Errorf("mqtt source: mqtt_broker_url is required for client mode")
	}
	if !strings.Contains(cfg.MQTTBrokerURL, "://") {
		return fmt.Errorf("mqtt source: mqtt_broker_url %q must include a scheme (e.g. tcp://, ssl://)", cfg.MQTTBrokerURL)
	}
	// Reject a scheme-only URL (e.g. "tcp://") with no host now, at
	// config-parse time. Found on review: autopaho.NewConnection does NOT
	// reject a hostless URL synchronously — it starts a background
	// reconnect loop that retries indefinitely, so Client.Run would block
	// forever waiting on a connection that can never succeed, instead of
	// surfacing a clear configuration error. Fail fast here instead.
	if u, err := url.Parse(cfg.MQTTBrokerURL); err != nil || u.Host == "" {
		return fmt.Errorf("mqtt source: mqtt_broker_url %q has no host", cfg.MQTTBrokerURL)
	}

	if len(cfg.MQTTTopics) == 0 {
		return fmt.Errorf("mqtt source: mqtt_topics must contain at least one topic in client mode")
	}
	for i, t := range cfg.MQTTTopics {
		if t == "" {
			return fmt.Errorf("mqtt source: mqtt_topics[%d] is empty", i)
		}
	}

	pc.brokerURL = cfg.MQTTBrokerURL
	pc.topics = append([]string(nil), cfg.MQTTTopics...) // copy so caller cannot mutate
	pc.qos = cfg.MQTTQoS
	if pc.qos < 0 || pc.qos > 2 {
		return fmt.Errorf("mqtt source: mqtt_qos must be 0, 1 or 2, got %d", pc.qos)
	}
	pc.clientID = cfg.MQTTClientID
	return nil
}
