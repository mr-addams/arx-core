// ========================== Module: MQTT Configuration Tests =================================
//   Unit tests for parseConfig. Covers:
//     - TD-07 defaults are applied when the host leaves the knob unset (Decision 9).
//     - Required-field validation per mode (broker/client).
//     - TLS pairing (cert and key set together).
//     - QoS clamping to the MQTT-spec range [0,2].
//     - topicCodecMap is preserved verbatim (no early wildcard resolution;
//       that happens in the decode-processor in Phase 8).

package mqtt

import (
	"testing"

	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

func TestParseConfigBrokerDefaults(t *testing.T) {
	cfg := pkgsource.InputConfig{
		MQTTMode:       "broker",
		MQTTListenAddr: "0.0.0.0:1883",
	}
	got, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.mode != "broker" {
		t.Errorf("mode = %q, want %q", got.mode, "broker")
	}
	if got.listenAddr != "0.0.0.0:1883" {
		t.Errorf("listenAddr = %q, want %q", got.listenAddr, "0.0.0.0:1883")
	}
	// TD-07 defaults (Decision 9).
	if got.maxConnections != defaultMaxConnections {
		t.Errorf("maxConnections = %d, want %d", got.maxConnections, defaultMaxConnections)
	}
	if got.maxPacketSize != defaultMaxPacketSize {
		t.Errorf("maxPacketSize = %d, want %d", got.maxPacketSize, defaultMaxPacketSize)
	}
	if got.maxInflightPerClient != defaultMaxInflight {
		t.Errorf("maxInflightPerClient = %d, want %d", got.maxInflightPerClient, defaultMaxInflight)
	}
	if got.connRateLimit != defaultConnRateLimit {
		t.Errorf("connRateLimit = %d, want %d", got.connRateLimit, defaultConnRateLimit)
	}
	if got.codecDefault != "plain" {
		t.Errorf("codecDefault = %q, want %q", got.codecDefault, "plain")
	}
}

func TestParseConfigBrokerExplicitValues(t *testing.T) {
	topicMap := map[string]string{"sensors/+/temp": "json", "alerts/#": "plain"}
	cfg := pkgsource.InputConfig{
		MQTTMode:             "broker",
		MQTTListenAddr:       "127.0.0.1:8883",
		TLSCert:              "/etc/mqtt/cert.pem",
		TLSKey:               "/etc/mqtt/key.pem",
		MaxConnections:       512,
		MQTTMaxPacketSize:    1024 * 1024,
		MaxInflightPerClient: 64,
		ConnRateLimit:        50,
		MQTTCodecDefault:     "json",
		MQTTTopicCodecMap:    topicMap,
	}
	got, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.listenAddr != "127.0.0.1:8883" {
		t.Errorf("listenAddr = %q, want %q", got.listenAddr, "127.0.0.1:8883")
	}
	if got.tlsCert != "/etc/mqtt/cert.pem" || got.tlsKey != "/etc/mqtt/key.pem" {
		t.Errorf("tls cert/key = %q / %q, want /etc/mqtt/cert.pem / /etc/mqtt/key.pem", got.tlsCert, got.tlsKey)
	}
	if got.maxConnections != 512 {
		t.Errorf("maxConnections = %d, want 512", got.maxConnections)
	}
	if got.maxPacketSize != 1024*1024 {
		t.Errorf("maxPacketSize = %d, want %d", got.maxPacketSize, 1024*1024)
	}
	if got.maxInflightPerClient != 64 {
		t.Errorf("maxInflightPerClient = %d, want 64", got.maxInflightPerClient)
	}
	if got.connRateLimit != 50 {
		t.Errorf("connRateLimit = %d, want 50", got.connRateLimit)
	}
	if got.codecDefault != "json" {
		t.Errorf("codecDefault = %q, want %q", got.codecDefault, "json")
	}
	if got.topicCodecMap["sensors/+/temp"] != "json" {
		t.Errorf("topicCodecMap not preserved: %v", got.topicCodecMap)
	}
}

func TestParseConfigBrokerMissingListenAddr(t *testing.T) {
	cfg := pkgsource.InputConfig{MQTTMode: "broker"}
	if _, err := parseConfig(cfg); err == nil {
		t.Fatal("expected error for broker mode without listen_addr, got nil")
	}
}

func TestParseConfigBrokerInvalidListenAddr(t *testing.T) {
	cfg := pkgsource.InputConfig{
		MQTTMode:       "broker",
		MQTTListenAddr: "no-port-here",
	}
	if _, err := parseConfig(cfg); err == nil {
		t.Fatal("expected error for malformed listen_addr, got nil")
	}
}

func TestParseConfigBrokerTLSPairing(t *testing.T) {
	// Cert without key — must error.
	if _, err := parseConfig(pkgsource.InputConfig{
		MQTTMode:       "broker",
		MQTTListenAddr: "0.0.0.0:8883",
		TLSCert:        "/c",
	}); err == nil {
		t.Fatal("expected error for tls_cert without tls_key, got nil")
	}
	// Key without cert — must error.
	if _, err := parseConfig(pkgsource.InputConfig{
		MQTTMode:       "broker",
		MQTTListenAddr: "0.0.0.0:8883",
		TLSKey:         "/k",
	}); err == nil {
		t.Fatal("expected error for tls_key without tls_cert, got nil")
	}
}

func TestParseConfigClientDefaults(t *testing.T) {
	cfg := pkgsource.InputConfig{
		MQTTMode:      "client",
		MQTTBrokerURL: "tcp://broker:1883",
		MQTTTopics:    []string{"sensors/+/temp"},
	}
	got, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.mode != "client" {
		t.Errorf("mode = %q, want %q", got.mode, "client")
	}
	if got.brokerURL != "tcp://broker:1883" {
		t.Errorf("brokerURL = %q, want %q", got.brokerURL, "tcp://broker:1883")
	}
	if len(got.topics) != 1 || got.topics[0] != "sensors/+/temp" {
		t.Errorf("topics = %v, want [sensors/+/temp]", got.topics)
	}
	if got.qos != 0 {
		t.Errorf("qos = %d, want 0 (default)", got.qos)
	}
}

func TestParseConfigClientMissingURL(t *testing.T) {
	cfg := pkgsource.InputConfig{
		MQTTMode:   "client",
		MQTTTopics: []string{"sensors/+/temp"},
	}
	if _, err := parseConfig(cfg); err == nil {
		t.Fatal("expected error for client mode without broker_url, got nil")
	}
}

func TestParseConfigClientMissingTopics(t *testing.T) {
	cfg := pkgsource.InputConfig{
		MQTTMode:      "client",
		MQTTBrokerURL: "tcp://broker:1883",
	}
	if _, err := parseConfig(cfg); err == nil {
		t.Fatal("expected error for client mode without topics, got nil")
	}
}

func TestParseConfigClientEmptyTopicEntry(t *testing.T) {
	cfg := pkgsource.InputConfig{
		MQTTMode:      "client",
		MQTTBrokerURL: "tcp://broker:1883",
		MQTTTopics:    []string{"sensors/+/temp", ""},
	}
	if _, err := parseConfig(cfg); err == nil {
		t.Fatal("expected error for empty topic entry, got nil")
	}
}

func TestParseConfigClientURLWithoutScheme(t *testing.T) {
	cfg := pkgsource.InputConfig{
		MQTTMode:      "client",
		MQTTBrokerURL: "broker:1883",
		MQTTTopics:    []string{"sensors/+/temp"},
	}
	if _, err := parseConfig(cfg); err == nil {
		t.Fatal("expected error for broker_url without scheme, got nil")
	}
}

func TestParseConfigClientInvalidQoS(t *testing.T) {
	cfg := pkgsource.InputConfig{
		MQTTMode:      "client",
		MQTTBrokerURL: "tcp://broker:1883",
		MQTTTopics:    []string{"sensors/+/temp"},
		MQTTQoS:       3,
	}
	if _, err := parseConfig(cfg); err == nil {
		t.Fatal("expected error for qos=3, got nil")
	}
}

func TestParseConfigClientTopicsIsolated(t *testing.T) {
	// parseConfig must copy the topics slice so the caller cannot mutate
	// parsedConfig.topics after the fact (defensive copy — see applyClientConfig).
	in := []string{"a", "b"}
	cfg := pkgsource.InputConfig{
		MQTTMode:      "client",
		MQTTBrokerURL: "tcp://broker:1883",
		MQTTTopics:    in,
	}
	got, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	in[0] = "MUTATED"
	if got.topics[0] != "a" {
		t.Fatalf("parseConfig leaked caller's slice: got.topics[0] = %q", got.topics[0])
	}
}

func TestParseConfigDefaultModeIsBroker(t *testing.T) {
	// Empty mode defaults to broker (PRIMARY ingress posture, Phase 5).
	cfg := pkgsource.InputConfig{MQTTListenAddr: "0.0.0.0:1883"}
	got, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.mode != "broker" {
		t.Errorf("default mode = %q, want %q", got.mode, "broker")
	}
}

func TestParseConfigInvalidMode(t *testing.T) {
	cfg := pkgsource.InputConfig{
		MQTTMode:       "publish_only",
		MQTTListenAddr: "0.0.0.0:1883",
	}
	if _, err := parseConfig(cfg); err == nil {
		t.Fatal("expected error for unknown mode, got nil")
	}
}
