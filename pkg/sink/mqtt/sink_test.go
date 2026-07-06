// ========================== Module: pkg/sink/mqtt — Tests =================================
//   Unit tests for the MQTT client-sink. The tests use a fakeMqttClient
//   (in-memory implementation of the mqttClient interface) so no real
//   broker is required. Integration tests against a real broker are the
//   responsibility of Phase 10 (per Flow 008 plan).
//
//   Coverage:
//     - NewSink: missing brokerURL/topic, nil formatter, bad QoS.
//     - Write: success path increments EventsWritten.
//     - Write: formatter error increments Errors, no publish.
//     - Write: client.Publish error increments Errors.
//     - Write: nil event increments Errors.
//     - Close: idempotent, calls Disconnect exactly once.
//     - Write: concurrent calls are serialised by the sink mutex (no
//       races, counters sum correctly).
//     - Manifest: static fields (PluginID, Role, InputType, OutputType).
//     - parseConfig: clamped/defaulted fields, TLS knobs round-trip.

package mqtt

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse/paho.golang/paho"
	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// fakeMqttClient — in-memory mqttClient for tests.
//
// Records every Publish call (payload, topic, qos) and every Disconnect call.
// Configurable failure injection via publishErr / disconnectErr.
type fakeMqttClient struct {
	mu sync.Mutex

	publishes   []fakePublish
	disconnects int

	publishErr    error
	disconnectErr error
}

type fakePublish struct {
	Topic   string
	QoS     byte
	Payload []byte
}

func (f *fakeMqttClient) Publish(_ context.Context, p *paho.Publish) (*paho.PublishResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.publishErr != nil {
		return nil, f.publishErr
	}
	// Copy payload — paho may reuse the slice after Publish returns.
	pl := make([]byte, len(p.Payload))
	copy(pl, p.Payload)
	f.publishes = append(f.publishes, fakePublish{
		Topic:   p.Topic,
		QoS:     p.QoS,
		Payload: pl,
	})
	return &paho.PublishResponse{}, nil
}

func (f *fakeMqttClient) Disconnect(_ *paho.Disconnect) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disconnects++
	return f.disconnectErr
}

func (f *fakeMqttClient) publishCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.publishes)
}

func (f *fakeMqttClient) disconnectCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.disconnects
}

// nopFormatter — returns a fixed byte slice, ignoring the event payload.
// Used to assert that the sink passes the formatter's output verbatim to
// the paho client.
type nopFormatter struct {
	out []byte
	err error
}

func (n nopFormatter) Format(_ *plugin.Event) ([]byte, error) {
	return n.out, n.err
}

// newTestSink builds a Sink with a fakeMqttClient wired in. Bypasses
// dialBroker / paho.Connect so tests run without a broker.
func newTestSink(t *testing.T, cfg pkgsink.SinkConfig, formatter plugin_test_formatter, fake *fakeMqttClient) *Sink {
	t.Helper()
	s, err := newSinkWithClient(cfg, formatter, fake, nil, "test:1883")
	if err != nil {
		t.Fatalf("newSinkWithClient: %v", err)
	}
	return s
}

// plugin_test_formatter is an alias for the format.Formatter interface
// imported via the package — kept here to keep the helper signature
// self-documenting.
type plugin_test_formatter = interface {
	Format(*plugin.Event) ([]byte, error)
}

// baseCfg returns a minimum-viable SinkConfig for a test sink.
func baseCfg() pkgsink.SinkConfig {
	return pkgsink.SinkConfig{
		Type:          "mqtt",
		MQTTBrokerURL: "tcp://test:1883",
		MQTTTopic:     "alerts",
		MQTTQoS:       0,
	}
}

// newEvent builds a non-nil plugin.Event for tests.
func newEvent() *plugin.Event {
	return &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "test", "info", time.Now()),
		Payload:  "test-payload",
	}
}

// ── NewSink validation ───────────────────────────────────────────────────────

func TestNewSink_NilFormatter(t *testing.T) {
	_, err := NewSink(baseCfg(), nil)
	if err == nil {
		t.Fatal("expected error for nil formatter, got nil")
	}
}

func TestParseConfig_MissingBrokerURL(t *testing.T) {
	cfg := baseCfg()
	cfg.MQTTBrokerURL = ""
	if _, err := NewSink(cfg, nopFormatter{out: []byte("x")}); err == nil {
		t.Fatal("expected error for empty brokerURL")
	}
}

func TestParseConfig_BadScheme(t *testing.T) {
	cfg := baseCfg()
	cfg.MQTTBrokerURL = "noscheme:1883"
	if _, err := NewSink(cfg, nopFormatter{out: []byte("x")}); err == nil {
		t.Fatal("expected error for missing scheme in brokerURL")
	}
}

func TestParseConfig_MissingTopic(t *testing.T) {
	cfg := baseCfg()
	cfg.MQTTTopic = ""
	if _, err := NewSink(cfg, nopFormatter{out: []byte("x")}); err == nil {
		t.Fatal("expected error for empty topic")
	}
}

func TestParseConfig_BadQoS(t *testing.T) {
	cfg := baseCfg()
	cfg.MQTTQoS = 3
	if _, err := NewSink(cfg, nopFormatter{out: []byte("x")}); err == nil {
		t.Fatal("expected error for QoS > 2")
	}
	cfg.MQTTQoS = -1
	if _, err := NewSink(cfg, nopFormatter{out: []byte("x")}); err == nil {
		t.Fatal("expected error for QoS < 0")
	}
}

// ── Write: success path ──────────────────────────────────────────────────────

func TestWrite_Success(t *testing.T) {
	fake := &fakeMqttClient{}
	s := newTestSink(t, baseCfg(), nopFormatter{out: []byte("hello")}, fake)

	if err := s.Write(context.Background(), newEvent()); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := s.Stats().EventsWritten; got != 1 {
		t.Errorf("EventsWritten: got %d, want 1", got)
	}
	if got := s.Stats().Errors; got != 0 {
		t.Errorf("Errors: got %d, want 0", got)
	}
	if got := fake.publishCount(); got != 1 {
		t.Errorf("publishCount: got %d, want 1", got)
	}
	got := fake.publishes[0]
	if got.Topic != "alerts" {
		t.Errorf("topic: got %q, want %q", got.Topic, "alerts")
	}
	if got.QoS != 0 {
		t.Errorf("QoS: got %d, want 0", got.QoS)
	}
	if string(got.Payload) != "hello" {
		t.Errorf("payload: got %q, want %q", string(got.Payload), "hello")
	}
}

// ── Write: failure paths ─────────────────────────────────────────────────────

func TestWrite_FormatterError(t *testing.T) {
	fake := &fakeMqttClient{}
	s := newTestSink(t, baseCfg(), nopFormatter{err: errors.New("fmt boom")}, fake)

	err := s.Write(context.Background(), newEvent())
	if err == nil {
		t.Fatal("expected error from formatter, got nil")
	}
	if got := s.Stats().Errors; got != 1 {
		t.Errorf("Errors: got %d, want 1", got)
	}
	if got := fake.publishCount(); got != 0 {
		t.Errorf("publishCount: got %d, want 0 (no publish on formatter err)", got)
	}
}

func TestWrite_ClientError(t *testing.T) {
	fake := &fakeMqttClient{publishErr: errors.New("broker down")}
	s := newTestSink(t, baseCfg(), nopFormatter{out: []byte("hello")}, fake)

	err := s.Write(context.Background(), newEvent())
	if err == nil {
		t.Fatal("expected error from client.Publish, got nil")
	}
	if got := s.Stats().Errors; got != 1 {
		t.Errorf("Errors: got %d, want 1", got)
	}
	if got := s.Stats().EventsWritten; got != 0 {
		t.Errorf("EventsWritten: got %d, want 0 (publish failed)", got)
	}
}

func TestWrite_NilEvent(t *testing.T) {
	fake := &fakeMqttClient{}
	s := newTestSink(t, baseCfg(), nopFormatter{out: []byte("x")}, fake)

	if err := s.Write(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil event")
	}
	if got := s.Stats().Errors; got != 1 {
		t.Errorf("Errors: got %d, want 1", got)
	}
}

// ── Close: idempotent ────────────────────────────────────────────────────────

func TestClose_Idempotent(t *testing.T) {
	fake := &fakeMqttClient{}
	s := newTestSink(t, baseCfg(), nopFormatter{out: []byte("x")}, fake)

	if err := s.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := fake.disconnectCount(); got != 1 {
		t.Errorf("disconnectCount: got %d, want 1 (Close must be idempotent)", got)
	}
}

func TestWriteAfterClose(t *testing.T) {
	fake := &fakeMqttClient{}
	s := newTestSink(t, baseCfg(), nopFormatter{out: []byte("x")}, fake)

	_ = s.Close()
	err := s.Write(context.Background(), newEvent())
	if err == nil {
		t.Fatal("expected error from Write after Close")
	}
	if got := s.Stats().Dropped; got != 1 {
		t.Errorf("Dropped: got %d, want 1 (event dropped after Close)", got)
	}
}

// ── Write: concurrent calls ──────────────────────────────────────────────────

func TestWrite_Concurrent(t *testing.T) {
	fake := &fakeMqttClient{}
	s := newTestSink(t, baseCfg(), nopFormatter{out: []byte("x")}, fake)

	const n = 100
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			if err := s.Write(context.Background(), newEvent()); err != nil {
				t.Errorf("Write: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := s.Stats().EventsWritten; got != n {
		t.Errorf("EventsWritten: got %d, want %d (no events lost under concurrency)", got, n)
	}
	if got := s.Stats().Errors; got != 0 {
		t.Errorf("Errors: got %d, want 0", got)
	}
	if got := fake.publishCount(); got != n {
		t.Errorf("publishCount: got %d, want %d", got, n)
	}
}

// ── Manifest ─────────────────────────────────────────────────────────────────

func TestManifest(t *testing.T) {
	m := (&Sink{}).Manifest()
	if m.PluginID != "mqtt" {
		t.Errorf("PluginID: got %q, want %q", m.PluginID, "mqtt")
	}
	if m.Role != plugin.RoleSink {
		t.Errorf("Role: got %v, want %v", m.Role, plugin.RoleSink)
	}
	if m.InputType != plugin.TypeScoredEvent {
		t.Errorf("InputType: got %v, want %v", m.InputType, plugin.TypeScoredEvent)
	}
	if m.OutputType != plugin.TypeNone {
		t.Errorf("OutputType: got %v, want %v", m.OutputType, plugin.TypeNone)
	}
}

// ── parseConfig: round-trip ──────────────────────────────────────────────────

func TestParseConfig_Defaults(t *testing.T) {
	cfg := pkgsink.SinkConfig{
		MQTTBrokerURL: "tcp://broker:1883",
		MQTTTopic:     "x",
		// QoS unset → 0
	}
	pc, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if pc.qos != 0 {
		t.Errorf("qos: got %d, want 0 (default)", pc.qos)
	}
	if pc.clientID != "" {
		t.Errorf("clientID: got %q, want \"\" (default)", pc.clientID)
	}
}

func TestParseConfig_TLSFields(t *testing.T) {
	// Uses tcp:// deliberately: this test verifies that TLS *fields* pass
	// through parseConfig into parsedConfig, not that ssl:// is accepted.
	// ssl://-class schemes are rejected by parseConfig (see
	// TestParseConfig_RejectsUnwiredTLSScheme) because dialBroker does not
	// actually wire TLS yet (TD-08) — accepting them here would contradict
	// that guard.
	cfg := pkgsink.SinkConfig{
		MQTTBrokerURL: "tcp://broker:1883",
		MQTTTopic:     "x",
		MQTTTLSCert:   "/etc/ssl/client.crt",
		MQTTTLSKey:    "/etc/ssl/client.key",
		MQTTCACert:    "/etc/ssl/ca.crt",
	}
	pc, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if pc.tlsCert != "/etc/ssl/client.crt" {
		t.Errorf("tlsCert: got %q", pc.tlsCert)
	}
	if pc.tlsKey != "/etc/ssl/client.key" {
		t.Errorf("tlsKey: got %q", pc.tlsKey)
	}
	if pc.caCert != "/etc/ssl/ca.crt" {
		t.Errorf("caCert: got %q", pc.caCert)
	}
}

// TestParseConfig_RejectsUnwiredTLSScheme asserts the fail-fast guard added
// during review: dialBroker only ever dials plain TCP (TLS is not wired,
// TD-08), so accepting an ssl://-class scheme would silently downgrade an
// operator's encrypted connection to plaintext. parseConfig must reject it
// instead of letting the gap surface later as a hang or a broker-side
// TLS-handshake failure.
func TestParseConfig_RejectsUnwiredTLSScheme(t *testing.T) {
	for _, scheme := range []string{"ssl", "tls", "mqtts"} {
		cfg := pkgsink.SinkConfig{
			MQTTBrokerURL: scheme + "://broker:8883",
			MQTTTopic:     "x",
		}
		if _, err := parseConfig(cfg); err == nil {
			t.Errorf("scheme %q: expected parseConfig to reject an unwired TLS scheme, got nil error", scheme)
		}
	}
}

// ── dialBroker: URL parsing ──────────────────────────────────────────────────

func TestDialBroker_Defaults(t *testing.T) {
	// 127.0.0.1:1 is reserved and refuses connections on every reasonable
	// platform; the test asserts that dialBroker reaches the dial step
	// (not the URL-parse step) and gets back a network error. This proves
	// URL parsing and default-port logic work without depending on the
	// host's network state.
	_, _, err := dialBroker("tcp://127.0.0.1:1")
	if err == nil {
		t.Fatal("expected dial error for 127.0.0.1:1, got nil")
	}
	msg := err.Error()
	if want := "parse broker url"; contains(msg, want) {
		t.Errorf("dialBroker failed at URL parse, not at dial: %v", err)
	}
	if want := "no host"; contains(msg, want) {
		t.Errorf("dialBroker failed at host check, not at dial: %v", err)
	}
}

func TestDialBroker_BadURL(t *testing.T) {
	_, _, err := dialBroker("://noscheme")
	if err == nil {
		t.Fatal("expected error for malformed URL")
	}
}

func TestDialBroker_NoHost(t *testing.T) {
	_, _, err := dialBroker("tcp://")
	if err == nil {
		t.Fatal("expected error for URL without host")
	}
}

// contains is a tiny helper to keep test code self-contained.
func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

// Silence the "imported and not used" warning for the io package — kept
// for symmetry with future tests that may need to drain a Conn.
var _ = io.Discard
var _ atomic.Int64
