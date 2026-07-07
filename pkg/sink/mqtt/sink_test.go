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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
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
	// through parseConfig into parsedConfig regardless of scheme.
	// TestParseConfig_AcceptsTLSScheme (above) separately covers that
	// ssl:///tls:///mqtts:// schemes are accepted by parseConfig.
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

// TestParseConfig_AcceptsTLSScheme asserts that ssl://, tls://, and mqtts://
// broker URLs are now accepted by parseConfig — the TD-08 reject-guard was
// removed once dialBroker actually wired TLS (Task 9.9, Decision 11). The
// scheme itself carries no extra validation at parseConfig time; dialBroker
// is what branches on it (net.Dial vs tls.Dial).
func TestParseConfig_AcceptsTLSScheme(t *testing.T) {
	for _, scheme := range []string{"ssl", "tls", "mqtts"} {
		cfg := pkgsink.SinkConfig{
			MQTTBrokerURL: scheme + "://broker:8883",
			MQTTTopic:     "x",
		}
		pc, err := parseConfig(cfg)
		if err != nil {
			t.Errorf("scheme %q: expected parseConfig to accept it, got error: %v", scheme, err)
			continue
		}
		if pc.brokerURL != scheme+"://broker:8883" {
			t.Errorf("scheme %q: brokerURL = %q, want %q", scheme, pc.brokerURL, scheme+"://broker:8883")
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
	_, _, err := dialBroker(&parsedConfig{brokerURL: "tcp://127.0.0.1:1"})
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
	_, _, err := dialBroker(&parsedConfig{brokerURL: "://noscheme"})
	if err == nil {
		t.Fatal("expected error for malformed URL")
	}
}

func TestDialBroker_NoHost(t *testing.T) {
	_, _, err := dialBroker(&parsedConfig{brokerURL: "tcp://"})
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

// TestDialBroker_TLS_SelfSignedCert proves dialBroker performs a real TLS
// handshake for ssl:// schemes. It generates a self-signed CA + server
// certificate at runtime (crypto/x509, ECDSA P-256 — fast to generate, no
// external tooling), writes the CA cert to a temp file, starts a
// tls.Listen-based fake broker on 127.0.0.1 that accepts exactly one
// connection, and dials it via dialBroker with an ssl:// URL and
// MQTTCACert pointing at the temp CA file. Success means the handshake
// completed and dialBroker returned a live net.Conn wrapping *tls.Conn.
//
// This does not exercise the MQTT CONNACK protocol — that is already
// covered by TestMQTTSink_ExternalBroker_WriteReachesSubscriber (plain TCP)
// in sink_integration_test.go. This test isolates the TLS-dial step alone,
// which is the part Task 9.9 actually changed.
func TestDialBroker_TLS_SelfSignedCert(t *testing.T) {
	serverCert, caPEM := generateSelfSignedCertForTest(t)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write ca file: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	acceptErrCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			acceptErrCh <- err
			return
		}
		defer conn.Close()
		// Force the handshake to complete server-side too, so a failure
		// on either end is visible.
		if tlsConn, ok := conn.(*tls.Conn); ok {
			acceptErrCh <- tlsConn.Handshake()
			return
		}
		acceptErrCh <- nil
	}()

	parsed := &parsedConfig{
		brokerURL: "ssl://" + ln.Addr().String(),
		caCert:    caFile,
	}
	clientConn, host, err := dialBroker(parsed)
	if err != nil {
		t.Fatalf("dialBroker: %v", err)
	}
	defer clientConn.Close()

	if host != ln.Addr().String() {
		t.Errorf("host: got %q, want %q", host, ln.Addr().String())
	}
	if _, ok := clientConn.(*tls.Conn); !ok {
		t.Fatalf("dialBroker returned %T, want *tls.Conn (TLS handshake did not happen)", clientConn)
	}

	select {
	case err := <-acceptErrCh:
		if err != nil {
			t.Fatalf("server-side handshake: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server never accepted/handshook the connection within 3s")
	}
}

// generateSelfSignedCertForTest creates an ephemeral ECDSA P-256 self-signed
// certificate valid for "127.0.0.1" and returns it as a tls.Certificate
// (for the test's TLS listener) plus its PEM encoding (for dialBroker's
// caCert, so the client trusts exactly this one cert). P-256 is used
// because it is fast to generate and universally supported — this
// certificate exists only for the lifetime of one test run.
func generateSelfSignedCertForTest(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "arx-core mqtt TLS test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ec private key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("build tls.Certificate: %v", err)
	}
	return cert, certPEM
}
