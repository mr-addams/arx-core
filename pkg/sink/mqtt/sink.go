// ========================== Module: pkg/sink/mqtt — MQTT Sink ============================
//   Publishes pipeline events to an external MQTT broker via the
//   eclipse/paho.golang v0.23.0 client library. Serialization is delegated to
//   an injected Formatter (pkg/sink/format.Formatter); the sink owns only the
//   paho-client lifecycle (Connect / Publish / Disconnect) and the statistics
//   counters.
//
//   GATE B / Flow 083: the sink calls s.formatter.Format(event) directly on
//   the generic *plugin.Event; the injected Formatter owns any payload
//   type-assertion. The core sink has no knowledge of the payload type.
//
//   PACKAGE-LEVEL CHOICE (Phase 6 / T6.4 brief — "decide in place"):
//   The paho Client is constructed and Connect() is called eagerly inside
//   NewSink. Rationale:
//     - paho.ClientConfig.Conn must be a live net.Conn at construction time;
//       constructing a client without a working Conn and reconnecting later
//       would require duplicating the dial logic in two places.
//     - Eager connect surfaces broker-side configuration errors at sink
//       startup, before the pipeline has begun producing events. A
//       "configured but not yet connected" sink would defer the first
//       failure to the first Write, where it is harder to recover.
//   The cost is that NewSink may block briefly on TCP + MQTT-CONNECT; this
//   is acceptable for a sink (lifespan = entire pipeline runtime) and
//   matches the eager pattern used by pkg/sink/file.NewFileSink.

package mqtt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eclipse/paho.golang/paho"
	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
	"github.com/mr-addams/arx-core/pkg/sink/format"
)

// pluginVersion is the declared version of the MQTT sink. Bumped in
// lockstep with Phase-level changes that alter the data contract or the
// configuration surface; matches the versioning rule used by
// pkg/source/mqtt.
const pluginVersion = "0.1.0"

// mqttClient — minimal subset of *paho.Client that the sink uses.
//
// Defined as an unexported interface so unit tests can inject a fake without
// pulling in a real broker connection. The production path stores a real
// *paho.Client, which satisfies this interface via its Publish and
// Disconnect methods.
type mqttClient interface {
	Publish(ctx context.Context, p *paho.Publish) (*paho.PublishResponse, error)
	Disconnect(d *paho.Disconnect) error
}

// Sink — MQTT client-sink. Publishes events to an external MQTT broker using
// the paho client library.
//
// Fields:
//   - name:      human-readable identifier "mqtt:<topic>@<host:port>". Used in logs/metrics.
//   - cfg:       validated runtime config (brokerURL/topic/qos/clientID/...).
//   - formatter: serializer from Event → bytes. Injected; the sink has no built-in default.
//   - client:    paho client (or fake in tests). Owns the network connection.
//   - conn:      underlying net.Conn; kept so Close can shut it down after Disconnect.
//   - closeOnce: ensures Disconnect runs exactly once even on repeated Close() calls.
//   - mu:        serializes publish/close so that the paho client's internal
//     state (conn, ack tracker) is not observed mid-shutdown.
//     paho.Client.Publish is internally serialized on QoS 0 but
//     the QoS 1+ paths need an external mutex to avoid racing
//     with Disconnect. Conservative choice — costs nothing for
//     the workload profile of a sink.
//   - eventsWritten / dropped / errors: atomic counters for Stats().
type Sink struct {
	name      string
	cfg       *parsedConfig
	formatter format.Formatter

	client    mqttClient
	conn      net.Conn
	closeOnce sync.Once

	mu sync.Mutex

	eventsWritten atomic.Int64
	dropped       atomic.Int64
	errors        atomic.Int64
}

// NewSink creates a new MQTT sink and connects to the broker.
//
// formatter is required — the sink has no built-in default. Product code
// injects a concrete Formatter (a fail2ban line formatter, JSON formatter,
// or sentinel-threat NDJSON formatter) at pipeline assembly time.
//
// Construction steps:
//  1. parseConfig — validates required fields (brokerURL, topic) and QoS range.
//  2. dial brokerURL — net.Dial for tcp:// / mqtt:// / ws:// / wss:// schemes;
//     tls.Dial (with a *tls.Config built from MQTTTLSCert / MQTTTLSKey /
//     MQTTCACert via buildTLSConfig) for ssl:// / tls:// / mqtts:// schemes.
//     The resulting tls.Conn is handed to paho.NewClient — paho.golang is
//     TLS-agnostic and treats it the same as a plain net.Conn.
//  3. construct paho.Client and call Connect() — establishes the MQTT
//     session (CONNACK handshake). A non-zero ReasonCode in the CONNACK
//     is treated as a construction error.
//
// Returns: configured Sink on success, error on parse/dial/connect failure.
//
// Note: NewSink may block briefly on TCP + MQTT-CONNECT. The pipeline should
// construct sinks before starting to emit events; see package-level
// "PACKAGE-LEVEL CHOICE" comment.
func NewSink(cfg pkgsink.SinkConfig, formatter format.Formatter) (*Sink, error) {
	if formatter == nil {
		return nil, fmt.Errorf("mqtt sink: formatter must not be nil")
	}
	parsed, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}

	conn, host, err := dialBroker(parsed)
	if err != nil {
		return nil, fmt.Errorf("mqtt sink %s: dial: %w", parsed.brokerURL, err)
	}

	pahoClient := paho.NewClient(paho.ClientConfig{
		Conn:          conn,
		ClientID:      parsed.clientID,
		PacketTimeout: 10 * time.Second,
		// Session / PingHandler / Router default to in-memory / standard
		// implementations when nil (verified in paho v0.23.0 client.go).
		// We do not receive messages in a sink, so the default StandardRouter
		// (which drops unmatched publishes) is the right choice.
	})

	connectPacket := &paho.Connect{
		ClientID:   parsed.clientID,
		KeepAlive:  30,
		CleanStart: true,
	}
	if parsed.username != "" {
		connectPacket.UsernameFlag = true
		connectPacket.Username = parsed.username
	}
	if parsed.password != "" {
		connectPacket.PasswordFlag = true
		connectPacket.Password = []byte(parsed.password)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	connack, err := pahoClient.Connect(ctx, connectPacket)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("mqtt sink %s: connect: %w", parsed.brokerURL, err)
	}
	if connack != nil && connack.ReasonCode >= 0x80 {
		_ = conn.Close()
		return nil, fmt.Errorf("mqtt sink %s: connect refused, reason code 0x%02x", parsed.brokerURL, connack.ReasonCode)
	}

	s := &Sink{
		name:      "mqtt:" + parsed.topic + "@" + host,
		cfg:       parsed,
		formatter: formatter,
		client:    pahoClient,
		conn:      conn,
	}
	return s, nil
}

// Name returns the sink identifier.
// Called from: pipeline (logging, error messages).
func (s *Sink) Name() string { return s.name }

// Close disconnects the paho client and closes the underlying network
// connection. Idempotent — safe to call multiple times; subsequent calls
// are no-ops.
//
// Close acquires the publish mutex so it never races with an in-flight
// Write (the paho client is not safe to Disconnect mid-Publish).
//
// Called from: pipeline during shutdown.
// Blocking: brief — paho's Disconnect sends a DISCONNECT packet and
// closes the conn.
func (s *Sink) Close() error {
	var firstErr error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		// Best-effort MQTT DISCONNECT; paho's Disconnect also closes the conn,
		// but we close again here so the caller's defer-close pattern is
		// honoured even if the paho client was never successfully created
		// (defensive — in practice NewSink guarantees a non-nil client or
		// returns an error).
		if s.client != nil {
			_ = s.client.Disconnect(&paho.Disconnect{ReasonCode: 0})
			s.client = nil
		}
		if s.conn != nil {
			firstErr = s.conn.Close()
			s.conn = nil
		}
	})
	return firstErr
}

// Stats returns a point-in-time snapshot of operational counters.
// Called from: pipeline (metrics reporting).
func (s *Sink) Stats() plugin.SinkStats {
	return plugin.SinkStats{
		EventsWritten: s.eventsWritten.Load(),
		Dropped:       s.dropped.Load(),
		Errors:        s.errors.Load(),
	}
}

// Manifest returns the static manifest for the MQTT sink.
//
// Role is RoleSink. InputType is TypeScoredEvent (same as file-sink — the
// engine feeds scored events to the sink stage). OutputType is TypeNone:
// the sink is terminal, it does not produce data for downstream plugins.
func (s *Sink) Manifest() plugin.Manifest {
	return plugin.Manifest{
		PluginID:      "mqtt",
		PluginVersion: pluginVersion,
		Role:          plugin.RoleSink,
		InputType:     plugin.TypeScoredEvent,
		OutputType:    plugin.TypeNone,
		Tags:          []string{"mqtt", "sink", "egress", "iot", "telemetry"},
	}
}

// Write serializes event via the injected Formatter and publishes the bytes
// to the configured MQTT topic with the configured QoS.
//
// ctx is propagated to paho.Publish so a shutdown signal can cancel an
// in-flight publish (the paho client's QoS-1+ paths honour ctx via the
// internal session timeout).
//
// On error, the Errors counter is incremented and the error is returned
// (the pipeline decides whether to retry or drop). On success,
// EventsWritten is incremented.
//
// Thread-safety: paho.Client.Publish is internally serialized for QoS 0
// (single goroutine writes the packet), but the QoS 1+ paths use the
// session manager's ACK tracker. The sink takes its own mutex to make
// publish + Disconnect mutually exclusive — the conservative cost is
// negligible for the workload profile of a sink.
func (s *Sink) Write(ctx context.Context, event *plugin.Event) error {
	if event == nil {
		s.errors.Add(1)
		return fmt.Errorf("mqtt sink %s: nil event", s.name)
	}

	payload, err := s.formatter.Format(event)
	if err != nil {
		s.errors.Add(1)
		return fmt.Errorf("mqtt sink %s: format: %w", s.name, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.client == nil {
		// Sink was closed (or never finished construction). Treat as a
		// drop with an error so the caller knows the event was not lost
		// silently.
		s.dropped.Add(1)
		return fmt.Errorf("mqtt sink %s: sink is closed", s.name)
	}

	pb := &paho.Publish{
		Topic:   s.cfg.topic,
		QoS:     byte(s.cfg.qos),
		Payload: payload,
	}

	if _, err := s.client.Publish(ctx, pb); err != nil {
		s.errors.Add(1)
		return fmt.Errorf("mqtt sink %s: publish: %w", s.name, err)
	}
	s.eventsWritten.Add(1)
	return nil
}

// dialBroker extracts host:port from parsed.brokerURL and dials the broker.
// For plain schemes (tcp://, mqtt://, ws://, wss://) it uses net.Dial —
// behaviour unchanged from before TLS was wired. For TLS schemes (ssl://,
// tls://, mqtts://) it builds a *tls.Config from parsed.tlsCert / tlsKey /
// caCert via buildTLSConfig and dials with tls.Dial — the resulting tls.Conn
// is returned (it satisfies net.Conn, so paho.NewClient accepts it without
// changes).
//
// Default ports follow the MQTT spec: 1883 for tcp:// / mqtt://, 8883 for
// ssl:// / tls:// / mqtts://. The returned host string reflects the resolved
// port (used for naming/logging).
//
// Returns the live net.Conn, the resolved host:port, and any dial error.
func dialBroker(parsed *parsedConfig) (net.Conn, string, error) {
	u, err := url.Parse(parsed.brokerURL)
	if err != nil {
		return nil, "", fmt.Errorf("parse broker url %q: %w", parsed.brokerURL, err)
	}
	if u.Host == "" {
		return nil, "", fmt.Errorf("broker url %q has no host", parsed.brokerURL)
	}
	// Default to standard MQTT ports when the operator did not pin one:
	// 1883 for plain schemes, 8883 for TLS schemes. Honour explicit ports
	// when set.
	if u.Port() == "" {
		switch u.Scheme {
		case "tcp", "mqtt":
			u.Host = u.Host + ":1883"
		case "ssl", "tls", "mqtts":
			u.Host = u.Host + ":8883"
		}
	}
	switch u.Scheme {
	case "ssl", "tls", "mqtts":
		tlsConfig, err := buildTLSConfig(parsed)
		if err != nil {
			return nil, "", fmt.Errorf("tls config: %w", err)
		}
		conn, err := tls.Dial("tcp", u.Host, tlsConfig)
		if err != nil {
			return nil, "", fmt.Errorf("tls dial %q: %w", u.Host, err)
		}
		return conn, u.Host, nil
	default:
		conn, err := net.Dial("tcp", u.Host)
		if err != nil {
			return nil, "", fmt.Errorf("dial %q: %w", u.Host, err)
		}
		return conn, u.Host, nil
	}
}

// buildTLSConfig constructs a *tls.Config from parsed.tlsCert / tlsKey /
// caCert. Mirrors pkg/sink/loki/sink.go's buildHTTPClient TLS wiring,
// adapted to return *tls.Config instead of a configured *http.Client. When
// none of the three fields are set, returns an empty *tls.Config (no client
// cert, system trust pool, no verify-mode overrides) — tls.Dial then uses
// the system trust store to verify the broker's certificate, the same as
// net/http's default transport does for https:// URLs.
//
// Returns an error if the client cert/key pair cannot be loaded, the CA file
// cannot be read, or the CA file contains no valid PEM certificates.
func buildTLSConfig(parsed *parsedConfig) (*tls.Config, error) {
	tlsConfig := &tls.Config{}
	if parsed.tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(parsed.tlsCert, parsed.tlsKey)
		if err != nil {
			return nil, fmt.Errorf("load client cert/key: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	if parsed.caCert != "" {
		caPEM, err := os.ReadFile(parsed.caCert)
		if err != nil {
			return nil, fmt.Errorf("read ca cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("ca cert %s: no valid certificates found", parsed.caCert)
		}
		tlsConfig.RootCAs = pool
	}
	return tlsConfig, nil
}

// newSinkWithClient is the test-only constructor. It builds a *Sink
// without dialing or performing MQTT CONNECT — the caller supplies the
// pre-built mqttClient (a fake in tests, a real paho.Client in production
// wiring tests if ever needed) and an optional net.Conn.
//
// conn may be nil for tests that do not exercise Close. If non-nil, the
// sink's Close method will close it (in addition to Disconnect on the
// client).
//
// The host argument is used for the sink's display name only ("mqtt:<topic>@<host>"),
// and is not validated.
func newSinkWithClient(cfg pkgsink.SinkConfig, formatter format.Formatter, client mqttClient, conn net.Conn, host string) (*Sink, error) {
	if formatter == nil {
		return nil, fmt.Errorf("mqtt sink: formatter must not be nil")
	}
	parsed, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Sink{
		name:      "mqtt:" + parsed.topic + "@" + host,
		cfg:       parsed,
		formatter: formatter,
		client:    client,
		conn:      conn,
	}, nil
}
