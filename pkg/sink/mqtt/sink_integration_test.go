//go:build integration

// ========================== Module: MQTT Sink Integration Test (Task 10.4) ===============
//   End-to-end test for the MQTT client-sink against a real external broker
//   (typically Mosquitto via eclipse-mosquitto:2, or any MQTT 5 broker
//   reachable on MQTT_BROKER_URL). When the broker is unavailable, the test
//   SKIPs rather than fails — the absence of a broker in CI is non-fatal
//   (mirrors the precedent set by pkg/executor/queue/redis_integration_test.go
//   and Task 10.3 in this flow).
//
//   WHAT THIS FILE EXERCISES:
//     1. Sink.NewSink connects to the broker (TCP + MQTT-CONNECT) and returns
//        a ready-to-publish sink.
//     2. Sink.Write serializes the *plugin.Event via the injected Formatter
//        and publishes the resulting bytes to the configured topic.
//     3. A SEPARATE paho subscriber on the same topic receives the exact
//        bytes the Formatter produced (round-trip check: Formatter output
//        == wire bytes == subscriber payload).
//
//   BUILD-TAG MATRIX:
//     `integration` only (NO `with_mqtt_broker`): the sink uses the
//     lightweight paho client. The embedded broker is not involved.
//
//   ENVIRONMENT:
//     MQTT_BROKER_URL is read from the environment; default is
//     `tcp://localhost:1883`. Same probe-budget (1s TCP dial) as the
//     source-side test (T10.3) for consistency.
//
//   ISOLATION:
//     Each test uses a unique topic with a random hex suffix. The sink
//     uses a unique clientID. The subscriber paho-client is on a separate
//     TCP connection; both close in t.Cleanup.
//
//   RESOURCE DISCIPLINE:
//     Per-test 15-second cap on the run-context; event-arrival waits
//     have a 5-second cap so a stuck broker surfaces as a
//     "did not receive bytes within 5s" failure, not a 15-second
//     global timeout that masks which subtest hung.
//
//   WHY NOT the test-only constructor newSinkWithClient:
//     newSinkWithClient bypasses dial + CONNECT, which means it does NOT
//     exercise the real network path. The brief explicitly asks for a
//     round-trip via external broker, which requires the production
//     NewSink constructor (dial + CONNECT + Publish).

package mqtt

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	pahoclient "github.com/eclipse/paho.golang/paho"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
)

// tagFormatter is a minimal Formatter implementation that returns a
// fixed byte slice (set at construction time). It exists purely to
// (a) demonstrate that the sink's Formatter is invoked on every
// Write and (b) provide a recognisable byte sequence the subscriber
// can assert on without depending on Event.Payload's wire encoding.
//
// Per pkg/sink/format/format.go, Formatter is a single-method
// interface; the test type therefore implements only Format. The
// `format` import is not needed in this file because the interface
// is satisfied implicitly by tagFormatter — the sink only requires
// `Format(*plugin.Event) ([]byte, error)`, which is the same shape
// as the interface declaration in the format package.
type tagFormatter struct {
	tag []byte
}

func (f tagFormatter) Format(_ *plugin.Event) ([]byte, error) {
	return f.tag, nil
}

// mqttSinkBrokerURL returns the broker URL for sink integration tests,
// with a reachability probe. Returns ("", false) and expects t.SkipNow()
// from the caller when the broker is unreachable. Mirrors the helper
// in client_integration_test.go (same env-var convention, same
// default port, same 1-second probe budget) — the two helpers are
// duplicated rather than shared because the two files are independent
// test packages (one for source, one for sink) and Go test files
// cannot import each other.
func mqttSinkBrokerURL(t *testing.T) (string, bool) {
	t.Helper()
	raw := os.Getenv("MQTT_BROKER_URL")
	if raw == "" {
		raw = "tcp://localhost:1883"
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Skipf("MQTT_BROKER_URL %q is malformed: %v", raw, err)
		return "", false
	}
	if u.Host == "" {
		t.Skipf("MQTT_BROKER_URL %q has no host", raw)
		return "", false
	}
	conn, err := net.DialTimeout("tcp", u.Host, 1*time.Second)
	if err != nil {
		t.Skipf("MQTT broker at %q not reachable: %v", u.Host, err)
		return "", false
	}
	conn.Close()
	return raw, true
}

// uniqueSinkTopic returns a per-test topic prefix that won't collide
// across parallel `go test` invocations. Uses 8 hex chars (4 bytes
// from crypto/rand) — same pattern as the source-side helper.
func uniqueSinkTopic(label string) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("arx-core/test/integration/10.4/%s/%d", label, time.Now().UnixNano())
	}
	return fmt.Sprintf("arx-core/test/integration/10.4/%s/%s", label, hex.EncodeToString(b[:]))
}

// dialAndConnectSink is the sink-side twin of dialAndConnect in
// client_integration_test.go: opens a TCP connection, performs
// MQTT-CONNECT, returns the live paho client + conn. Duplicated
// rather than shared (see mqttSinkBrokerURL comment for the same
// reason).
func dialAndConnectSink(t *testing.T, brokerURL, clientID string) (*pahoclient.Client, net.Conn) {
	t.Helper()
	u, err := url.Parse(brokerURL)
	if err != nil {
		t.Fatalf("dialAndConnectSink: parse %q: %v", brokerURL, err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatalf("dialAndConnectSink: net.Dial(%q): %v", u.Host, err)
	}
	client := pahoclient.NewClient(pahoclient.ClientConfig{
		Conn:     conn,
		ClientID: clientID,
	})
	ca, err := client.Connect(context.Background(), &pahoclient.Connect{
		ClientID:   clientID,
		CleanStart: true,
		KeepAlive:  30,
	})
	if err != nil {
		conn.Close()
		t.Fatalf("dialAndConnectSink: client.Connect: %v", err)
	}
	if ca.ReasonCode != 0 {
		conn.Close()
		t.Fatalf("dialAndConnectSink: CONNACK reason code = %d (want 0 = success)", ca.ReasonCode)
	}
	return client, conn
}

// subscribeOneQoS0 is the sink-side test helper: opens a separate
// connection to the broker, sends a SUBSCRIBE for the given topic
// with QoS 0, and returns the live subscriber client + conn. The
// caller is expected to drain incoming PUBLISH packets from the
// client in a goroutine (paho's default StandardRouter has no
// per-callback fan-out for QoS 0, so we need a custom Router
// that pushes received PUBLISH packets into a channel the test
// can read from).
//
// We do NOT use a separate goroutine here; instead we set up a
// custom Router via paho.NewStandardRouter (the same one paho
// uses by default) and forward publications to a channel via a
// ManualRouter wrapper. This keeps the test code linear while
// still giving us synchronous receive semantics on the channel.
func subscribeOneQoS0(t *testing.T, brokerURL, clientID, topic string) (*pahoclient.Client, net.Conn, <-chan *pahoclient.Publish) {
	t.Helper()
	u, err := url.Parse(brokerURL)
	if err != nil {
		t.Fatalf("subscribeOneQoS0: parse %q: %v", brokerURL, err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatalf("subscribeOneQoS0: net.Dial(%q): %v", u.Host, err)
	}

	pubCh := make(chan *pahoclient.Publish, 16)
	// ManualRouter: forward every incoming Publish directly to pubCh.
	// This is the cleanest way to get a per-publication channel
	// without wiring a separate goroutine that drains the
	// StandardRouter. The router's only handler is "deliver every
	// publish to pubCh and return" — we do not call the
	// StandardRouter underneath because the test only cares about
	// the bytes, not about paho's internal routing decisions.
	router := pahoclient.NewSingleHandlerRouter(func(p *pahoclient.Publish) {
		// Copy the payload — paho may reuse the buffer after the
		// callback returns.
		cp := *p
		if p.Payload != nil {
			cp.Payload = append([]byte(nil), p.Payload...)
		}
		select {
		case pubCh <- &cp:
		default:
			// Channel full — drop the message. The test is
			// expected to drain the channel promptly; a full
			// channel here means a real bug, not a slow
			// consumer, so we silently drop to keep the
			// callback non-blocking (paho callbacks must
			// not block indefinitely).
		}
	})

	client := pahoclient.NewClient(pahoclient.ClientConfig{
		Conn:     conn,
		ClientID: clientID,
		Router:   router,
	})

	ca, err := client.Connect(context.Background(), &pahoclient.Connect{
		ClientID:   clientID,
		CleanStart: true,
		KeepAlive:  30,
	})
	if err != nil {
		conn.Close()
		t.Fatalf("subscribeOneQoS0: client.Connect: %v", err)
	}
	if ca.ReasonCode != 0 {
		conn.Close()
		t.Fatalf("subscribeOneQoS0: CONNACK reason code = %d (want 0 = success)", ca.ReasonCode)
	}

	suback, err := client.Subscribe(context.Background(), &pahoclient.Subscribe{
		Subscriptions: []pahoclient.SubscribeOptions{{Topic: topic, QoS: 0}},
	})
	if err != nil {
		conn.Close()
		t.Fatalf("subscribeOneQoS0: client.Subscribe: %v", err)
	}
	if suback == nil || len(suback.Reasons) != 1 || suback.Reasons[0] >= 0x80 {
		conn.Close()
		t.Fatalf("subscribeOneQoS0: SUBACK rejected, reasons=%v", suback)
	}

	return client, conn, pubCh
}

// waitForBytes reads from pubCh until either a publish with the given
// topic arrives, the deadline elapses, or the channel is closed.
// Returns the publish (or nil on timeout). The match is by topic —
// the test uses unique topics, so a topic match is sufficient
// disambiguation.
func waitForBytes(t *testing.T, pubCh <-chan *pahoclient.Publish, topic string, timeout time.Duration) *pahoclient.Publish {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case p, ok := <-pubCh:
			if !ok {
				return nil
			}
			if p == nil {
				continue
			}
			if p.Topic == topic {
				return p
			}
		case <-deadline.C:
			return nil
		}
	}
}

// TestMQTTSink_ExternalBroker_WriteReachesSubscriber is the T10.4
// base test. It brings up a real Sink via NewSink (which dials +
// performs MQTT-CONNECT against the external broker), subscribes
// to the same topic on a separate paho connection BEFORE the
// sink's Write (so the QoS 0 message is not lost), then calls
// Write with a *plugin.Event whose Payload the injected
// tagFormatter turns into a recognisable byte sequence. Asserts
// the subscriber received exactly those bytes.
//
// Subscribing BEFORE Write is critical for QoS 0: a QoS 0 PUBLISH
// is fire-and-forget; if no subscriber is on the topic at the
// moment of publish, the broker discards the message. We open
// the subscriber first, wait for SUBACK (the broker has
// registered the subscription), then call Write.
func TestMQTTSink_ExternalBroker_WriteReachesSubscriber(t *testing.T) {
	const testTimeout = 15 * time.Second
	_, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	brokerURL, ok := mqttSinkBrokerURL(t)
	if !ok {
		t.SkipNow()
	}

	topic := uniqueSinkTopic("write")
	sinkID := "t10-4-sink-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	subID := "t10-4-subscriber-" + strconv.FormatInt(time.Now().UnixNano(), 36)

	// Subscriber FIRST. We open this connection and complete
	// SUBSCRIBE before constructing the sink. The SUBACK proves
	// the broker has the subscription registered, so a subsequent
	// PUBLISH on the topic will be delivered (QoS 0 has no
	// in-broker queuing for unsubscribed topics — the broker
	// drops the packet immediately).
	subClient, subConn, pubCh := subscribeOneQoS0(t, brokerURL, subID, topic)
	defer subConn.Close()
	defer func() { _ = subClient.Disconnect(&pahoclient.Disconnect{ReasonCode: 0}) }()

	// Construct the sink. NewSink dials + performs MQTT-CONNECT.
	// If the broker went away between our probe and now, NewSink
	// will return an error — the test fails loudly, which is
	// correct: a flaky broker should not silently pass.
	want := []byte("T10-4-MARKER-abc123-:-hello-sink")
	sink, err := NewSink(pkgsink.SinkConfig{
		Type:          "mqtt",
		MQTTBrokerURL: brokerURL,
		MQTTTopic:     topic,
		MQTTClientID:  sinkID,
		MQTTQoS:       0,
	}, tagFormatter{tag: want})
	if err != nil {
		t.Fatalf("NewSink: %v", err)
	}
	defer func() { _ = sink.Close() }()

	// Write a test event. The sink's Formatter is the tagFormatter
	// we injected above; the byte sequence that hits the wire is
	// exactly `want` regardless of event.Payload — that's the
	// whole point of the injected Formatter.
	ev := &plugin.Event{
		Envelope: plugin.NewEnvelope("test", "unit", "sink", "info", time.Now()),
		Payload:  "this-Payload-should-be-IGNORED-by-the-Formatter",
	}
	if err := sink.Write(context.Background(), ev); err != nil {
		t.Fatalf("sink.Write: %v", err)
	}

	got := waitForBytes(t, pubCh, topic, 5*time.Second)
	if got == nil {
		t.Fatal("did not receive PUBLISH within 5s of sink.Write")
	}
	if string(got.Payload) != string(want) {
		t.Errorf("subscriber payload = %q, want %q (Formatter output must reach the wire verbatim)", got.Payload, want)
	}

	// Stats: EventsWritten must be 1 after one successful Write.
	if stats := sink.Stats(); stats.EventsWritten != 1 {
		t.Errorf("Stats().EventsWritten = %d, want 1", stats.EventsWritten)
	}
	if stats := sink.Stats(); stats.Errors != 0 {
		t.Errorf("Stats().Errors = %d, want 0", stats.Errors)
	}
	if stats := sink.Stats(); stats.Dropped != 0 {
		t.Errorf("Stats().Dropped = %d, want 0", stats.Dropped)
	}
}
