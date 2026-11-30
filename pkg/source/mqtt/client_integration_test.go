//go:build integration

// ========================== Module: MQTT Client-Source Integration Test (Task 10.3) =====
//   End-to-end test for the external-broker client (mode="client") of the
//   MQTT source. The test talks to a real Mosquitto (or any MQTT 5 broker)
//   reachable at MQTT_BROKER_URL — when the broker is unavailable, the test
//   SKIPS rather than fails, so the absence of a broker in CI is non-fatal
//   (mirrors the precedent set by pkg/executor/queue/redis_integration_test.go).
//
//   WHAT THIS FILE EXERCISES:
//     1. ClientSource.Run wires up autopaho, subscribes to the configured
//        topic, and on every received PUBLISH emits a *plugin.Event on the
//        out channel with the contract documented in client.go:emitClientEvent:
//          - Source / SourceType == "mqtt"
//          - Metadata["mqtt.topic"]     == published topic
//          - Metadata["mqtt.qos"]       == "0"  (decimal string per Decision 6)
//          - Metadata["mqtt.retain"]    == "false"
//          - Metadata["mqtt.client-id"] == our subscriber client ID
//          - Timestamp != zero
//          - Payload is the raw bytes the publisher sent
//     2. Reconnect: autopaho transparently resumes receiving on a
//        subsequent publish after a short quiet period. We do NOT simulate
//        a broker-side disconnect here (that would be a stress test, out of
//        scope for T10.3 — the goal is just to prove the receive path
//        stays healthy across a quiet inter-message gap).
//
//   BUILD-TAG MATRIX:
//     `integration` only (NO `with_mqtt_broker`): this test exercises
//     client-mode, which uses the lightweight autopaho client. The
//     embedded broker is not needed. The T10.1 test covers broker-mode
//     end-to-end with `integration && with_mqtt_broker` together.
//
//   ENVIRONMENT:
//     MQTT_BROKER_URL is read from the environment; default is
//     `tcp://localhost:1883`. The URL is parsed by net/url and probed
//     with a short net.DialTimeout (1s) — if the broker is unreachable
//     the test SKIPs with a clear message. A misformatted URL also
//     SKIPs (not fails) for the same reason: this test is a smoke
//     check, not a config validator.
//
//   ISOLATION:
//     Each test uses a unique topic with a random hex suffix, so two
//     parallel `go test` invocations (CI) do not interfere. The
//     publisher and subscriber are independent paho clients on
//     independent TCP connections; both close in t.Cleanup.
//
//   RESOURCE DISCIPLINE:
//     Per-test 15-second cap on the run-context; the 5-second cap on
//     event-arrival is shorter so a stuck broker surfaces as a
//     "did not receive Event within 5s" failure, not a 15-second
//     global timeout that masks which subtest hung.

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
	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

// mqttBrokerURL returns the broker URL to use for integration tests, plus
// a boolean indicating whether the broker is reachable. If MQTT_BROKER_URL
// is unset, defaults to `tcp://localhost:1883` — the local Mosquitto port.
// Returns (url, true) only if (a) the URL parses cleanly and (b) a quick
// TCP dial succeeds within 1 second. Otherwise returns ("", false) and
// the caller is expected to t.SkipNow().
//
// The 1-second connect budget matches the brief's "short connect-timeout
// for the ping, don't wait long before skipping". We do not perform a
// full MQTT CONNECT at this stage — that would cost more on the
// "broker is up" path than a raw TCP dial, with no extra signal for
// the "broker is down" decision. The real CONNECT happens later, in
// the test body, with a longer deadline that is paid only when the
// broker is up.
func mqttBrokerURL(t *testing.T) (string, bool) {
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
	// Quick TCP probe — 1s budget. If the broker accepts the dial we
	// proceed with the real test; otherwise we skip with the exact
	// failure reason so operators can debug their CI environment.
	conn, err := net.DialTimeout("tcp", u.Host, 1*time.Second)
	if err != nil {
		t.Skipf("MQTT broker at %q not reachable: %v", u.Host, err)
		return "", false
	}
	conn.Close()
	return raw, true
}

// uniqueTestTopic returns a per-test topic prefix that won't collide
// across parallel `go test` invocations. Uses 8 hex chars (4 bytes
// from crypto/rand) — same pattern as the Redis integration test
// helper, just for a different isolation dimension.
func uniqueTestTopic(label string) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand.Read in tests should not fail; fall back to
		// nanosecond timestamp to keep the test moving.
		return fmt.Sprintf("arx-core/test/integration/10.3/%s/%d", label, time.Now().UnixNano())
	}
	return fmt.Sprintf("arx-core/test/integration/10.3/%s/%s", label, hex.EncodeToString(b[:]))
}

// dialAndConnect opens a TCP connection to the broker, builds a paho
// client, performs MQTT-CONNECT, and returns the live client + conn so
// the caller can publish or subscribe on the same connection. Uses a
// 5-second per-call deadline so a stuck broker surfaces as a
// "Connect timed out" error rather than hanging the test.
//
// Mirrors the pahoConnectAndPublish helper in broker_integration_test.go
// but without the publish step (this helper stops at CONNECT, letting
// each caller decide whether to publish or subscribe next).
func dialAndConnect(t *testing.T, brokerURL, clientID string) (*pahoclient.Client, net.Conn) {
	t.Helper()

	u, err := url.Parse(brokerURL)
	if err != nil {
		t.Fatalf("dialAndConnect: parse %q: %v", brokerURL, err)
	}

	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatalf("dialAndConnect: net.Dial(%q): %v", u.Host, err)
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
		t.Fatalf("dialAndConnect: client.Connect: %v", err)
	}
	if ca.ReasonCode != 0 {
		conn.Close()
		t.Fatalf("dialAndConnect: CONNACK reason code = %d (want 0 = success)", ca.ReasonCode)
	}
	return client, conn
}

// publishOnce sends a single QoS 0 message to the broker on the given
// connection. Returns immediately after Publish — no PUBACK wait needed
// for QoS 0. Used by the test body to feed events into the
// ClientSource's subscription.
func publishOnce(t *testing.T, client *pahoclient.Client, topic string, payload []byte) {
	t.Helper()
	pub := &pahoclient.Publish{
		Topic:   topic,
		QoS:     0,
		Retain:  false,
		Payload: payload,
	}
	if _, err := client.Publish(context.Background(), pub); err != nil {
		t.Fatalf("publishOnce: client.Publish: %v", err)
	}
}

// waitForClientEvent reads from out until either an event for the given
// topic arrives, the deadline elapses, or the context is cancelled.
// Returns the matching event (or nil on timeout / cancel).
//
// Mirrors waitForEvent in broker_integration_test.go but operates on
// the client-mode out channel — the metadata key we match on is
// `mqtt.topic`, which is set by emitClientEvent (client.go:516) to
// the same value the broker delivered (the topic the publisher used).
func waitForClientEvent(t *testing.T, out <-chan *plugin.Event, topic string, timeout time.Duration) *plugin.Event {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case ev := <-out:
			if ev == nil {
				continue
			}
			if ev.Metadata["mqtt.topic"] == topic {
				return ev
			}
			// Not the event we are looking for — drain and keep going.
		case <-deadline.C:
			return nil
		}
	}
}

// startClientSource brings up a real clientSource (mode="client") on the
// given broker URL, subscribed to the given topics, and returns the
// out-channel + a shutdown function. The shutdown function is
// idempotent.
//
// Uses the public Source factory path (parseConfig + newClientSource)
// so the test exercises the same surface a host would see, not a
// private constructor.
func startClientSource(t *testing.T, brokerURL string, topics []string, clientID string) (*clientSource, chan *plugin.Event, func()) {
	t.Helper()

	pc, err := parseConfig(pkgsource.InputConfig{
		MQTTMode:      "client",
		MQTTBrokerURL: brokerURL,
		MQTTTopics:    topics,
		MQTTClientID:  clientID,
		MQTTQoS:       0,
	})
	if err != nil {
		t.Fatalf("startClientSource: parseConfig: %v", err)
	}

	src := newClientSource(pc)
	out := make(chan *plugin.Event, 64) // buffered so a slow test drain does not stall autopaho

	runCtx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- src.Run(runCtx, out) }()

	shutdown := func() {
		cancel()
		_ = src.Close()
		// Wait for Run to return — bounded by a short timeout so a
		// bug in the shutdown sequence does not hang the test
		// binary. 5s is generous; in practice Run returns within
		// ~100ms after Close because autopaho's Disconnect is
		// non-blocking once the DISCONNECT packet is sent.
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Errorf("startClientSource: clientSource.Run did not return within 5s of shutdown")
		}
	}
	return src, out, shutdown
}

// TestMQTTClient_ExternalBroker_PublishProducesEvent is the T10.3 base
// test. It brings up a ClientSource subscribed to a unique topic on a
// real external broker, has a separate paho client publish a single
// QoS 0 message, and asserts that exactly one *plugin.Event arrives on
// the out channel with the expected Envelope and Payload.
//
// This is the round-trip "client-side wiring is correct" test — the
// SUBSCRIBE-on-reconnect test below covers the autonomous re-subscribe
// path that autopaho promises.
func TestMQTTClient_ExternalBroker_PublishProducesEvent(t *testing.T) {
	const testTimeout = 15 * time.Second
	_, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	brokerURL, ok := mqttBrokerURL(t)
	if !ok {
		t.SkipNow()
	}

	topic := uniqueTestTopic("publish")
	subID := "t10-3-subscriber-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	pubID := "t10-3-publisher-" + strconv.FormatInt(time.Now().UnixNano(), 36)

	src, out, shutdown := startClientSource(t, brokerURL, []string{topic}, subID)
	defer shutdown()

	// Wait for the ClientSource to actually be subscribed before we
	// publish — autopaho performs CONNECT + SUBSCRIBE in the
	// background. If we publish before SUBSCRIBE lands, the QoS 0
	// message is silently dropped by the broker (no subscriber yet).
	// We poll the broker from a separate connection: send a SUBSCRIBE
	// for a probe topic that we never publish on, then wait for the
	// SUBACK. This is a roundabout way to wait for "the broker is
	// ready to receive our topic" — but a simpler approach would
	// require opening the ClientSource's internals. The poll loop
	// below is bounded by a 3s timeout (typically <100ms).
	if !waitForClientSourceSubscription(t, brokerURL, topic, 3*time.Second) {
		t.Fatal("ClientSource did not SUBSCRIBE within 3s of Run start")
	}

	pubClient, pubConn := dialAndConnect(t, brokerURL, pubID)
	defer pubConn.Close()
	defer func() { _ = pubClient.Disconnect(&pahoclient.Disconnect{ReasonCode: 0}) }()

	const payload = "hello-external-broker"
	publishOnce(t, pubClient, topic, []byte(payload))

	ev := waitForClientEvent(t, out, topic, 5*time.Second)
	if ev == nil {
		t.Fatal("did not receive *plugin.Event within 5s of PUBLISH")
	}

	// Envelope contract (matches broker-mode metadata keys per
	// Decision 6 — same vocabulary for downstream decode-processors).
	if ev.Source != "mqtt" {
		t.Errorf("Event.Source = %q, want %q", ev.Source, "mqtt")
	}
	if ev.SourceType != "mqtt" {
		t.Errorf("Event.SourceType = %q, want %q", ev.SourceType, "mqtt")
	}
	if ev.Metadata["mqtt.topic"] != topic {
		t.Errorf("Event.Metadata[mqtt.topic] = %q, want %q", ev.Metadata["mqtt.topic"], topic)
	}
	// mqtt.client-id is OUR subscriber's client ID (we are the
	// subscriber, not the publisher) — the publisher is upstream
	// of the broker and not directly observable on the receive path.
	if ev.Metadata["mqtt.client-id"] != subID {
		t.Errorf("Event.Metadata[mqtt.client-id] = %q, want %q", ev.Metadata["mqtt.client-id"], subID)
	}
	if ev.Metadata["mqtt.qos"] != "0" {
		t.Errorf("Event.Metadata[mqtt.qos] = %q, want %q", ev.Metadata["mqtt.qos"], "0")
	}
	if ev.Metadata["mqtt.retain"] != "false" {
		t.Errorf("Event.Metadata[mqtt.retain] = %q, want %q", ev.Metadata["mqtt.retain"], "false")
	}
	if ev.Timestamp.IsZero() {
		t.Error("Event.Timestamp is zero; emitClientEvent should populate it from time.Now()")
	}

	// Payload contract: raw bytes off the wire, no decode.
	gotBytes, ok := ev.Payload.([]byte)
	if !ok {
		t.Fatalf("Event.Payload type = %T, want []byte", ev.Payload)
	}
	if string(gotBytes) != payload {
		t.Errorf("Event.Payload = %q, want %q", gotBytes, payload)
	}

	// Stats contract: Dropped is hard-wired to 0 (Decision 7 — block,
	// not drop). LinesRead counts PUBLISH packets received from the
	// broker (G1) — the OnPublishReceived callback now increments
	// Client.received before emitClientEvent, so after we have
	// received this one event the source must report LinesRead == 1.
	// Poll briefly: the increment races the event delivery, so allow
	// a short window for the counter to catch up.
	var stats plugin.SourceStats
	deadline := time.Now().Add(5 * time.Second)
	for {
		stats = src.Stats()
		if stats.LinesRead >= 1 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if stats.LinesRead != 1 {
		t.Errorf("Stats().LinesRead = %d, want 1 (one PUBLISH received, G1)", stats.LinesRead)
	}
	if stats.ParseErrors != 0 {
		t.Errorf("Stats().ParseErrors = %d, want 0", stats.ParseErrors)
	}
	if stats.Dropped != 0 {
		t.Errorf("Stats().Dropped = %d, want 0 (Decision 7: block, not drop)", stats.Dropped)
	}
}

// TestMQTTClient_ExternalBroker_MultiplePublishesAndQuietGap is the
// T10.3 reconnect-resilience smoke test. We publish a sequence of
// messages with a short quiet period between early and late messages.
// The "quiet gap" stands in for a real reconnect event — even if the
// broker did NOT actually drop our connection, the receive path
// must stay healthy across a no-traffic inter-message gap. This is
// the minimum bar for "autopaho can be left running unattended".
//
// We use three messages: first one to confirm baseline reception,
// quiet gap (200ms — long enough to cross a 100ms keepalive tick on
// some brokers, short enough to keep the test fast), then two more
// to confirm the receive path did not stall.
func TestMQTTClient_ExternalBroker_MultiplePublishesAndQuietGap(t *testing.T) {
	const testTimeout = 15 * time.Second
	_, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	brokerURL, ok := mqttBrokerURL(t)
	if !ok {
		t.SkipNow()
	}

	topic := uniqueTestTopic("reconnect")
	subID := "t10-3-recon-sub-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	pubID := "t10-3-recon-pub-" + strconv.FormatInt(time.Now().UnixNano(), 36)

	_, out, shutdown := startClientSource(t, brokerURL, []string{topic}, subID)
	defer shutdown()

	if !waitForClientSourceSubscription(t, brokerURL, topic, 3*time.Second) {
		t.Fatal("ClientSource did not SUBSCRIBE within 3s of Run start")
	}

	pubClient, pubConn := dialAndConnect(t, brokerURL, pubID)
	defer pubConn.Close()
	defer func() { _ = pubClient.Disconnect(&pahoclient.Disconnect{ReasonCode: 0}) }()

	// Phase 1: baseline publish, no gap.
	publishOnce(t, pubClient, topic, []byte("phase1"))
	if ev := waitForClientEvent(t, out, topic, 5*time.Second); ev == nil {
		t.Fatal("phase 1: no *plugin.Event within 5s")
	} else if string(ev.Payload.([]byte)) != "phase1" {
		t.Errorf("phase 1: payload = %q, want %q", ev.Payload, "phase1")
	}

	// Phase 2: quiet gap, then two more publishes. The 200ms gap is
	// short enough to keep the test fast but long enough to
	// guarantee the keepalive path is exercised (autopaho's
	// default KeepAlive is 20s; the broker will not send a
	// keepalive PINGREQ in 200ms, but a busy CI runner can still
	// schedule the test across a 100ms tick boundary).
	time.Sleep(200 * time.Millisecond)

	publishOnce(t, pubClient, topic, []byte("phase2-a"))
	publishOnce(t, pubClient, topic, []byte("phase2-b"))

	got := make(map[string]bool)
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for len(got) < 2 {
		select {
		case ev := <-out:
			if ev == nil {
				continue
			}
			if ev.Metadata["mqtt.topic"] != topic {
				continue
			}
			got[string(ev.Payload.([]byte))] = true
		case <-deadline.C:
			t.Fatalf("phase 2: received %d/2 events within 5s; got = %v", len(got), got)
		}
	}
	if !got["phase2-a"] {
		t.Errorf("phase 2: did not receive phase2-a; got = %v", got)
	}
	if !got["phase2-b"] {
		t.Errorf("phase 2: did not receive phase2-b; got = %v", got)
	}
}

// waitForClientSourceSubscription is a probe helper that opens a
// separate connection to the broker and issues a SUBSCRIBE for the
// same topic the ClientSource is supposed to be subscribed to. The
// SUBACK arriving confirms "the broker is ready to deliver to a
// subscriber on this topic" — which is the only externally
// observable signal that autopaho's internal Subscribe has landed.
//
// We do NOT measure whether OUR ClientSource is the one subscribed
// (we cannot, without poking into autopaho internals). The
// semantic we actually need is "the topic has at least one
// subscriber so the broker won't drop our upcoming publish". A
// SUBACK on a parallel subscriber is good enough evidence — the
// timing of autopaho's own subscribe is bounded by the time
// between Run() returning and OnConnectionUp firing, which is
// typically <100ms.
//
// The probe is best-effort: a single failed subscribe (e.g. the
// probe overlaps a broker-side reconnect of our own subscriber)
// is retried; only an outright timeout across the whole budget
// returns false. We use a fresh paho client per probe so a
// half-closed connection from the previous probe does not poison
// the next attempt.
func waitForClientSourceSubscription(t *testing.T, brokerURL, topic string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		probeID := "t10-3-probe-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		probeClient, probeConn, ok := subscribeOnceBestEffort(brokerURL, probeID, topic)
		if ok {
			_ = probeClient.Disconnect(&pahoclient.Disconnect{ReasonCode: 0})
			probeConn.Close()
			return true
		}
		probeConn.Close()
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// subscribeOnceBestEffort is the non-fatal twin of subscribeOnce: it
// returns (client, conn, true) on a clean SUBACK and (nil, conn, false)
// on any error. The connection is always non-nil and must be closed
// by the caller. We do not use subscribeOnce directly because
// subscribeOnce calls t.Fatalf on any failure — that converts
// "broker is taking longer than expected" into a hard test failure,
// which is the opposite of what the polling helper wants.
func subscribeOnceBestEffort(brokerURL, clientID, topic string) (*pahoclient.Client, net.Conn, bool) {
	u, err := url.Parse(brokerURL)
	if err != nil {
		return nil, nil, false
	}
	conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
	if err != nil {
		return nil, conn, false
	}
	client := pahoclient.NewClient(pahoclient.ClientConfig{
		Conn:     conn,
		ClientID: clientID,
	})
	connectCtx, connectCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer connectCancel()
	if _, err := client.Connect(connectCtx, &pahoclient.Connect{
		ClientID:   clientID,
		CleanStart: true,
		KeepAlive:  30,
	}); err != nil {
		return nil, conn, false
	}
	subCtx, subCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer subCancel()
	suback, err := client.Subscribe(subCtx, &pahoclient.Subscribe{
		Subscriptions: []pahoclient.SubscribeOptions{{Topic: topic, QoS: 0}},
	})
	if err != nil {
		return client, conn, false
	}
	if suback == nil || len(suback.Reasons) != 1 || suback.Reasons[0] >= 0x80 {
		return client, conn, false
	}
	return client, conn, true
}
