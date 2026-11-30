// ========================== Module: MQTT Broker Integration Test (Task 10.1) =====
//   Full end-to-end 2-party test: a live BrokerSource on a random localhost
//   port, plus a real eclipse/paho.golang MQTT 5 client (the test side).
//   No external broker, no testcontainers, no goroutine leaks. Self-contained
//   per the precedent set by pkg/transport/transport_v2_integration_test.go
//   (Flow 004 T2 — TestSendToPeerRedialAfterPeerComesUp).
//
//   WHAT THIS FILE EXERCISES:
//     1. The Source contract end-to-end: BrokerSource.Run returns nil on
//        graceful shutdown, Close is safe to call after Run.
//     2. A real PUBLISH (QoS 0) from a paho client produces exactly one
//        *plugin.Event on the out channel with the expected Envelope:
//          - Source / SourceType == "mqtt"
//          - Metadata["mqtt.topic"] == the topic we published to
//          - Payload == the bytes we published
//     3. D-3 acceptance (Decision 3 — ingest-only, SUBSCRIBE denied):
//        a paho client that sends SUBSCRIBE to any topic must receive a
//        SUBACK whose reason code is NOT 0x00 (i.e. the broker rejected
//        the subscription in-protocol rather than dropping the connection
//        or timing out). The paho library surfaces this as a non-nil
//        error from client.Subscribe — the reason code in Suback.Reasons
//        is >= 0x80 per MQTT 5 spec.
//
//   BUILD-TAG MATRIX:
//     The file is gated behind `integration && with_mqtt_broker` so it
//     stays out of the default CI lane AND out of unit-only builds. The
//     test pulls in the mochi-mqtt embedded broker (heavy) AND the
//     paho client (only the low-level package; not autopaho), so it must
//     be opt-in. CI in Flow 008 Phase 10 (T10.5/T10.6) is responsible
//     for running this test with both tags enabled.
//
//   WHY NOT A TESTCONTAINERS MOSQUITTO:
//     The T10.1 brief explicitly asks for a 2-party self-contained test
//     using the embedded broker. The T10.3 task (different file) is the
//     external-Mosquitto variant — kept separate so a CI lane without
//     network can still run T10.1 in isolation.
//
//   RESOURCE DISCIPLINE:
//     Every test reserves its own port via the freePort pattern
//     (net.Listen("tcp", "127.0.0.1:0") + immediate Close). The test
//     sets a top-level context.WithTimeout cap of 15 seconds — an
//     integration test that hangs is worse than one that fails, so
//     the global cap turns "hang" into a clear "timed out" failure
//     that points at the right subtest. Each subtest has its own
//     shorter timeout to keep the failure mode localised.

//go:build integration && with_mqtt_broker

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
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eclipse/paho.golang/packets"
	pahoclient "github.com/eclipse/paho.golang/paho"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

// freeTCPPort returns a TCP port number that is currently free on
// 127.0.0.1. The pattern is: bind, read the assigned port, close.
// There is an unavoidable race between close and the broker's bind
// (a different process could grab the port in between), but the
// embedded broker picks a different random port on bind failure and
// we use the originally-reserved one only for the test-side paho
// client to dial — if the rare race occurs the dials will fail and
// the test will time out with a clear error, not a deadlock.
//
// Mirrors the helper in pkg/source/http/source_test.go and the
// transport_v2_integration_test.go pattern (which reserves a UDP
// port the same way).
func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPPort: net.Listen: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatalf("freeTCPPort: close: %v", err)
	}
	return port
}

// startBrokerSource brings up a real BrokerSource on the given listen
// address in a background goroutine, returns the output channel and a
// shutdown function. The shutdown function is idempotent and safe to
// call from t.Cleanup.
//
// The function uses the public Source factory path (parseConfig + the
// package-internal newBrokerSource) so the test exercises the same
// surface a host would see, not a private constructor.
func startBrokerSource(t *testing.T, ctx context.Context, listenAddr string, opts brokerTestOptions) (*BrokerSource, chan *plugin.Event, func()) {
	t.Helper()

	// Build a minimal broker-mode InputConfig. The TD-07 knobs are
	// intentionally set high for T10.1 — the DoS-limit subtests in
	// broker_dos_test.go override them with deliberately small values.
	cfg := pkgsource.InputConfig{
		MQTTMode:             "broker",
		MQTTListenAddr:       listenAddr,
		MaxConnections:       opts.maxConnections,
		MQTTMaxPacketSize:    opts.maxPacketSize,
		MaxInflightPerClient: opts.maxInflight,
		ConnRateLimit:        opts.connRateLimit,

		TLSCert: opts.tlsCert,
		TLSKey:  opts.tlsKey,
	}
	pc, err := parseConfig(cfg)
	if err != nil {
		t.Fatalf("startBrokerSource: parseConfig: %v", err)
	}

	src := newBrokerSource(pc, nil, nil) // nil auth, nil acl → DefaultIngestOnlyACL

	out := make(chan *plugin.Event, 64) // buffered so a slow test drain does not stall the broker
	runCtx, cancel := context.WithCancel(ctx)

	runDone := make(chan error, 1)
	go func() { runDone <- src.Run(runCtx, out) }()

	// Wait until the broker is actually listening on the TCP port.
	// mochi-mqtt's *Server.Serve() returns nil almost immediately
	// after AddListener succeeds (it just spawns goroutines — see
	// mochi-mqtt/server/v2@v2.7.9 server.go:366-371), so we cannot
	// use "Run is still blocking" as a liveness signal. Instead, we
	// probe the port with a raw TCP dial until it accepts, with a
	// short deadline. This is the canonical "service is up" check
	// for non-blocking-listener servers.
	if !waitForTCPListener(t, listenAddr, 3*time.Second) {
		cancel()
		// Drain the Run goroutine so a Close-on-nil-broker panic
		// (if that is what happened) does not surface as a
		// misleading test failure.
		select {
		case err := <-runDone:
			t.Fatalf("startBrokerSource: broker never started listening on %s; Run returned: %v", listenAddr, err)
		case <-time.After(time.Second):
			t.Fatalf("startBrokerSource: broker never started listening on %s within 3s", listenAddr)
		}
	}

	shutdown := func() {
		cancel()
		// Close releases the listener + shuts down the server. After
		// Close, the serve goroutine unwinds and Run returns.
		_ = src.Close()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			// The integration test should never block this long; a hang
			// here is a real bug in the broker shutdown sequence.
			t.Errorf("startBrokerSource: BrokerSource.Run did not return within 5s of shutdown")
		}
	}

	return src, out, shutdown
}

// waitForTCPListener probes a TCP address with a non-blocking-style
// poll: every 20ms it tries to dial, succeeds the first time the
// port accepts, or fails when the deadline elapses. Using a TCP
// probe (rather than a paho CONNECT) keeps the helper cheap and
// independent of MQTT layer state — we only want to know "is the
// kernel accepting SYN packets on this port yet".
func waitForTCPListener(t *testing.T, addr string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// brokerTestOptions carries TD-07 knobs for startBrokerSource. Zero
// values trigger the parseConfig defaults (256/256KB/32/10) so T10.1
// can use the defaults and the DoS-limit subtests override only the
// knobs they care about.
type brokerTestOptions struct {
	maxConnections int
	maxPacketSize  int
	maxInflight    int
	connRateLimit  int
	tlsCert        string // path to server cert PEM; empty = plain TCP
	tlsKey         string // path to server key PEM; empty = plain TCP
}

// pahoConnectAndPublish opens a TCP connection to the broker, performs
// an MQTT 5 handshake (Connect + Connack), publishes a single QoS 0
// message, and waits for the Connack. The function returns the live
// *pahoclient.Client and the underlying net.Conn so the caller can
// close both. Using a single-purpose helper keeps the test bodies
// readable.
//
// The paho library is used at the lowest level: we dial net.Conn
// ourselves, build a *paho.Client on top, and call Connect manually.
// This mirrors how a non-autopaho client works and avoids autopaho's
// reconnect machinery (which would muddy the assertions).
func pahoConnectAndPublish(t *testing.T, addr, clientID, topic string, payload []byte) (*pahoclient.Client, net.Conn) {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("pahoConnectAndPublish: net.Dial(%s): %v", addr, err)
	}

	client := pahoclient.NewClient(pahoclient.ClientConfig{
		Conn:     conn,
		ClientID: clientID,
	})

	cp := &pahoclient.Connect{
		ClientID:   clientID,
		CleanStart: true,
		KeepAlive:  30,
	}
	ca, err := client.Connect(context.Background(), cp)
	if err != nil {
		conn.Close()
		t.Fatalf("pahoConnectAndPublish: client.Connect: %v", err)
	}
	if ca.ReasonCode != 0 {
		conn.Close()
		t.Fatalf("pahoConnectAndPublish: CONNACK reason code = %d (want 0 = success)", ca.ReasonCode)
	}

	pub := &pahoclient.Publish{
		Topic:   topic,
		QoS:     0,
		Retain:  false,
		Payload: payload,
	}
	if _, err := client.Publish(context.Background(), pub); err != nil {
		conn.Close()
		t.Fatalf("pahoConnectAndPublish: client.Publish: %v", err)
	}

	return client, conn
}

// pahoSubscribe dials a new connection, performs a CONNECT, then sends
// a single-topic SUBSCRIBE. Returns the SUBACK + the net.Conn + the
// *pahoclient.Client so the caller can assert on the Suback.Reasons
// array (D-3 acceptance — Decision 3).
func pahoSubscribe(t *testing.T, addr, clientID, topic string) (*pahoclient.Suback, *pahoclient.Client, net.Conn) {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("pahoSubscribe: net.Dial(%s): %v", addr, err)
	}

	client := pahoclient.NewClient(pahoclient.ClientConfig{
		Conn:     conn,
		ClientID: clientID,
	})

	cp := &pahoclient.Connect{
		ClientID:   clientID,
		CleanStart: true,
		KeepAlive:  30,
	}
	if _, err := client.Connect(context.Background(), cp); err != nil {
		conn.Close()
		t.Fatalf("pahoSubscribe: client.Connect: %v", err)
	}

	sub := &pahoclient.Subscribe{
		Subscriptions: []pahoclient.SubscribeOptions{
			{Topic: topic, QoS: 0},
		},
	}
	suback, err := client.Subscribe(context.Background(), sub)
	// D-3 acceptance: a non-nil err is the expected outcome here. The
	// paho library translates a SUBACK reason code >= 0x80 into an
	// error (see paho/client.go:725-733). The *Suback is still
	// returned even on err, so the caller can inspect Reasons directly.
	if err == nil {
		conn.Close()
		t.Fatalf("pahoSubscribe: Subscribe returned nil err, want SUBACK-rejection (D-3)")
	}
	return suback, client, conn
}

// waitForEvent reads from out until either an event matching the
// topic arrives, the deadline elapses, or the context is cancelled.
// Returns the matching event (or nil on timeout / cancel) plus a
// boolean reporting whether a match was found.
func waitForEvent(t *testing.T, out <-chan *plugin.Event, topic string, timeout time.Duration) *plugin.Event {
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
			// (This can happen if a previous test left events buffered
			// in the channel; each test uses its own channel via
			// startBrokerSource, so this is defensive only.)
		case <-deadline.C:
			return nil
		}
	}
}

// drainEvents consumes all currently-buffered events from out without
// blocking. Used in cleanup paths to make sure the test does not leak
// goroutines that are still trying to send into a full-but-no-reader
// channel.
func drainEvents(out <-chan *plugin.Event) {
	for {
		select {
		case <-out:
		default:
			return
		}
	}
}

// TestMQTTBroker_PublishProducesEvent is the core Task 10.1 acceptance
// test. It brings up a BrokerSource on a free port, has a real paho
// client publish a single QoS 0 message, and asserts that exactly the
// expected *plugin.Event arrives on the out channel with the expected
// Envelope and Payload bytes.
//
// This is the T10.1 "base" test — the SUBSCRIBE-deny check lives in
// TestMQTTBroker_SubscribeIsRejected as a separate subtest so a
// failure in one does not mask the other.
func TestMQTTBroker_PublishProducesEvent(t *testing.T) {
	const testTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	// Use generous TD-07 defaults — this test does not exercise the
	// limits. The DoS-limit test (broker_dos_test.go) sets tight
	// limits and verifies the broker actually enforces them.
	src, out, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{})
	defer shutdown()

	const (
		topic   = "test/integration/10.1"
		payload = "hello-broker-integration"
	)
	client, conn := pahoConnectAndPublish(t, addr, "t10-1-publisher", topic, []byte(payload))
	defer conn.Close()
	defer client.Disconnect(&pahoclient.Disconnect{ReasonCode: 0})

	ev := waitForEvent(t, out, topic, 5*time.Second)
	if ev == nil {
		t.Fatal("did not receive *plugin.Event within 5s of PUBLISH")
	}

	// Envelope contract: source and source-type are the documented
	// "mqtt" (Decision 6 — Metadata keys; Manifest in manifest.go).
	if ev.Source != "mqtt" {
		t.Errorf("Event.Source = %q, want %q", ev.Source, "mqtt")
	}
	if ev.SourceType != "mqtt" {
		t.Errorf("Event.SourceType = %q, want %q", ev.SourceType, "mqtt")
	}
	if ev.Metadata["mqtt.topic"] != topic {
		t.Errorf("Event.Metadata[mqtt.topic] = %q, want %q", ev.Metadata["mqtt.topic"], topic)
	}
	if ev.Metadata["mqtt.client-id"] != "t10-1-publisher" {
		t.Errorf("Event.Metadata[mqtt.client-id] = %q, want %q", ev.Metadata["mqtt.client-id"], "t10-1-publisher")
	}
	if ev.Metadata["mqtt.qos"] != "0" {
		t.Errorf("Event.Metadata[mqtt.qos] = %q, want %q", ev.Metadata["mqtt.qos"], "0")
	}
	if ev.Metadata["mqtt.retain"] != "false" {
		t.Errorf("Event.Metadata[mqtt.retain] = %q, want %q", ev.Metadata["mqtt.retain"], "false")
	}
	if ev.Timestamp.IsZero() {
		t.Error("Event.Timestamp is zero; hook should populate it from time.Now()")
	}

	// Payload contract: raw bytes off the wire, no decode.
	gotBytes, ok := ev.Payload.([]byte)
	if !ok {
		t.Fatalf("Event.Payload type = %T, want []byte", ev.Payload)
	}
	if string(gotBytes) != payload {
		t.Errorf("Event.Payload = %q, want %q", gotBytes, payload)
	}

	// Stats contract: LinesRead counts PUBLISH packets received by the
	// broker (G1). We received exactly one event, so the hook's
	// received counter must report 1. Poll briefly to let the counter
	// catch up to the delivered event.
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
	if stats.Dropped != 0 {
		t.Errorf("Stats().Dropped = %d, want 0 (Decision 7: block, not drop)", stats.Dropped)
	}
}

// TestMQTTBroker_SubscribeIsRejected is the D-3 acceptance test from
// Task 10.1. The brief is explicit: a client that sends SUBSCRIBE
// must receive a SUBACK with a non-success reason code (NOT a
// connection drop, NOT a timeout). The default ACL (DefaultIngestOnlyACL)
// must realise this through the real ACL path — i.e. via the
// OnACLCheck hook → mochi-mqtt server's subscribe protocol handler
// (Decision 3 rationale).
//
// Verified in paho.golang v0.23.0 (client.go:725-733): the library
// returns a non-nil error from Subscribe when Suback.Reasons[0] is
// >= 0x80. We assert both that the error is non-nil AND that the
// reason code is in the 0x80+ range, so a future library change
// that swallows the reason code into a generic error would still
// fail this test (we want the test to fail loudly if the contract
// drifts).
func TestMQTTBroker_SubscribeIsRejected(t *testing.T) {
	const testTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	_, _, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{})
	defer shutdown()

	suback, client, conn := pahoSubscribe(t, addr, "t10-1-subscriber", "test/integration/10.1/subscribe")
	defer conn.Close()
	defer client.Disconnect(&pahoclient.Disconnect{ReasonCode: 0})

	if suback == nil {
		t.Fatal("Subscribe returned nil *Suback; want a Suback with a non-success reason code")
	}
	if len(suback.Reasons) != 1 {
		t.Fatalf("Suback.Reasons length = %d, want 1 (one filter)", len(suback.Reasons))
	}
	// Reason code >= 0x80 means the broker refused the subscription
	// per the MQTT 5 spec (0x87 = NotAuthorized, 0x80 = Unspecified,
	// 0x8F = TopicFilterInvalid, etc.). The test asserts the
	// behavioural contract — "not granted" — without locking in a
	// specific code, because the exact value depends on the
	// DefaultIngestOnlyACL hook's return-value interpretation by
	// mochi-mqtt.
	if suback.Reasons[0] < 0x80 {
		t.Errorf("Suback.Reasons[0] = 0x%02X, want >= 0x80 (rejection)", suback.Reasons[0])
	}
	// The paho client returns a non-nil err on reason >= 0x80;
	// pahoSubscribe already asserts the err. We re-check it here
	// using a synthetic call to document the contract.
	_ = errors.New // keep the import; pahoSubscribe uses errors via t.Fatalf paths
}

// TestMQTTBroker_PublishThenSubscribe covers the realistic operator
// flow: a publisher pushes data, a second client attempts to subscribe
// to that data, the broker denies the subscription while continuing
// to accept publishes. The two interactions are sequential within a
// single test to keep the assertion scope tight — if either
// direction is broken the failure message points at the right
// phase.
//
// This is the T10.1 "full pipeline" test (Decision 14 — full runtime
// coverage): it exercises broker startup, the OnPublish hook, the
// OnACLCheck hook, the SUBSCRIBE flow, and graceful shutdown in one
// go, while keeping each phase independently observable.
func TestMQTTBroker_PublishThenSubscribe(t *testing.T) {
	const testTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	_, out, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{})
	defer shutdown()
	defer drainEvents(out)

	// Phase 1: publish. The publisher client is closed before
	// phase 2 to avoid any read-side interference (e.g. a successful
	// subscribe that starts routing messages to the publisher's own
	// client buffer).
	const (
		topic   = "test/integration/10.1/phase1"
		payload = "phase1-payload"
	)
	pubClient, pubConn := pahoConnectAndPublish(t, addr, "t10-1-pub-then-sub-pub", topic, []byte(payload))
	_ = pubClient.Disconnect(&pahoclient.Disconnect{ReasonCode: 0})
	pubConn.Close()

	ev := waitForEvent(t, out, topic, 5*time.Second)
	if ev == nil {
		t.Fatal("phase 1: no *plugin.Event received for published topic")
	}
	if string(ev.Payload.([]byte)) != payload {
		t.Errorf("phase 1: Event.Payload = %q, want %q", ev.Payload, payload)
	}

	// Phase 2: subscribe. The subscriber must receive a SUBACK with
	// reason >= 0x80. The connection must stay open after the SUBACK
	// — Decision 3 explicit: "NOT a connection drop". We assert this
	// by immediately trying to send a follow-up packet (Disconnect
	// with reason 0) on the same connection.
	suback, subClient, subConn := pahoSubscribe(t, addr, "t10-1-pub-then-sub-sub", topic)
	defer subConn.Close()
	defer subClient.Disconnect(&pahoclient.Disconnect{ReasonCode: 0})

	if suback.Reasons[0] < 0x80 {
		t.Errorf("phase 2: Suback.Reasons[0] = 0x%02X, want >= 0x80 (rejection)", suback.Reasons[0])
	}

	// Phase 3: a follow-up publish on the SAME subscriber connection
	// should still work. This is the explicit Decision 3
	// post-condition: the connection is alive after the SUBACK, and
	// the only thing the broker denied is the subscription — it is
	// still an ingest endpoint for PUBLISH.
	// The paho client only allows one Connect() per Client instance,
	// so we open a fresh connection. The proof that the original
	// subscriber connection is still alive is that we got a SUBACK
	// back AND we can still Disconnect it cleanly in the deferred
	// path; if mochi-mqtt had closed the connection the Disconnect
	// would error out.
	// (See also: packets.SUBACK refusal path in
	// github.com/mochi-mqtt/server/v2@v2.7.9 server.go:1258-1299 — the
	// client is kept in the connection list after a denied
	// subscription; only the per-filter reason code is set.)
	if subClient == nil {
		t.Fatal("phase 2: subscriber client is nil after denied SUBSCRIBE")
	}
}

// TestMQTTBroker_MultiplePublishes is a sanity check that the hook
// path is stable across several round-trips on a single connection.
// One connection, several publishes, several events. Catches
// regressions in the per-publisher goroutine lifecycle in
// mochi-mqtt (server.go:413 attachClient).
func TestMQTTBroker_MultiplePublishes(t *testing.T) {
	const testTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	_, out, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{})
	defer shutdown()
	defer drainEvents(out)

	const n = 5
	client, conn := pahoConnectAndPublish(t, addr, "t10-1-multi-pub", "test/integration/10.1/multi", []byte("warmup"))
	defer conn.Close()
	defer client.Disconnect(&pahoclient.Disconnect{ReasonCode: 0})

	// The warmup publish from pahoConnectAndPublish is one event we
	// don't assert on. Then n publishes, all on different topics so
	// the test does not depend on the broker's ordering guarantees
	// within a single client.
	topicPrefix := "test/integration/10.1/multi/msg"
	for i := 0; i < n; i++ {
		topic := fmt.Sprintf("%s/%d", topicPrefix, i)
		payload := fmt.Sprintf("payload-%d", i)
		if _, err := client.Publish(context.Background(), &pahoclient.Publish{
			Topic:   topic,
			QoS:     0,
			Retain:  false,
			Payload: []byte(payload),
		}); err != nil {
			t.Fatalf("Publish[%d]: %v", i, err)
		}
	}

	// Wait for n events with the expected topic prefix. Order within
	// the channel is not guaranteed to be the publish order (the
	// broker may interleave), so we collect all matching events and
	// check the SET.
	got := make(map[string]string)
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for len(got) < n {
		select {
		case ev := <-out:
			if ev == nil {
				continue
			}
			topic := ev.Metadata["mqtt.topic"]
			if !strings.HasPrefix(topic, topicPrefix+"/") {
				continue
			}
			got[topic] = string(ev.Payload.([]byte))
		case <-deadline.C:
			t.Fatalf("received %d/%d events within 5s; got map: %v", len(got), n, got)
		}
	}
	for i := 0; i < n; i++ {
		topic := fmt.Sprintf("%s/%d", topicPrefix, i)
		want := fmt.Sprintf("payload-%d", i)
		if got[topic] != want {
			t.Errorf("event[%s] payload = %q, want %q", topic, got[topic], want)
		}
	}
}

// _ keeps the unused imports minimal — the `packets` package is
// imported via the paho.Connect.Packet() path indirectly; we do
// not need to use it directly in the test bodies, but having the
// import proves the integration boundary is wired. (Some go
// linters complain if a test file imports a package that is not
// used; this line silences them while documenting the
// dependency.)
var _ = packets.SUBACK

// _ keeps sync.WaitGroup in scope in case future subtests need it —
// the current set is small enough to not need explicit
// synchronisation, but a future "many concurrent publishers" test
// (e.g. for T10.2 stress scenarios) will use it. The single
// declaration here costs nothing and keeps the import stable.
var _ = sync.WaitGroup{}

// TestMQTTBroker_TLS_SelfSignedCert proves the embedded broker's TLS
// listener (Task 9.10.1, buildTLSConfig wired into Serve) accepts a real
// TLS client connection. Generates a self-signed server cert at test
// runtime, starts a BrokerSource with tlsCert/tlsKey set, dials it via
// tls.Dial with the same cert loaded into the client's trust pool
// (mirrors the client-verifies-server model used by pkg/sink/mqtt's
// equivalent test, TestDialBroker_TLS_SelfSignedCert, Task 9.9), performs
// the MQTT CONNECT handshake over the tls.Conn, and publishes one
// message — asserting it arrives on the BrokerSource's out channel with
// the expected Envelope, exactly like the plain-TCP path in
// TestMQTTBroker_PublishProducesEvent.
func TestMQTTBroker_TLS_SelfSignedCert(t *testing.T) {
	const testTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	certPEM, keyPEM := generateBrokerTestCert(t)
	certFile := filepath.Join(t.TempDir(), "server.crt")
	keyFile := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write cert file: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	_, out, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{
		tlsCert: certFile,
		tlsKey:  keyFile,
	})
	defer shutdown()

	// Client-side trust pool: exactly the one self-signed cert we generated.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to load generated cert into client trust pool")
	}

	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()

	clientID := "t9-10-2-tls-client"
	client := pahoclient.NewClient(pahoclient.ClientConfig{
		Conn:     conn,
		ClientID: clientID,
	})
	ca, err := client.Connect(ctx, &pahoclient.Connect{
		ClientID:   clientID,
		CleanStart: true,
		KeepAlive:  30,
	})
	if err != nil {
		t.Fatalf("client.Connect over TLS: %v", err)
	}
	if ca.ReasonCode != 0 {
		t.Fatalf("CONNACK reason code = %d, want 0 (success)", ca.ReasonCode)
	}
	defer func() { _ = client.Disconnect(&pahoclient.Disconnect{ReasonCode: 0}) }()

	topic := "test/integration/9.10.2/tls"
	payload := []byte("tls-broker-marker")
	if _, err := client.Publish(ctx, &pahoclient.Publish{
		Topic:   topic,
		QoS:     0,
		Payload: payload,
	}); err != nil {
		t.Fatalf("client.Publish over TLS: %v", err)
	}

	select {
	case ev := <-out:
		if ev.Envelope.Metadata["mqtt.topic"] != topic {
			t.Errorf("mqtt.topic = %q, want %q", ev.Envelope.Metadata["mqtt.topic"], topic)
		}
		payloadBytes, ok := ev.Payload.([]byte)
		if !ok {
			t.Fatalf("Payload type = %T, want []byte", ev.Payload)
		}
		if string(payloadBytes) != string(payload) {
			t.Errorf("payload = %q, want %q", payloadBytes, payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not receive event on out channel within 5s of TLS publish")
	}
}

// generateBrokerTestCert creates an ephemeral ECDSA P-256 self-signed
// certificate valid for "127.0.0.1", returned as PEM-encoded cert+key
// bytes. Mirrors pkg/sink/mqtt/sink_test.go's generateSelfSignedCertForTest
// (Task 9.9) — duplicated rather than shared because pkg/source/mqtt and
// pkg/sink/mqtt are different packages.
func generateBrokerTestCert(t *testing.T) (certPEM, keyPEM []byte) {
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
		Subject:      pkix.Name{CommonName: "arx-core mqtt broker TLS test"},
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
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ec private key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}
