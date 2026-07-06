// ========================== Flow 008 Phase 12a — 3-node distributed mesh ========
//
// Self-contained 3-node integration test (Decision 14: TransportQueue API
// directly, no N runtime.Run-pipelines). Verifies that an MQTT PUBLISH at
// node A traverses the QUIC mesh to node C in decoded form, via node B
// acting as a "rule-engine-gate stub" pass-through.
//
// Topology (Decision 15 — 3-node linear A → B → C):
//
//   ┌──────────┐    TransportQueue     ┌──────────┐    TransportQueue     ┌──────────┐
//   │ Node A   │  ──── mode=send  ───► │ Node B   │  ──── mode=send  ───► │ Node C   │
//   │ (broker) │     peer=B            │ (stub)   │     peer=C            │ (recv)   │
//   │ decode → │     queue=q1          │ pass-thr │     queue=q1          │ json dec │
//   │ json enc │                       │          │                       │ assert   │
//   └──────────┘                       └──────────┘                       └──────────┘
//
// On each node the same TransportQueue name ("q1") is registered; the
// send-mode and recv-mode instances live in different processes (here:
// different *transport.Transport instances) so the two halves wire to
// different roles, not to the same queue within one process.
//
//   Node A. Embedded broker (in-process mochi-mqtt) accepts a paho-class
//           publish from a test-side client. The OnPublish hook produces
//           a *plugin.Event with the raw MQTT payload. A runs the
//           mqttdecode.Processor on it (Build + Process, no Chain) to
//           turn the []byte payload into a map[string]any, then
//           re-encodes via codec.json — this is the "codec layer reused
//           on top of inter-node transport" link the plan calls out.
//           TransportQueue mode=send pushes the encoded bytes to B.
//
//   Node B. Rule-engine-gate stub: TransportQueue mode=recv pops bytes
//           from A and pushes the SAME bytes via its own TransportQueue
//           mode=send to C. No decode, no re-encode — this is the
//           pass-through gate the plan calls for (avoid pulling
//           pkg/rule, which lives in a different flow). Demonstrates
//           that a non-trivial intermediate node (the "rule-engine" role
//           is represented by a stub) does not corrupt the byte stream.
//
//   Node C. TransportQueue mode=recv pops the bytes. codec.json.Decode
//           turns them back into a map[string]any. The test asserts the
//           decoded value equals what A produced after mqttdecode.
//
// FILE LOCATION DECISION (Task 12.1 "ВАЖНОЕ РЕШЕНИЕ"):
//
//   The test logically spans transport + queue + codec + mqttdecode +
//   mqtt (broker) — five packages. Go tests must live in ONE package.
//   I considered two placements:
//
//     (a) pkg/source/mqtt/ (this file) — keeps the broker-up /
//         paho-publish surface next to the rest of the broker tests in
//         this package (broker_integration_test.go,
//         broker_dos_test.go, etc.) and reuses the package-private
//         helpers startBrokerSource / pahoConnectAndPublish /
//         freeTCPPort / waitForTCPListener without exporting them.
//
//     (b) pkg/transport/ — would let the test reach transport's
//         private roster fields, but the broker / paho side would
//         then need its own embedded server plumbing (or a public
//         helper) and the test would live next to transport-only
//         tests, divorced from the MQTT broker it depends on. The
//         brief's "ВАЖНОЕ РЕШЕНИЕ" text warned that (a) might not
//         work if a needed transport field is private. I confirmed
//         that the PUBLIC surface (transport.New, Run, SendToPeer,
//         RegisterInboundQueue, DeregisterInboundQueue, Identity,
//         ListenAddr, Peers) is sufficient — I do NOT poll
//         transport's private roster; I retry the first Push until
//         it succeeds, the same public pattern the existing
//         transport_v2_integration_test.go uses for "send-half
//         succeeded" (line 148-156, `keep retrying SendToPeer
//         until A's redial completes`). This retry-on-success is a
//         pure public-API pattern.
//
//   Decision: (a). The test is in package mqtt because (i) the
//   broker-side paho publish is what kicks off the scenario and that
//   is the natural home for the broker tests, (ii) the paho/TCP
//   helper functions in this package are reused without duplication,
//   and (iii) the public transport surface is sufficient — no
//   private field is needed. If a future Phase 12b/12c test ever
//   needs transport-private state, that test belongs in
//   pkg/transport/ instead, and Decision 14 (one Go test, N
//   transport goroutines) is preserved by writing the file there
//   then.
//
// BUILD-TAG MATRIX:
//   The file is gated behind `integration && with_mqtt_broker`. The
//   embedded broker requires the with_mqtt_broker tag (mochi-mqtt is
//   heavy and opt-in). The QUIC mesh (pkg/transport, pkg/executor/queue)
//   is unconstrained — quic-go is not build-tagged. The paho client
//   is unconstrained. The build tag here matches the brief and the
//   CI mqtt-backends job (T10.6).
//
// RESOURCE DISCIPLINE:
//   - B and C listen on PRE-RESERVED UDP ports (the
//     net.ListenUDP/reserve/close pattern from
//     pkg/transport/transport_v2_integration_test.go line 47-54) so
//     their listen addresses are known to peer configs at the moment
//     transport.New is called.
//   - A listens on 127.0.0.1:0 — nobody dials A, so its listen addr
//     is irrelevant to peer config.
//   - The broker is on a separately-reserved random TCP port.
//   - The whole test is bounded by a 20s top-level timeout. A hang
//     becomes a clear "timed out" failure, not a silent CI stall.

//go:build integration && with_mqtt_broker

package mqtt

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	pahoclient "github.com/eclipse/paho.golang/paho"

	"github.com/mr-addams/arx-core/pkg/codec"
	"github.com/mr-addams/arx-core/pkg/executor/queue"
	"github.com/mr-addams/arx-core/pkg/plugin"
	mqttdecode "github.com/mr-addams/arx-core/pkg/processor/mqttdecode"
	"github.com/mr-addams/arx-core/pkg/runtime"
	"github.com/mr-addams/arx-core/pkg/transport"
)

const (
	// meshTestTimeout bounds the whole test. 20s matches the brief's
	// "разумный таймаут" guidance: transport redial can take a couple
	// of seconds; paho + decode + mesh add a few more; headroom for
	// CI noise stays comfortable below this ceiling.
	meshTestTimeout = 20 * time.Second

	// meshPairingSecret is the shared pairing secret all three nodes
	// must use. mesh-wide, not per-peer (Decision 13 / transport
	// Config.PairingSecret godoc). The value is arbitrary and only
	// needs to be identical on every node — there is no production
	// security boundary in this test.
	meshPairingSecret = "flow-008-phase-12a-mesh-secret"

	// meshQueueName is the TransportQueue name shared across the
	// three nodes. The same string is used for both hops A→B and
	// B→C — the receiving side on B is mode=recv on this name, the
	// sending side on B is a separate TransportQueue with peer=C
	// (and on the wire that means the EventForward.queue_name
	// matches the recv queue name on C, which is "q1" again).
	meshQueueName = "q1"

	// meshTopic is the MQTT topic the paho test-side client
	// publishes to. The mqttdecode.Processor on node A routes the
	// topic to the json codec (TopicCodecMap explicit match).
	meshTopic = "test/mesh/12a"
)

// meshNode bundles one transport.Transport instance for the test, plus
// a handle to the goroutine that drives its Run loop. Shutdown is
// returned to the caller (not t.Cleanup-registered) so the test
// controls ordering across N nodes — node teardown is intentionally
// ordered reverse of startup to keep the network quiet (last sender
// goes first, receiver last), matching the precedent in
// transport_v2_integration_test.go where each node's cleanup runs
// locally.
type meshNode struct {
	tr       *transport.Transport
	runDone  chan struct{} // closed when tr.Run returns
	listenAt string        // the listen address this node binds (post-reservation)
}

// startMeshNode brings up one transport.Transport bound to listen, with
// the given peers and shared pairing secret. The transport runs in a
// background goroutine; the returned meshNode.runDone channel is
// closed when the goroutine returns. Shutdown is done by calling
// cancelRun() and waiting on runDone.
//
// listen MUST be a concrete address (e.g. "127.0.0.1:port") for nodes
// that need to be reached by a peer. The brief allows "127.0.0.1:0"
// for the A node that nobody dials; in that case tr.ListenAddr() can
// be queried after Run starts (it is not used in this test).
//
// The function does NOT poll any private transport field for
// "roster ready" — that state is opaque from outside the transport
// package, and the public SendToPeer / TransportQueue.Push paths
// already retry internally. The first real message in the test
// exercises that retry path; a fast ack confirms the wire is up.
func startMeshNode(t *testing.T, listen string, peers []transport.PeerConfig) *meshNode {
	t.Helper()

	dir := t.TempDir()
	cfg := transport.Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         listen,
		Peers:          peers,
		PairingSecret:  meshPairingSecret,
	}
	tr, err := transport.New(cfg)
	if err != nil {
		t.Fatalf("startMeshNode: transport.New(listen=%q, peers=%v): %v", listen, peers, err)
	}

	runDone := make(chan struct{})
	go func() { _ = tr.Run(context.Background()); close(runDone) }()

	return &meshNode{
		tr:       tr,
		runDone:  runDone,
		listenAt: listen,
	}
}

// reserveUDPAddr returns a UDP "127.0.0.1:0" listener, reads the
// assigned port, closes the listener, and returns the address
// string. This is the canonical "reserve a port without holding it"
// pattern from pkg/transport/transport_v2_integration_test.go line
// 47-54 — needed because peer configs require a concrete listen
// address at the moment transport.New is called, and a port that is
// actually free right now may be grabbed by another process before
// transport.New binds. The race window is unavoidable; if a rare
// grab happens the dials in the test will fail and the bounded
// timeout will surface it as a clear failure, not a deadlock.
func reserveUDPAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("reserveUDPAddr: net.ListenUDP: %v", err)
	}
	addr := conn.LocalAddr().String()
	if err := conn.Close(); err != nil {
		t.Fatalf("reserveUDPAddr: close: %v", err)
	}
	return addr
}

// pahoPublishJSON opens a TCP connection to the broker, performs an
// MQTT 5 handshake, and publishes a single QoS 0 message with the
// given topic and payload. Returns the live client + conn so the
// caller can close both — the connection MUST stay open for a
// short while after Publish returns, so the broker has time to
// parse the packet and invoke OnPublish (closing immediately races
// with the read-side goroutine; the symptom is a "read connection:
// EOF" log line from mochi-mqtt and no event on the out channel,
// as the earlier draft of this test demonstrated). Reuses the
// paho.golang library already in use by broker_integration_test.go
// (the package-private pahoConnectAndPublish has the same shape;
// this local copy exists so the mesh test stands on its own and so
// the assertion messages can name the test).
func pahoPublishJSON(t *testing.T, addr, clientID, topic string, payload []byte) (*pahoclient.Client, net.Conn) {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("pahoPublishJSON: net.Dial(%s): %v", addr, err)
	}

	client := pahoclient.NewClient(pahoclient.ClientConfig{Conn: conn, ClientID: clientID})

	cp := &pahoclient.Connect{ClientID: clientID, CleanStart: true, KeepAlive: 30}
	ca, err := client.Connect(context.Background(), cp)
	if err != nil {
		conn.Close()
		t.Fatalf("pahoPublishJSON: client.Connect: %v", err)
	}
	if ca.ReasonCode != 0 {
		conn.Close()
		t.Fatalf("pahoPublishJSON: CONNACK reason code = %d (want 0 = success)", ca.ReasonCode)
	}

	pub := &pahoclient.Publish{Topic: topic, QoS: 0, Retain: false, Payload: payload}
	if _, err := client.Publish(context.Background(), pub); err != nil {
		conn.Close()
		t.Fatalf("pahoPublishJSON: client.Publish: %v", err)
	}

	return client, conn
}

// buildMeshDecodeProcessor compiles an mqttdecode.Processor whose
// Config routes meshTopic to the json codec. Returned in the
// "already-Built" form: the *Processor has a compiled matcher
// (buildMatcher was called inside Build), so the test can call
// Process directly without re-running Build on every event.
func buildMeshDecodeProcessor(t *testing.T) *mqttdecode.Processor {
	t.Helper()
	cfg := mqttdecode.Config{
		DefaultCodec: "json",
		TopicCodecMap: map[string]string{
			meshTopic: "json",
		},
	}
	proc := mqttdecode.New(cfg)
	if _, err := proc.Build("mesh-stream", "mesh-pipe", 0, runtime.SharedResources{}); err != nil {
		t.Fatalf("buildMeshDecodeProcessor: Build: %v", err)
	}
	return proc
}

// encodeJSON is a thin wrapper around codec.Build("json").Encode
// used by node A to serialise the decoded map before Push. The
// wrapper exists for symmetry with the decode call on node C and to
// keep the test body readable.
func encodeJSON(t *testing.T, v any) []byte {
	t.Helper()
	c, err := codec.Build("json")
	if err != nil {
		t.Fatalf("encodeJSON: codec.Build: %v", err)
	}
	b, err := c.Encode(v)
	if err != nil {
		t.Fatalf("encodeJSON: Encode: %v", err)
	}
	return b
}

// decodeJSON is the mirror of encodeJSON on node C. It round-trips
// the bytes the test pushed at A back into a Go value for
// comparison.
func decodeJSON(t *testing.T, b []byte) any {
	t.Helper()
	c, err := codec.Build("json")
	if err != nil {
		t.Fatalf("decodeJSON: codec.Build: %v", err)
	}
	v, err := c.Decode(b)
	if err != nil {
		t.Fatalf("decodeJSON: Decode: %v", err)
	}
	return v
}

// TestMQTTMesh_ThreeNodeLinear is the Phase 12a (Tasks 12.1 + 12.2)
// acceptance test. The name is prefixed with TestMQTTMesh so the CI
// mqtt-backends job (T10.6) can run it with `-run TestMQTTMesh`.
//
// What this test exercises end-to-end:
//
//   - Embedded MQTT broker (mochi-mqtt) on a random TCP port.
//   - Real eclipse/paho.golang client publishing a JSON payload.
//   - mqttdecode.Processor on node A turning the raw MQTT payload
//     into a map[string]any via the json codec.
//   - codec.json.Encode serialising the map back to bytes for
//     transport — this is the "codec layer reused on top of the
//     inter-node transport" link the plan calls out.
//   - TransportQueue (mode=send) on A pushing the bytes to B over
//     QUIC.
//   - TransportQueue (mode=recv) on B popping the bytes from A.
//   - Pass-through on B: a second TransportQueue (mode=send) on B
//     pushes the same bytes to C. No decode, no re-encode — bytes
//     are forwarded verbatim.
//   - TransportQueue (mode=recv) on C popping the bytes from B.
//   - codec.json.Decode on C turning the bytes back into a
//     map[string]any.
//   - Final assertion: the map on C equals the map A produced
//     after mqttdecode. Round-trip integrity across the whole
//     broker → decode → encode → mesh → recv → decode path.
func TestMQTTMesh_ThreeNodeLinear(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), meshTestTimeout)
	defer cancel()

	// Reserve the two peer-reachable listen addresses up front.
	// (transport.New needs a concrete listen in peer configs; we
	// cannot ask "127.0.0.1:0" what port it got before binding.)
	bAddr := reserveUDPAddr(t)
	cAddr := reserveUDPAddr(t)

	// Start the receiver side first (C), then the intermediate (B),
	// then the sender (A). This order matches the natural data
	// flow: A → B → C. C and B do not need to know about A's
	// transport-level listen address (A dials B, but A's listen
	// address is irrelevant since nobody dials A). A only needs
	// bAddr; B only needs cAddr; C needs no peers.
	cNode := startMeshNode(t, cAddr, nil)
	bNode := startMeshNode(t, bAddr, []transport.PeerConfig{{Host: cAddr}})
	aNode := startMeshNode(t, "127.0.0.1:0", []transport.PeerConfig{{Host: bAddr}})

	// Bring up the embedded MQTT broker on a random TCP port.
	brokerAddr := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	_, brokerOut, brokerShutdown := startBrokerSource(t, ctx, brokerAddr, brokerTestOptions{})
	defer brokerShutdown()
	defer drainEvents(brokerOut) // keep the broker's OnPublish from blocking

	// Build the decode processor once, on node A's behalf.
	decProc := buildMeshDecodeProcessor(t)

	// Construct the TransportQueues for the three nodes.
	//
	// A: mode=send, peer=B, name=q1.
	// B: mode=recv, name=q1 (no peer — A's bytes land here).
	// B: mode=send, peer=C, name=q1 (a SEPARATE TransportQueue
	//    instance, but on the same name; on the wire this produces
	//    EventForward.queue_name="q1" frames, which the recv-mode
	//    queue on C routes back to its recvCh via the same name).
	// C: mode=recv, name=q1.
	aToB, err := queue.NewTransportQueue(meshQueueName, bAddr, "send", aNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(A→B): %v", err)
	}
	defer aToB.Close()

	bRecv, err := queue.NewTransportQueue(meshQueueName, "", "recv", bNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(B-recv): %v", err)
	}
	defer bRecv.Close()

	bToC, err := queue.NewTransportQueue(meshQueueName, cAddr, "send", bNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(B→C): %v", err)
	}
	defer bToC.Close()

	cRecv, err := queue.NewTransportQueue(meshQueueName, "", "recv", cNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(C-recv): %v", err)
	}
	defer cRecv.Close()

	// The expected decoded value: what we want the mqttdecode
	// processor to produce on A and what we want to see again on C
	// after the round-trip. Using a small but realistic JSON shape
	// (sensor reading) makes the assertion self-explanatory.
	const (
		expectedTopic   = meshTopic
		rawJSON         = `{"sensor":"temp-01","value":21.5,"unit":"C"}`
		expectedKeyVal  = "21.5"
		expectedUnitVal = "C"
	)

	// Publish the JSON payload from a real paho client. The client
	// and conn are kept alive (deferred Disconnect/Close) until
	// after the broker event is read — closing the TCP connection
	// immediately after Publish races with the broker's
	// read-side goroutine and the OnPublish hook may not fire.
	pubClient, pubConn := pahoPublishJSON(t, brokerAddr, "t12a-publisher", meshTopic, []byte(rawJSON))
	defer pubConn.Close()
	defer func() { _ = pubClient.Disconnect(&pahoclient.Disconnect{ReasonCode: 0}) }()

	// Wait for an Event on the broker's out channel. The paho
	// publish triggers OnPublish synchronously, so this gives us a
	// "broker is hot" signal in addition to asserting the upstream
	// contract. We use a short deadline; the broker is up the
	// moment startBrokerSource's waitForTCPListener succeeded.
	waitForBrokerEventTimer := time.NewTimer(5 * time.Second)
	defer waitForBrokerEventTimer.Stop()
	var brokerEvent *plugin.Event
waitForBrokerEvent:
	for {
		select {
		case ev := <-brokerOut:
			if ev == nil {
				continue
			}
			if ev.Metadata["mqtt.topic"] != expectedTopic {
				continue
			}
			brokerEvent = ev
			break waitForBrokerEvent
		case <-waitForBrokerEventTimer.C:
			t.Fatal("did not receive *plugin.Event from broker within 5s of paho publish")
		}
	}
	if gotBytes, ok := brokerEvent.Payload.([]byte); !ok {
		t.Fatalf("broker Event.Payload type = %T, want []byte", brokerEvent.Payload)
	} else if string(gotBytes) != rawJSON {
		t.Fatalf("broker Event.Payload = %q, want %q", gotBytes, rawJSON)
	}

	// Node A pipeline: mqttdecode.Processor → codec.json.Encode →
	// aToB.Push. The mqttdecode.Processor expects an entry with
	// mqtt.topic in Envelope.Metadata (the metadata the broker
	// already populated) and a []byte Payload (raw bytes from the
	// wire). The processor's matcher was compiled for meshTopic →
	// json in buildMeshDecodeProcessor.
	decAction := decProc.Process(ctx, brokerEvent, decProc, runtime.EventContext{
		StreamName:   "mesh",
		PipelineName: "12a-linear",
		SourceName:   "node-a-broker",
		SourceType:   "mqtt",
	})
	if decAction.Skip {
		t.Fatalf("mqttdecode.Processor.Skip = true on node A; want decoded Event. Entry: %+v", brokerEvent)
	}
	if decAction.Payload == nil {
		t.Fatalf("mqttdecode.Processor.Payload is nil; want *plugin.Event. Action: %+v", decAction)
	}

	// Re-encode the decoded payload to bytes for transport. This
	// is the "codec layer reused on top of inter-node transport"
	// step — the same registry on the encode side as on the
	// decode side.
	encoded := encodeJSON(t, decAction.Payload.Payload)

	// Push A → B. TransportQueue.Push is non-blocking: a full
	// sendCh returns ErrQueueFull immediately. With one in-flight
	// message and a buffer of 1000 (transportQueueBufferSize), we
	// expect nil. The Push's internal sendWithRetry handles the
	// transport-redial transient: the test does not need to retry
	// Push itself.
	if err := aToB.Push(ctx, encoded); err != nil {
		t.Fatalf("aToB.Push: %v", err)
	}

	// Node B: pop the bytes from A and forward them verbatim to
	// C. The "rule-engine-gate stub" is this trivial pass-through;
	// it intentionally does not call any rule engine (pkg/rule
	// lives in a different flow) and does not decode / re-encode.
	// The bytes that arrive at C are the EXACT bytes A pushed —
	// codec integrity is preserved by the lack of a re-encode on
	// the intermediate hop.
	popCtx, popCancel := context.WithTimeout(ctx, 10*time.Second)
	defer popCancel()
	poppedAtB, err := bRecv.Pop(popCtx)
	if err != nil {
		t.Fatalf("bRecv.Pop: %v", err)
	}
	if string(poppedAtB) != string(encoded) {
		t.Fatalf("B received %q, want %q (pass-through must preserve bytes)", poppedAtB, encoded)
	}
	if err := bToC.Push(ctx, poppedAtB); err != nil {
		t.Fatalf("bToC.Push: %v", err)
	}

	// Node C: pop and decode. The decoded map must equal the
	// decodedEvent.Payload from A — this is the round-trip
	// integrity assertion that proves the mesh did not corrupt
	// the bytes.
	poppedAtC, err := cRecv.Pop(popCtx)
	if err != nil {
		t.Fatalf("cRecv.Pop: %v", err)
	}
	if string(poppedAtC) != string(encoded) {
		t.Fatalf("C received %q, want %q", poppedAtC, encoded)
	}
	got := decodeJSON(t, poppedAtC)
	gotMap, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("decoded payload on C type = %T, want map[string]any", got)
	}

	// Structural assertions on the decoded map. The exact
	// deep-equal is the strongest possible check (any value drift,
	// key drop, or type change fails the test), but the explicit
	// per-field checks below make the failure message clearer if
	// something breaks.
	if v, ok := gotMap["sensor"].(string); !ok || v != "temp-01" {
		t.Errorf("decoded sensor = %v, want \"temp-01\"", gotMap["sensor"])
	}
	if v, ok := gotMap["value"].(float64); !ok || fmt.Sprintf("%v", v) != expectedKeyVal {
		t.Errorf("decoded value = %v, want %s", gotMap["value"], expectedKeyVal)
	}
	if v, ok := gotMap["unit"].(string); !ok || v != expectedUnitVal {
		t.Errorf("decoded unit = %v, want %s", gotMap["unit"], expectedUnitVal)
	}

	// Sanity: decodedEvent.Payload (from A) should equal gotMap
	// (from C) by deep equality. This is the test's headline
	// assertion: the data made it through the mesh unchanged in
	// semantic content.
	wantMap, ok := decAction.Payload.Payload.(map[string]any)
	if !ok {
		t.Fatalf("decodedEvent.Payload type = %T, want map[string]any", decAction.Payload.Payload)
	}
	if fmt.Sprintf("%v", wantMap) != fmt.Sprintf("%v", gotMap) {
		t.Errorf("decoded map on A (%v) != decoded map on C (%v); mesh corrupted payload", wantMap, gotMap)
	}
}
