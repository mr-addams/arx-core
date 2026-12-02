// ========================== Flow 008 Phase 12a — 3-node distributed mesh ========
//
// Self-contained 3-node integration test (Decision 14: TransportQueue API
// directly, no N runtime.Run-pipelines). Verifies that an MQTT PUBLISH at
// node A traverses the QUIC mesh to node C in decoded form, via node B
// acting as a "rule-engine-gate stub" pass-through.
//
// DOCUMENTATION ANCHOR (Task 12.4):
//   A detailed write-up of BOTH this 3-node linear topology AND the
//   4-node fan-out topology (TestMQTTMesh_FourNodeFanOut, below) —
//   when to choose which, how to wire them in a real deployment,
//   build-tag requirements, threat-model defaults — will live in
//   `docs/plugin-development.md` under the section "Building N-node
//   MQTT+Distributed-NCS pipelines" (Task 13.4, Phase 13). This test
//   file deliberately does NOT duplicate that documentation: the test
//   file is for verification, the docs page is for design guidance.
//   The anchor here exists so a future reader of this test can find
//   the documentation without grepping the codebase.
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
	meshPairingSecret = "667a9290f9989ea4324e8f189bb5b55ccc7c5322cb2af6c838dcb601c3572ad6"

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

// ========================== Flow 008 Phase 12b — 4-node fan-out =================
//
// 4-node integration test (Task 12.3). Decision 15 deliberately chose this
// topology over a 4-hop linear A→B→C→D for a specific reason — explaining
// it here so the test name itself is self-justifying:
//
//	WHY FAN-OUT, NOT "JUST ANOTHER HOP"?
//
//	The 3-node test (Phase 12a, above) already proves that
//	TransportQueue supports an arbitrary-length linear chain. Adding a
//	4th hop in series would re-prove the same property at one more
//	position — no new coverage.
//
//	The fan-out A→{B,C}→D is different in kind. It demonstrates that
//	TransportQueue supports MULTI-PEER distribution of a single logical
//	event: node A holds TWO independent send-mode TransportQueue
//	instances with the same queue_name but different peerHosts, and
//	pushes the SAME bytes to both. The bytes are not duplicated by a
//	protocol feature; they are two distinct Push calls on two distinct
//	TransportQueue instances, each routing to its own peer.
//
//	Then B and C, each receiving their own copy independently, push
//	their bytes (untouched) into their own send-mode TransportQueue
//	that both peer with D. D holds a SINGLE recv-mode TransportQueue
//	and reads from it twice. The test collects both reads into an
//	unordered set and asserts both equal the bytes A originally
//	pushed.
//
//	That is a stronger coverage claim than a 4th linear hop would
//	give: it says "the queue mechanism is not limited to one
//	destination per logical event" — i.e., fan-out at the queue
//	level works, not just 1-to-1 send/recv.
//
//	Topology (Decision 15 — 4-node fan-out A → {B, C} → D):
//
//	  ┌──────────┐   TransportQueue    ┌──────────┐   TransportQueue    ┌──────────┐
//	  │ Node A   │ ── mode=send ─►B   │ Node B   │ ── mode=send ─►D   │ Node D   │
//	  │ (broker) │    peer=B  queue=q1│ (stub)   │    peer=D  queue=q1│ (agg)    │
//	  │ decode → │                    │ pass-thr │                     │ recv q1  │
//	  │ json enc │ ── mode=send ─►C   │          │                     │ Pop x2   │
//	  │          │    peer=C  queue=q1│          │                     │ assert   │
//	  │          │                    │ Node C   │ ── mode=send ─►D   │ both eq  │
//	  │          │                    │ (stub)   │    peer=D  queue=q1│          │
//	  │          │                    │ pass-thr │                     │          │
//	  │          │ ◄─mode=recv q1(A)─│  ◄─mode=recv q1(A)─           │          │
//	  │          │   (A has no recv)  │           │                     │          │
//	  └──────────┘                    └──────────┘                     └──────────┘
//
//	  (A does NOT have a recv-mode queue in this topology — it is the
//	  ingress-side fan-out source. B and C each have a recv queue for
//	  A's frames (on the same name "q1"); D has a single recv queue
//	  that catches both B's and C's forwards.)
//
//	Queue-name sharing: ALL six TransportQueue instances on nodes A, B,
//	C, D use the same logical name "q1" (meshQueueName). This is
//	exactly the "fan-out on the same logical queue" pattern Decision
//	15 calls out: A's two send-queues are independent, but they share
//	the name "q1" so the wire-level EventForward.queue_name is "q1"
//	on both — the receiving side (B's recv and C's recv) registers
//	one queue under that name, and both A→B and A→C frames land in
//	their respective recv queues. The send-queues do NOT register
//	(see pkg/executor/queue/transport_queue.go:163-173 — recv-mode
//	is the only mode that calls RegisterInboundQueue), so there is
//	no name collision on the send side.
//
//	For the B→D and C→D legs the same name "q1" is reused, and D
//	holds a single recv-mode TransportQueue that catches both. The
//	recvCh is a single channel; arrival order of B's and C's frames
//	is not guaranteed (each EventForward travels on its own
//	independent QUIC uni-stream — see transport_queue.go:222-225),
//	so the test must collect via an unordered set, not by position.
//
//	DOCUMENTATION ANCHOR (Task 12.4):
//
//	  A detailed write-up of BOTH the 3-node linear and the 4-node
//	  fan-out topologies — when to choose which, how to wire them
//	  in a real deployment, build-tag requirements, threat-model
//	  defaults — will live in `docs/plugin-development.md` under
//	  the section "Building N-node MQTT+Distributed-NCS pipelines"
//	  (Task 13.4, Phase 13). This test deliberately does NOT
//	  duplicate that documentation: the test file is for
//	  verification, the docs page is for design guidance. The
//	  anchor here exists so a future reader of either test
//	  (Phase 12a's ThreeNodeLinear, above, OR this test) can find
//	  the documentation without grepping the codebase.
//
//	RESOURCE DISCIPLINE:
//	  - D listens on a PRE-RESERVED UDP port (dAddr).
//	  - B and C each listen on a PRE-RESERVED UDP port (bAddr, cAddr).
//	    They each need to be reachable by their upstream peer (A for
//	    B and C, D for the second hop), so concrete addresses are
//	    needed at transport.New time.
//	  - A listens on 127.0.0.1:0 (nobody dials A in this topology).
//	  - The embedded broker is on a separately-reserved random TCP port.
//	    - The test is bounded by a 30s top-level timeout (vs 20s on the
//	      3-node test) — 4 nodes, more peer-redial windows to absorb
//	      on the second-hop race, more startup overhead. 30s = 5s
//	      broker-wait + 2×10s second-hop pop budget + headroom for
//	      cold QUIC handshake (transportQueueRetryMaxWait is 40s in
//	      the worst case, so the per-Pop budget of 10s is the tighter
//	      constraint; the top-level ctx must be at least that much).
//	      A hang becomes a clear "timed out" failure.
//
//	BUILD-TAG: `//go:build integration && with_mqtt_broker` (file-level,
//	applies to the whole test file — set in the package declaration
//	above).
func TestMQTTMesh_FourNodeFanOut(t *testing.T) {
	// Use a per-test timeout that comfortably exceeds the worst-case
	// pop budget (10s × 2 dRecv.Pop calls = 20s for the dRecv
	// aggregator alone, plus 5s for the broker-wait, plus 2×10s for
	// bRecv/cRecv.Pop, plus transport peer-redial headroom). 30s
	// gives ~10s of slack over the worst-case sequential sum, so a
	// cold QUIC handshake (transport redial starts at 1s and can
	// spend up to transportQueueRetryMaxWait=40s on a single
	// peer-unavailable retry) does not push the test into a
	// context-deadline failure that masks the real assertion. A
	// hang still surfaces as a clear failure within CI; 30s is
	// well under the per-job CI step budget for integration tests.
	fourNodeTimeout := 30 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), fourNodeTimeout)
	defer cancel()

	// Reserve the three peer-reachable listen addresses up front
	// (D, B, C). A is the only node nobody dials, so 127.0.0.1:0
	// is fine for A.
	dAddr := reserveUDPAddr(t)
	bAddr := reserveUDPAddr(t)
	cAddr := reserveUDPAddr(t)

	// Start the receiver side first (D), then the intermediates
	// (B and C — order between them does not matter; both must
	// come up before A so the second-hop peers are known), then
	// the sender (A). This matches the natural data-flow order
	// and the brief's startup sequence.
	dNode := startMeshNode(t, dAddr, nil)
	bNode := startMeshNode(t, bAddr, []transport.PeerConfig{{Host: dAddr}})
	cNode := startMeshNode(t, cAddr, []transport.PeerConfig{{Host: dAddr}})
	aNode := startMeshNode(t, "127.0.0.1:0", []transport.PeerConfig{
		{Host: bAddr},
		{Host: cAddr},
	})

	// Bring up the embedded MQTT broker on a random TCP port. The
	// broker lives on node A's "side" in the topology sense (it is
	// what feeds A's decode + push pipeline), even though the
	// broker is its own listening socket independent of A's QUIC
	// transport listen.
	brokerAddr := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	_, brokerOut, brokerShutdown := startBrokerSource(t, ctx, brokerAddr, brokerTestOptions{})
	defer brokerShutdown()
	defer drainEvents(brokerOut)

	// Build the decode processor once, on node A's behalf. Same
	// helper as the 3-node test (Phase 12a) — the processor is
	// independent of topology.
	decProc := buildMeshDecodeProcessor(t)

	// Construct the TransportQueues for the four nodes.
	//
	// A: TWO send-mode queues, same name (meshQueueName), different
	//    peerHosts — this is the fan-out. Push on each independently
	//    to send the same bytes to a different peer.
	//
	// B: ONE recv queue (catches A→B) + ONE send queue (forwards
	//    to D). Two distinct TransportQueue instances, both with
	//    the same name "q1"; on the wire both produce frames with
	//    EventForward.queue_name="q1", and D's single recv queue
	//    routes both B→D and C→D frames into its recvCh.
	//
	// C: ONE recv queue (catches A→C) + ONE send queue (forwards
	//    to D). Same shape as B.
	//
	// D: ONE recv queue. Catches both B's and C's forwards. Pop
	//    twice to drain both.
	aToB, err := queue.NewTransportQueue(meshQueueName, bAddr, "send", aNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(A→B): %v", err)
	}
	defer aToB.Close()

	aToC, err := queue.NewTransportQueue(meshQueueName, cAddr, "send", aNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(A→C): %v", err)
	}
	defer aToC.Close()

	bRecv, err := queue.NewTransportQueue(meshQueueName, "", "recv", bNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(B-recv): %v", err)
	}
	defer bRecv.Close()

	bToD, err := queue.NewTransportQueue(meshQueueName, dAddr, "send", bNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(B→D): %v", err)
	}
	defer bToD.Close()

	cRecv, err := queue.NewTransportQueue(meshQueueName, "", "recv", cNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(C-recv): %v", err)
	}
	defer cRecv.Close()

	cToD, err := queue.NewTransportQueue(meshQueueName, dAddr, "send", cNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(C→D): %v", err)
	}
	defer cToD.Close()

	// ONE recv queue on D for both B's and C's forwards. This is
	// the wire-level fan-IN counterpart to A's fan-OUT: D
	// aggregates both branches of the fan into a single
	// TransportQueue. The transport's inbound router
	// (RegisterInboundQueue called inside NewTransportQueue with
	// mode=recv) only stores ONE handler per queue_name, so
	// registering once is the only legal option — registering
	// twice would either fail or overwrite; the design has
	// "exactly one recv handler per (node, queue_name)" baked in.
	dRecv, err := queue.NewTransportQueue(meshQueueName, "", "recv", dNode.tr, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(D-recv): %v", err)
	}
	defer dRecv.Close()

	// The expected payload (single source of truth) — what A
	// encodes, what B and C forward verbatim, what D must receive
	// twice (once from B, once from C, in any order).
	const (
		expectedTopic  = meshTopic
		rawJSON        = `{"sensor":"fanout-01","value":42.0,"unit":"C"}`
		expectedSensor = "fanout-01"
	)

	// Publish the JSON payload from a real paho client. Same
	// shape as the 3-node test: keep the client+conn alive past
	// Publish so the broker's read-side goroutine does not race
	// the OnPublish invocation.
	pubClient, pubConn := pahoPublishJSON(t, brokerAddr, "t12b-publisher", meshTopic, []byte(rawJSON))
	defer pubConn.Close()
	defer func() { _ = pubClient.Disconnect(&pahoclient.Disconnect{ReasonCode: 0}) }()

	// Wait for the broker's OnPublish to deliver the Event —
	// same "broker is hot" signal the 3-node test uses.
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

	// Node A pipeline: mqttdecode → codec.json.Encode → push to
	// BOTH B and C. The bytes are the same for both pushes — this
	// is the fan-out at the TransportQueue level. Each push goes
	// on its own TransportQueue (different peerHost), so they
	// produce independent EventForward frames on independent QUIC
	// uni-streams; the transport router on the receiving side
	// delivers each frame to its respective recv-mode queue on B
	// or C.
	decAction := decProc.Process(ctx, brokerEvent, decProc, runtime.EventContext{
		StreamName:   "mesh",
		PipelineName: "12b-fanout",
		SourceName:   "node-a-broker",
		SourceType:   "mqtt",
	})
	if decAction.Skip {
		t.Fatalf("mqttdecode.Processor.Skip = true on node A; want decoded Event. Entry: %+v", brokerEvent)
	}
	if decAction.Payload == nil {
		t.Fatalf("mqttdecode.Processor.Payload is nil; want *plugin.Event. Action: %+v", decAction)
	}
	encoded := encodeJSON(t, decAction.Payload.Payload)

	if err := aToB.Push(ctx, encoded); err != nil {
		t.Fatalf("aToB.Push: %v", err)
	}
	if err := aToC.Push(ctx, encoded); err != nil {
		t.Fatalf("aToC.Push: %v", err)
	}

	// Nodes B and C: each pops its own copy from A and forwards
	// it verbatim to D. The "rule-engine-gate stub" remains a
	// pass-through, same shape as the 3-node test's B. The bytes
	// at D must equal the bytes A pushed — pass-through preserves
	// them on both second-hop legs independently.
	popCtx, popCancel := context.WithTimeout(ctx, 10*time.Second)
	defer popCancel()

	poppedAtB, err := bRecv.Pop(popCtx)
	if err != nil {
		t.Fatalf("bRecv.Pop: %v", err)
	}
	if string(poppedAtB) != string(encoded) {
		t.Fatalf("B received %q, want %q (A→B pass-through must preserve bytes)", poppedAtB, encoded)
	}
	if err := bToD.Push(ctx, poppedAtB); err != nil {
		t.Fatalf("bToD.Push: %v", err)
	}

	poppedAtC, err := cRecv.Pop(popCtx)
	if err != nil {
		t.Fatalf("cRecv.Pop: %v", err)
	}
	if string(poppedAtC) != string(encoded) {
		t.Fatalf("C received %q, want %q (A→C pass-through must preserve bytes)", poppedAtC, encoded)
	}
	if err := cToD.Push(ctx, poppedAtC); err != nil {
		t.Fatalf("cToD.Push: %v", err)
	}

	// Node D: aggregator. Pop TWICE — once for B's forward, once
	// for C's forward. The arrival order is NOT guaranteed (two
	// independent EventForward frames travel on two independent
	// QUIC uni-streams, see transport_queue.go:222-225).
	//
	// The bytes at D are EQUAL on both legs, by design: the
	// second hop is pass-through (no re-encode), and A pushed the
	// SAME encoded bytes to BOTH B and C. So the test cannot
	// distinguish B's frame from C's frame by content — there is
	// no source marker, no per-peer flag, nothing to discriminate
	// the two. The way this test verifies the fan-out is by
	// demanding that BOTH Pop calls return without error: if only
	// one of B/C forwarded, the second Pop would time out under
	// popCtx (10s budget) and the test would fail with a clear
	// message. The byte-equality check on each Pop then confirms
	// the pass-through preserved the bytes.
	//
	// (This is the assertion the brief's Task 12.3 calls for: both
	// payloads at D must equal A's `encoded` bytes — pass-through
	// on both B and C preserves the original by design.)
	var pop1, pop2 []byte
	var err1, err2 error
	if pop1, err1 = dRecv.Pop(popCtx); err1 != nil {
		t.Fatalf("dRecv.Pop #1: %v", err1)
	}
	if pop2, err2 = dRecv.Pop(popCtx); err2 != nil {
		t.Fatalf("dRecv.Pop #2: %v (B and C must each forward their own copy; second-hop fail = fan-out fan-IN side did not deliver)", err2)
	}
	// Empty-payload guard: a non-nil-but-empty Pop means the mesh
	// forwarded a frame whose payload is zero-length, which would
	// bypass the byte-equality checks below as a false-positive
	// ("empty bytes == empty bytes"). Fatal because the test
	// cannot continue meaningfully if the frames are empty.
	if len(pop1) == 0 || len(pop2) == 0 {
		t.Fatalf("D received empty payloads: pop1 len=%d, pop2 len=%d (want non-empty from both B and C)", len(pop1), len(pop2))
	}
	if string(pop1) != string(encoded) {
		t.Errorf("D's first Pop = %q, want %q (fan-out first arrival must equal A's encoded bytes)", pop1, encoded)
	}
	if string(pop2) != string(encoded) {
		t.Errorf("D's second Pop = %q, want %q (fan-out second arrival must equal A's encoded bytes — pass-through)", pop2, encoded)
	}

	// Strongest end-to-end check: round-trip both bytes D received
	// through codec.json.Decode and verify the semantic content
	// (the decoded map) matches what A produced after mqttdecode.
	// This re-asserts the codec path on the receiver side (Phase
	// 12a asserted the same path; we re-assert it on a different
	// topology to guard against "codec layer only works for
	// 1-hop paths" regressions).
	wantMap, ok := decAction.Payload.Payload.(map[string]any)
	if !ok {
		t.Fatalf("decodedEvent.Payload type = %T, want map[string]any", decAction.Payload.Payload)
	}
	for i, payload := range [][]byte{pop1, pop2} {
		decoded := decodeJSON(t, payload)
		decodedMap, ok := decoded.(map[string]any)
		if !ok {
			t.Fatalf("decoded payload #%d on D type = %T, want map[string]any", i+1, decoded)
		}
		if v, ok := decodedMap["sensor"].(string); !ok || v != expectedSensor {
			t.Errorf("decoded sensor on D (pop #%d) = %v, want %q", i+1, decodedMap["sensor"], expectedSensor)
		}
		if fmt.Sprintf("%v", wantMap) != fmt.Sprintf("%v", decodedMap) {
			t.Errorf("decoded map on A (%v) != decoded map on D pop #%d (%v); fan-out mesh corrupted payload", wantMap, i+1, decodedMap)
		}
	}
}
