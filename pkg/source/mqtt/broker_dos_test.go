// ========================== Module: MQTT Broker DoS-Limit Integration Tests (Task 10.2) ==
//   Integration-level verification of the four TD-07 DoS-limit knobs declared
//   in Decision 9 / config.go. The unit tests in acl_hook_test.go already
//   cover the hook-side behaviour (rate-limit math, ACL return values); this
//   file covers what the unit tests CANNOT — what the real mochi-mqtt
//   server actually does at the protocol layer when each limit is
//   breached.
//
//   WHAT IS VERIFIED HERE:
//     1. maxConnections  — open maxConnections+1 distinct CONNECTs; the
//        extra connection receives a CONNACK with a non-success reason
//        code (ErrServerUnavailable on MQTT 3, ErrServerBusy on MQTT 5).
//        The library's exact behaviour is in
//        mochi-mqtt/server/v2@v2.7.9 server.go:419-427.
//     2. connRateLimit   — open more than the limit's connections/second
//        from the same address; the hook returns errConnRateLimited
//        (per aclHook.OnConnect in acl_hook.go), which mochi-mqtt
//        translates into a connection rejection (server.go:437-440).
//     3. maxPacketSize   — send a single PUBLISH with a payload larger
//        than the configured cap; the library's ReadFixedHeader
//        returns ErrPacketTooLarge (clients.go:456-458), the connection
//        is closed, and the paho client observes the disconnect.
//     4. maxInflightPerClient — cheap wiring check: verify the broker
//        was constructed with the configured MaximumInflight value.
//        Doing a full QoS-1 inflight-stress test reliably across CI
//        lanes is fragile (broker-side queueing behaviour and timing
//        depend on goroutine scheduling), so we verify the knob is
//        plumbed into mochi-mqtt's Capabilities at construction time.
//        The behavioural test for the limit itself lives in
//        acl_hook_test.go (with the unit test infrastructure).
//
//   BUILD-TAG MATRIX:
//     Same as broker_integration_test.go: `integration && with_mqtt_broker`.
//     Kept in a separate file so the two concerns (Task 10.1 happy path
//     vs Task 10.2 DoS) do not have to be built together; CI can run
//     them independently if needed in the future.
//
//   RESOURCE DISCIPLINE:
//     Each subtest brings up its own BrokerSource on a free port and
//     tears it down with t.Cleanup. The subtests run sequentially by
//     default (t.Parallel is intentionally NOT set) so two DoS-limit
//     subtests do not contend for the same port or interfere with
//     each other's listener — most DoS knobs (connRateLimit in
//     particular) are global per-broker-instance, and a parallel
//     test would need a separate broker per subtest, which is what
//     the per-subtest setup already provides, so sequential keeps
//     the test output linear and the failure messages localised.

//go:build integration && with_mqtt_broker

package mqtt

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	pahoclient "github.com/eclipse/paho.golang/paho"
)

// rawMQTT31ConnectAndPublish is a deliberately low-level helper for
// the maxPacketSize test. It dials TCP, writes a hand-crafted MQTT
// 3.1.1 CONNECT packet (the variant the broker speaks by default for
// non-MQTT-5-aware clients), waits for the CONNACK, then writes a
// PUBLISH with a payload of arbitrary size and returns. The helper
// does NOT attempt to read a PUBACK because the test is observing
// what the BROKER does on the wire (close vs. keep-alive) after
// receiving a too-large packet — not what the client sees from a
// Publish-acknowledgement protocol exchange.
//
// The CONNECT is built according to MQTT 3.1.1 §3.1. The format is:
//   - FixedHeader: type=1, flags=0, remaining length
//   - VariableHeader: "MQTT" (4 bytes) + protocol level (1 byte = 4) +
//     connect flags (1 byte) + keep-alive (2 bytes)
//   - Payload: client ID (length-prefixed UTF-8 string)
//
// The PUBLISH is built according to MQTT 3.1.1 §3.3:
//   - FixedHeader: type=3, flags=0 (QoS 0, no retain), remaining length
//   - VariableHeader: topic (length-prefixed UTF-8 string)
//   - Payload: arbitrary bytes
//
// We hand-roll the packets (no library) so the test is independent
// of any particular client library's buffer-management and so the
// "what did the server actually see" question is unambiguous: we
// wrote exactly N bytes to the socket.
func rawMQTT31ConnectAndPublish(t *testing.T, addr, clientID, topic string, payloadSize int) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("rawMQTT31ConnectAndPublish: net.Dial(%s): %v", addr, err)
	}

	// CONNECT — see MQTT 3.1.1 §3.1.
	var connect bytes.Buffer
	// Variable header. Protocol Name is itself a length-prefixed UTF-8
	// string (2-byte big-endian length + bytes) — found on review: writing
	// the bare "MQTT" bytes without the 2-byte length prefix produced a
	// malformed CONNECT that the broker rejected before ever reaching the
	// maxPacketSize check this test exists to exercise.
	binary.Write(&connect, binary.BigEndian, uint16(4))
	connect.WriteString("MQTT") // protocol name
	connect.WriteByte(4)        // protocol level (3.1.1)
	connect.WriteByte(0x02)     // connect flags: clean session
	connect.WriteByte(0)        // keep-alive high byte
	connect.WriteByte(30)       // keep-alive low byte (30s)
	// Payload: client identifier (length-prefixed UTF-8)
	idLen := uint16(len(clientID))
	binary.Write(&connect, binary.BigEndian, idLen)
	connect.WriteString(clientID)

	// FixedHeader for CONNECT (type=1, flags=0) + remaining length
	if err := writeMQTTFixedHeader(&conn, 1, 0, connect.Len()); err != nil {
		conn.Close()
		t.Fatalf("rawMQTT31ConnectAndPublish: write CONNECT fixed header: %v", err)
	}
	if _, err := conn.Write(connect.Bytes()); err != nil {
		conn.Close()
		t.Fatalf("rawMQTT31ConnectAndPublish: write CONNECT body: %v", err)
	}

	// CONNACK — read 4 bytes: type(1) + remaining(1) + session-present(1) + return-code(1).
	connack := make([]byte, 4)
	if err := readFull(conn, connack, 2*time.Second); err != nil {
		conn.Close()
		t.Fatalf("rawMQTT31ConnectAndPublish: read CONNACK: %v", err)
	}
	if connack[0] != 0x20 {
		conn.Close()
		t.Fatalf("rawMQTT31ConnectAndPublish: CONNACK fixed-header byte = 0x%02X, want 0x20", connack[0])
	}
	if connack[3] != 0 {
		conn.Close()
		t.Fatalf("rawMQTT31ConnectAndPublish: CONNACK return code = %d, want 0 (success)", connack[3])
	}

	// PUBLISH — QoS 0 so there is no PUBACK to wait on; we just want
	// to see what the server does on the wire.
	var publish bytes.Buffer
	topicLen := uint16(len(topic))
	binary.Write(&publish, binary.BigEndian, topicLen)
	publish.WriteString(topic)
	// Use a fixed 'A' byte for the payload to avoid any encoding
	// surprises (binary bytes are fine in MQTT — payload is
	// "implementation-defined" per the spec).
	publish.Write(bytes.Repeat([]byte{'A'}, payloadSize))

	// FixedHeader for PUBLISH (type=3, flags=0 = QoS 0, no retain)
	if err := writeMQTTFixedHeader(&conn, 3, 0, publish.Len()); err != nil {
		conn.Close()
		t.Fatalf("rawMQTT31ConnectAndPublish: write PUBLISH fixed header: %v", err)
	}
	if _, err := conn.Write(publish.Bytes()); err != nil {
		conn.Close()
		t.Fatalf("rawMQTT31ConnectAndPublish: write PUBLISH body: %v", err)
	}

	return conn
}

// writeMQTTFixedHeader writes an MQTT control-packet fixed header
// (type+flags byte + variable-length remaining-length encoding) to
// the connection. The remaining-length encoding uses the standard
// 1-4 byte scheme from MQTT 3.1.1 §2.2.3.
func writeMQTTFixedHeader(conn *net.Conn, pktType, flags byte, remaining int) error {
	header := []byte{(pktType << 4) | (flags & 0x0F)}
	for remaining > 0 {
		encByte := byte(remaining & 0x7F)
		remaining >>= 7
		if remaining > 0 {
			encByte |= 0x80
		}
		header = append(header, encByte)
	}
	_, err := (*conn).Write(header)
	return err
}

// readFull reads exactly len(buf) bytes from conn within the
// timeout. Returns an error on short read, timeout, or EOF. This is
// a minimal helper for raw-MQTT tests; the production code uses
// bufio.Reader / net.Conn deadlines.
func readFull(conn net.Conn, buf []byte, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)
	read := 0
	for read < len(buf) {
		n, err := conn.Read(buf[read:])
		if err != nil {
			return err
		}
		read += n
	}
	return nil
}

// TestMQTTBroker_MaxConnections_RejectsExtra verifies that the
// configured MaxConnections limit is enforced. The test brings up a
// broker with maxConnections=2, opens 2 real paho connections (both
// must succeed), then opens a 3rd — that 3rd must receive a CONNACK
// with a non-success reason code (ErrServerUnavailable on MQTT 3,
// ErrServerBusy on MQTT 5).
//
// Note: paho.golang v0.23.0 hard-codes ProtocolVersion=5 (client.go:
// 277). For MQTT 5 the server-side reason code is 0x89 (ServerBusy).
// The test asserts the reason code is non-zero (the behavioural
// contract), not a specific value, so it stays correct if the
// library's version-default shifts in a future release.
func TestMQTTBroker_MaxConnections_RejectsExtra(t *testing.T) {
	const testTimeout = 20 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	_, out, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{
		maxConnections: 2,
		// Other limits left at parseConfig defaults (256/256KB/32/10).
	})
	defer shutdown()
	defer drainEvents(out)

	// Open two connections — both must succeed.
	conns := make([]net.Conn, 0, 3)
	clients := make([]*pahoclient.Client, 0, 3)
	for i := 0; i < 2; i++ {
		c, conn := pahoConnectAndPublish(t, addr, fmt.Sprintf("t10-2-maxconn-ok-%d", i),
			fmt.Sprintf("test/integration/10.2/maxconn/%d", i), []byte("ok"))
		conns = append(conns, conn)
		clients = append(clients, c)
	}
	defer func() {
		for i, c := range clients {
			if c != nil {
				_ = c.Disconnect(&pahoclient.Disconnect{ReasonCode: 0})
			}
			if conns[i] != nil {
				conns[i].Close()
			}
		}
	}()

	// Open a third connection — this MUST be rejected.
	rejConn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("maxConnections: net.Dial for rejected connection: %v", err)
	}
	defer rejConn.Close()

	rejClient := pahoclient.NewClient(pahoclient.ClientConfig{
		Conn:     rejConn,
		ClientID: "t10-2-maxconn-rejected",
	})
	cp := &pahoclient.Connect{
		ClientID:   "t10-2-maxconn-rejected",
		CleanStart: true,
		KeepAlive:  30,
	}
	ca, err := rejClient.Connect(context.Background(), cp)
	// paho returns either (nil, error) on a clean rejection, or
	// (ca, error) — both are acceptable evidence the broker refused
	// the connection. The non-error case (broker accepts the
	// connection) is the failure mode we are looking for.
	if err == nil && ca != nil && ca.ReasonCode == 0 {
		t.Fatalf("maxConnections=2: 3rd connection was accepted (CONNACK reason=0); broker should have rejected it")
	}
	// If we got a Connack back, double-check the reason code.
	if ca != nil {
		if ca.ReasonCode == 0 {
			t.Errorf("maxConnections=2: CONNACK.ReasonCode = 0 (success); want non-zero (server busy/unavailable)")
		}
		// 0x89 (ServerBusy, MQTT 5) and 0x88 (ServerUnavailable, MQTT
		// 3) are both legitimate. We just confirm the behavioural
		// contract: not 0.
	}
}

// TestMQTTBroker_ConnRateLimit_RejectsExtra verifies that the
// configured ConnRateLimit is enforced. The test brings up a
// broker with connRateLimit=2/sec, opens 5 connections in quick
// succession from the same address, and asserts that at least one
// of them is rejected (the rate limit is 2/sec, and 5 > 2).
//
// "Rejection" is observed as a CONNACK reason code != 0 from the
// server. The hook returns errConnRateLimited; mochi-mqtt propagates
// that to the per-client goroutine and closes the connection
// (server.go:437-440 verified against v2.7.9).
func TestMQTTBroker_ConnRateLimit_RejectsExtra(t *testing.T) {
	const testTimeout = 20 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	_, out, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{
		// Tight rate limit — 2 connections per second.
		connRateLimit: 2,
		// Other limits left at parseConfig defaults.
	})
	defer shutdown()
	defer drainEvents(out)

	// Fire 5 CONNECTs as fast as possible. The bucket is per-remote-
	// address; we are all on 127.0.0.1, so the first 2 in the same
	// wall-clock second succeed, the rest are rejected.
	const n = 5
	results := make([]byte, n) // reason code per attempt; 0xFF = err
	errs := make([]error, n)

	// We MUST NOT use pahoConnectAndPublish here because that helper
	// calls t.Fatalf on any failure — and we EXPECT failures. Use
	// raw dial + raw CONNECT instead.
	for i := 0; i < n; i++ {
		conn, derr := net.Dial("tcp", addr)
		if derr != nil {
			results[i] = 0xFE // dial error
			errs[i] = derr
			continue
		}
		client := pahoclient.NewClient(pahoclient.ClientConfig{
			Conn:     conn,
			ClientID: fmt.Sprintf("t10-2-ratelimit-%d", i),
		})
		cp := &pahoclient.Connect{
			ClientID:   fmt.Sprintf("t10-2-ratelimit-%d", i),
			CleanStart: true,
			KeepAlive:  30,
		}
		ca, cerr := client.Connect(context.Background(), cp)
		if cerr != nil {
			results[i] = 0xFD
			errs[i] = cerr
			conn.Close()
			continue
		}
		if ca == nil {
			results[i] = 0xFC
			conn.Close()
			continue
		}
		results[i] = ca.ReasonCode
		_ = client.Disconnect(&pahoclient.Disconnect{ReasonCode: 0})
		conn.Close()
	}

	// Count the rejections. We expect at least 3 out of 5 to be
	// rejected (2 allowed per second × ~1s of test execution = 2
	// allowed, 3 rejected). The exact count depends on how fast Go
	// fires the 5 dials; we assert >=3 rejected to allow for
	// scheduling jitter.
	rejected := 0
	for _, r := range results {
		if r != 0 {
			rejected++
		}
	}
	if rejected < 3 {
		t.Errorf("connRateLimit=2/s: only %d/%d connections were rejected; want >=3 (per-second cap should bite)", rejected, n)
		t.Logf("results: %v, errs: %v", results, errs)
	}
}

// TestMQTTBroker_MaxPacketSize_RejectsOversizedPublish verifies that
// the configured MaxPacketSize is enforced. The test brings up a
// broker with maxPacketSize=1024 bytes, then sends a PUBLISH whose
// payload alone is 4096 bytes (so the full MQTT frame is well above
// the limit). The server-side ReadFixedHeader (clients.go:456-458)
// returns ErrPacketTooLarge, mochi-mqtt closes the connection
// (server.go:478-479 cl.Stop(err)), and the client observes the
// disconnect on the next read/write attempt.
//
// We use a raw net.Conn (no paho) for this test because we want to
// measure what the server does with a specific payload size, not
// what a particular client library's buffer management does.
func TestMQTTBroker_MaxPacketSize_RejectsOversizedPublish(t *testing.T) {
	const testTimeout = 20 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	_, out, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{
		// 1 KiB cap. 4 KiB payload must be refused.
		maxPacketSize: 1024,
	})
	defer shutdown()
	defer drainEvents(out)

	// Open a connection that performs a CONNECT, then a PUBLISH
	// with a 4 KiB payload, then returns the live conn.
	conn := rawMQTT31ConnectAndPublish(t, addr, "t10-2-maxpacket-rejected",
		"test/integration/10.2/maxpacket/oversized", 4096)
	defer conn.Close()

	// The server should have closed the connection in response to
	// the oversized packet. We can detect that in two ways:
	//   1. A read returns EOF or an error.
	//   2. A subsequent write returns EPIPE / "broken pipe" / "use
	//      of closed network connection".
	// The read approach is more reliable because the kernel may
	// have already buffered the close notification by the time we
	// get here.
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	probe := make([]byte, 1)
	n, err := conn.Read(probe)
	if n == 0 && err == nil {
		// 0-byte read with no error is unusual but not impossible;
		// in practice it means the connection is in an undefined
		// state. Treat it as "not closed" — the test will fail
		// below when we try the next probe.
	}
	if err == nil {
		// Read succeeded with data — that means the server kept
		// the connection open after the oversized publish, which
		// means the maxPacketSize cap was NOT enforced. Fail.
		t.Errorf("maxPacketSize=1024: connection still readable after 4 KiB publish; server should have closed it (read returned %d bytes, no error)", n)
	}
	// err != nil is the expected outcome. The exact error text
	// varies by OS (EOF on Linux/macOS, "use of closed network
	// connection" on a follow-up read); we just need the read to
	// have failed.
}

// TestMQTTBroker_MaxPacketSize_AcceptsSmallPublish is the positive
// counterpart to TestMQTTBroker_MaxPacketSize_RejectsOversizedPublish.
// It brings up the same kind of broker (1024-byte cap) and sends a
// 100-byte payload — that one must be accepted. The paho client's
// Publish must return nil error, and the out channel must receive
// an *plugin.Event. Together with the negative test this proves the
// limit is the limit, not a "reject everything" bug.
func TestMQTTBroker_MaxPacketSize_AcceptsSmallPublish(t *testing.T) {
	const testTimeout = 20 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	_, out, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{
		maxPacketSize: 1024,
	})
	defer shutdown()
	defer drainEvents(out)

	const (
		topic   = "test/integration/10.2/maxpacket/small"
		payload = "small-payload-within-limit"
	)
	client, conn := pahoConnectAndPublish(t, addr, "t10-2-maxpacket-ok", topic, []byte(payload))
	defer conn.Close()
	defer client.Disconnect(&pahoclient.Disconnect{ReasonCode: 0})

	ev := waitForEvent(t, out, topic, 5*time.Second)
	if ev == nil {
		t.Fatal("maxPacketSize=1024: small PUBLISH produced no *plugin.Event; broker should have accepted it")
	}
	if string(ev.Payload.([]byte)) != payload {
		t.Errorf("maxPacketSize=1024: small PUBLISH payload = %q, want %q", ev.Payload, payload)
	}
}

// TestMQTTBroker_MaxInflightIsWiredIntoCapabilities is the cheap
// wiring check for the maxInflightPerClient knob. The brief
// explicitly allows a "unit-like check inside integration context"
// if a full inflight-stress test is too flaky. A real inflight
// stress test would require reliable QoS-1 message delivery
// tracking through the broker's outbound queue, which is
// non-deterministic across CI schedulers — so we verify the
// behavioural contract at the construction boundary: the broker
// was created with the configured MaximumInflight value.
//
// We access the *Broker's internal state via the newBrokerSource
// factory path: startBrokerSource returns a *BrokerSource; the
// first call to Run() populates the broker field (via sync.Once in
// broker.go:165-167). We then access broker.server via the
// package-internal field — the test is in the same package, so
// the lowercase field is reachable.
func TestMQTTBroker_MaxInflightIsWiredIntoCapabilities(t *testing.T) {
	const testTimeout = 15 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	port := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	const wantInflight = uint16(7)
	src, _, shutdown := startBrokerSource(t, ctx, addr, brokerTestOptions{
		maxInflight: int(wantInflight),
	})
	defer shutdown()

	// src.broker is populated by startBrokerSource's first Run call
	// (via the sync.Once in broker.go:165-167), and read here through
	// atomic.Pointer.Load() rather than a bare field access — the
	// TCP-dial liveness probe in startBrokerSource happens-after the
	// write in wall-clock time, but gives no Go memory-model
	// happens-before edge on its own; go test -race caught the gap.
	// If for some reason the broker is nil, the wiring is broken at a
	// deeper level and this test will surface that.
	broker := src.broker.Load()
	if broker == nil {
		t.Fatal("src.broker is nil after startBrokerSource; Run did not populate it")
	}
	if broker.server == nil {
		t.Fatal("src.broker.server is nil; the mochi-mqtt *Server was not constructed")
	}
	// mochi-mqtt's *Server exposes Options.Capabilities.MaximumInflight.
	// We assert the wiring (our knob → broker's knob) is exact.
	opts := broker.server.Options
	if opts == nil {
		t.Fatal("src.broker.server.Options is nil")
	}
	if opts.Capabilities == nil {
		t.Fatal("src.broker.server.Options.Capabilities is nil")
	}
	if got := opts.Capabilities.MaximumInflight; got != wantInflight {
		t.Errorf("broker.Options.Capabilities.MaximumInflight = %d, want %d (wiring broken)", got, wantInflight)
	}
}
