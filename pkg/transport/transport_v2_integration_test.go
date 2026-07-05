// ========================== Flow 004 Group T — integration tests ========
//
// T1's coverage (send success, unknown peer, offline peer, unregistered
// queue_name drop-visibility, v1 Alert silent-drop, heartbeat visible) is
// exercised across the Group B/C/D unit and integration tests already in
// this package: TestSendToPeerEndToEndLoopback, TestSendToPeerUnknownHost,
// TestSendToPeerBackoffUnavailable, TestHandleAcceptedConnRoutesEventForward
// (real listener path for both success and unregistered-queue_name),
// TestRouterTelemetryHandlerUnregisteredQueueRecordsDrop,
// TestRecordUnknownQueueDropCountsAndRateLimitsWarn,
// TestRouterTelemetryHandlerLegacyFramesSilent, TestHeartbeatLoopSendsFrames.
//
// This file covers the one genuinely new scenario T2 asks for: the full
// send-half + backoff/redial cycle exercised through real Transport.Run
// instances (not the lower-level setupSendHalfLoopback helper other tests
// use, which wires a Peer's conn/sendCh directly and never exercises
// peer.run's dial-failure/backoff/redial state machine at all).

package transport

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/mr-addams/arx-core/pkg/transport/proto"
)

// TestSendToPeerRedialAfterPeerComesUp is the T2 integration test: node A
// starts with a peer address that is NOT yet listening (peer.run's dial
// attempts fail and back off); SendToPeer during this window returns
// ErrPeerUnavailable. Once node B starts listening on that same address, A's
// peer.run redials automatically (no test-side intervention) and a
// subsequent SendToPeer succeeds, with the frame observably delivered to
// B's registered InboundHandler — covering the full B (send-half) + D
// (backoff/redial, inherited from Flow 003 R2) + C (receive router) chain
// together, not any one piece in isolation.
func TestSendToPeerRedialAfterPeerComesUp(t *testing.T) {
	// Reserve a port without binding it yet — A will be configured to
	// dial this address while nothing is listening, then B binds it
	// later. Using a pre-reserved port (rather than "127.0.0.1:0" for
	// B, which we cannot pre-compute for A's config) makes the
	// "unreachable, then reachable" sequencing deterministic.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("net.ListenUDP: %v", err)
	}
	bAddr := conn.LocalAddr().String()
	if err := conn.Close(); err != nil {
		t.Fatalf("close reserved port: %v", err)
	}

	dirA := t.TempDir()
	cfgA := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dirA, "node.key"),
		KnownNodesPath: filepath.Join(dirA, "known-nodes"),
		Listen:         "127.0.0.1:0",
		Peers:          []PeerConfig{{Host: bAddr}},
		// PairingSecret (Flow 006 Decision 2): required by Validate when
		// Peers is non-empty, and must match B's value below for the
		// mutual challenge's pairing-HMAC leg to succeed.
		PairingSecret: "redial-test-pairing-secret",
	}
	trA, err := New(cfgA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDoneA := make(chan struct{})
	go func() { _ = trA.Run(ctx); close(runDoneA) }()
	t.Cleanup(func() { cancel(); <-runDoneA })

	// Wait for A's roster to be populated (Run's B1 step) — a
	// SendToPeer call before that returns ErrTransportNotRunning, not
	// the ErrPeerUnavailable this test wants to assert first.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		trA.rosterMu.RLock()
		ready := trA.roster != nil
		trA.rosterMu.RUnlock()
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	frame := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_EventForward{
			EventForward: &pb.EventForward{QueueName: "q1", Payload: []byte("redial test")},
		},
	}

	// Phase 1: B is not listening. peer.run's dial attempts fail and
	// it backs off; SendToPeer must report ErrPeerUnavailable rather
	// than blocking or panicking. Poll briefly — the very first
	// SendToPeer call could theoretically race the top of peer.run's
	// loop before its first dial attempt even starts (sendCh still
	// nil either way), but a couple of retries makes this robust
	// without a fixed sleep.
	sawUnavailable := false
	for i := 0; i < 20; i++ {
		err := trA.SendToPeer(context.Background(), bAddr, frame)
		if errors.Is(err, ErrPeerUnavailable) {
			sawUnavailable = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawUnavailable {
		t.Fatal("SendToPeer never returned ErrPeerUnavailable while B was down")
	}

	// Phase 2: start B, listening on the address A has been trying to
	// reach. A's peer.run is mid-backoff and will redial on its own —
	// no test-side trigger needed, proving the redial is automatic.
	dirB := t.TempDir()
	cfgB := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dirB, "node.key"),
		KnownNodesPath: filepath.Join(dirB, "known-nodes"),
		Listen:         bAddr,
		// Must match A's PairingSecret above — mesh-wide, not per-peer
		// (Flow 006 Decision 2).
		PairingSecret: "redial-test-pairing-secret",
	}
	trB, err := New(cfgB)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	h := &captureInboundHandler{}
	if err := trB.RegisterInboundQueue("q1", h); err != nil {
		t.Fatalf("RegisterInboundQueue: %v", err)
	}
	runDoneB := make(chan struct{})
	go func() { _ = trB.Run(ctx); close(runDoneB) }()
	t.Cleanup(func() { <-runDoneB })

	// Phase 3: keep retrying SendToPeer until A's redial completes and
	// delivery succeeds. peer.run's backoff starts at 1s, so this may
	// take a couple of seconds — bounded well under the test timeout.
	deadline = time.Now().Add(10 * time.Second)
	delivered := false
	for time.Now().Before(deadline) {
		if err := trA.SendToPeer(context.Background(), bAddr, frame); err == nil {
			delivered = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !delivered {
		t.Fatal("SendToPeer never succeeded after B started listening (redial did not complete within 10s)")
	}

	// Confirm the frame actually arrived at B's handler, not just that
	// SendToPeer returned nil (which only proves the write reached the
	// wire, not delivery).
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(h.received()) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	got := h.received()
	if len(got) == 0 {
		t.Fatal("B's InboundHandler never received the post-redial frame")
	}
	ef, ok := got[len(got)-1].Body.(*pb.Frame_EventForward)
	if !ok {
		t.Fatalf("received frame Body = %T, want *pb.Frame_EventForward", got[len(got)-1].Body)
	}
	if string(ef.EventForward.Payload) != "redial test" {
		t.Errorf("payload = %q, want %q", ef.EventForward.Payload, "redial test")
	}
}
