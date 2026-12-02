// Package transport (hotpeer_integration_test.go): HP-G1-G3 integration
// tests for AddPeer/RemovePeer (Decisions 3, 7, 8, 10, 12, 13, S9 of Flow
// 004). Unlike quic_hotpeer_test.go's single-Transport unit tests, these
// stand up real multi-node sessions (A dialing real listening peers B/C/D)
// to prove hot-add and hot-remove interact correctly with an ALREADY
// established, unrelated connection. No build tag — matches every other
// loopback integration test in this package (e.g.
// transport_v2_integration_test.go).
package transport

import (
	"context"
	"errors"
	"testing"
	"time"

	pb "github.com/mr-addams/arx-core/pkg/transport/proto"
)

// newRunningNode starts a *Transport's Run in the background, listening on
// "127.0.0.1:0", with queueName registered to a fresh captureInboundHandler.
// t.Cleanup cancels ctx and waits for Run to return. Returns the node, its
// bound address, and the handler so a test can assert on delivered frames.
func newRunningNode(t *testing.T, cfg Config, queueName string) (tr *Transport, addr string, h *captureInboundHandler) {
	t.Helper()
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h = &captureInboundHandler{}
	if err := tr.RegisterInboundQueue(queueName, h); err != nil {
		t.Fatalf("RegisterInboundQueue(%q): %v", queueName, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { _ = tr.Run(ctx); close(runDone) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Error("Run did not return within 5s during cleanup")
		}
	})

	udpAddr := waitForListenerBind(t, tr, 2*time.Second)
	return tr, udpAddr.String(), h
}

// sendUntilDelivered retries SendToPeer(from, toHost, frame) until it
// succeeds and the frame is observed in h.received(), or fails the test
// after deadline. Mirrors the retry pattern in
// TestSendToPeerRedialAfterPeerComesUp — a hot-added peer's dial is
// asynchronous (peer.run's own goroutine), so the first SendToPeer call can
// legitimately race it.
func sendUntilDelivered(t *testing.T, from *Transport, toHost string, frame *pb.Frame, h *captureInboundHandler, deadline time.Duration) {
	t.Helper()
	before := len(h.received())
	end := time.Now().Add(deadline)
	for time.Now().Before(end) {
		if err := from.SendToPeer(context.Background(), toHost, frame); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	end = time.Now().Add(deadline)
	for time.Now().Before(end) {
		if len(h.received()) > before {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("frame to %q was never observed by its InboundHandler within %v", toHost, deadline)
}

func eventFrame(queueName, payload string) *pb.Frame {
	return &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_EventForward{
			EventForward: &pb.EventForward{QueueName: queueName, Payload: []byte(payload)},
		},
	}
}

// TestHotAddDoesNotDisturbExistingPeer is HP-G1: A is already connected to
// B; A.AddPeer(C) must bring up a working A-C session without touching the
// A-B connection — same *Peer object for B, still connected, still able to
// deliver.
func TestHotAddDoesNotDisturbExistingPeer(t *testing.T) {
	_, bAddr, bH := newRunningNode(t, validConfig(t, t.TempDir()), "q")

	cfgA := validConfig(t, t.TempDir())
	cfgA.Peers = []PeerConfig{{Host: bAddr}}
	aTr, _, _ := newRunningNode(t, cfgA, "q")

	sendUntilDelivered(t, aTr, bAddr, eventFrame("q", "to-b-before-add"), bH, 5*time.Second)

	aTr.rosterMu.RLock()
	bPeerBefore := aTr.roster[bAddr]
	aTr.rosterMu.RUnlock()
	if bPeerBefore == nil {
		t.Fatal("A's roster does not contain B before AddPeer(C)")
	}

	_, cAddr, cH := newRunningNode(t, validConfig(t, t.TempDir()), "q")
	if err := aTr.AddPeer(PeerConfig{Host: cAddr}); err != nil {
		t.Fatalf("AddPeer(C): %v", err)
	}

	sendUntilDelivered(t, aTr, cAddr, eventFrame("q", "to-c-after-add"), cH, 5*time.Second)

	aTr.rosterMu.RLock()
	bPeerAfter := aTr.roster[bAddr]
	aTr.rosterMu.RUnlock()
	if bPeerAfter != bPeerBefore {
		t.Fatal("A's *Peer for B was replaced by AddPeer(C) — the existing connection was disturbed")
	}

	sendUntilDelivered(t, aTr, bAddr, eventFrame("q", "to-b-after-add"), bH, 5*time.Second)
}

// TestRemovePeerOnlyAffectsRemovedPeer is HP-G2: A is connected to both B
// and C; A.RemovePeer(C) must close only the A-C session — SendToPeer(A, C)
// afterward returns ErrUnknownPeer, while A-B keeps working undisturbed.
func TestRemovePeerOnlyAffectsRemovedPeer(t *testing.T) {
	_, bAddr, bH := newRunningNode(t, validConfig(t, t.TempDir()), "q")
	_, cAddr, cH := newRunningNode(t, validConfig(t, t.TempDir()), "q")

	cfgA := validConfig(t, t.TempDir())
	cfgA.Peers = []PeerConfig{{Host: bAddr}, {Host: cAddr}}
	aTr, _, _ := newRunningNode(t, cfgA, "q")

	sendUntilDelivered(t, aTr, bAddr, eventFrame("q", "to-b-1"), bH, 5*time.Second)
	sendUntilDelivered(t, aTr, cAddr, eventFrame("q", "to-c-1"), cH, 5*time.Second)

	if err := aTr.RemovePeer(cAddr); err != nil {
		t.Fatalf("RemovePeer(C): %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var sendErr error
	for time.Now().Before(deadline) {
		sendErr = aTr.SendToPeer(context.Background(), cAddr, eventFrame("q", "should-not-arrive"))
		if errors.Is(sendErr, ErrUnknownPeer) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !errors.Is(sendErr, ErrUnknownPeer) {
		t.Fatalf("SendToPeer(A, C) after RemovePeer(C) = %v, want ErrUnknownPeer", sendErr)
	}

	sendUntilDelivered(t, aTr, bAddr, eventFrame("q", "to-b-2"), bH, 5*time.Second)
}

// TestAddPeerWrongFingerprintRejectedAndNotPinned is HP-G3(a): A.AddPeer
// configures D's PeerConfig.Fingerprint to a value that does not match D's
// real presented fingerprint. The D24 §5 defensive cross-check in
// runMutualChallenge must reject the dial before Pin ever runs, emit
// SecurityEventPinnedCrossCheckMismatch, and leave D unpinned in A's
// KnownNodes.
func TestAddPeerWrongFingerprintRejectedAndNotPinned(t *testing.T) {
	dTr, dAddr, _ := newRunningNode(t, validConfig(t, t.TempDir()), "q")
	realDFP := dTr.Identity().Fingerprint()

	// A throwaway identity's fingerprint stands in for "wrong" — any valid
	// "sha256:<hex>" string that is not D's real one exercises the mismatch
	// path the same way an operator's typo in Config.Peers would.
	decoy, err := Generate()
	if err != nil {
		t.Fatalf("Generate decoy identity: %v", err)
	}
	wrongFP := decoy.Fingerprint()
	if wrongFP == realDFP {
		t.Fatal("decoy fingerprint collided with D's real fingerprint; test setup is broken")
	}

	aTr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	capture, cbs := newCapturingSecurityCallbacks()
	aTr.WithSecurityCallbacks(cbs)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { _ = aTr.Run(ctx); close(runDone) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Error("Run did not return within 5s during cleanup")
		}
	})

	if err := aTr.AddPeer(PeerConfig{Host: dAddr, Fingerprint: wrongFP}); err != nil {
		t.Fatalf("AddPeer(D, wrong fingerprint): %v", err)
	}

	capture.waitForReason(t, SecurityEventPinnedCrossCheckMismatch, 5*time.Second)

	if aTr.KnownNodes().Check(realDFP) {
		t.Fatal("A must not pin D's real fingerprint after a cross-check mismatch rejection")
	}
}

// TestRemovedPeerRejectedByStrictAllowlistOnReconnect is HP-G3(b): A runs
// with StrictPeerAllowlist=true and C initially allowlisted (Decision S9).
// After A.RemovePeer(C) — which also drops C's entry from t.peers, the list
// AL3's gate consults — a fresh inbound dial FROM C TO A must be rejected:
// C's fingerprint is no longer configured, independent of C still knowing
// the correct PairingSecret.
func TestRemovedPeerRejectedByStrictAllowlistOnReconnect(t *testing.T) {
	cTr, cAddr, _ := newRunningNode(t, validConfig(t, t.TempDir()), "q")
	cFP := cTr.Identity().Fingerprint()

	cfgA := validConfig(t, t.TempDir())
	cfgA.Listen = "127.0.0.1:0"
	cfgA.StrictPeerAllowlist = true
	cfgA.Peers = []PeerConfig{{Host: cAddr, Fingerprint: cFP}}
	aTr, err := New(cfgA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	capture, cbs := newCapturingSecurityCallbacks()
	aTr.WithSecurityCallbacks(cbs)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { _ = aTr.Run(ctx); close(runDone) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Error("Run did not return within 5s during cleanup")
		}
	})
	aAddr := waitForListenerBind(t, aTr, 2*time.Second).String()

	// Confirm C is allowlisted before removal: A's outbound dial to C
	// succeeds (sanity — not the behavior under test, just setup proof).
	deadline := time.Now().Add(5 * time.Second)
	var dialErr error
	for time.Now().Before(deadline) {
		conn, derr := aTr.Dial(context.Background(), PeerConfig{Host: cAddr, Fingerprint: cFP})
		dialErr = derr
		if derr == nil {
			_ = conn.CloseWithError(0, "setup sanity check done")
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if dialErr != nil {
		t.Fatalf("sanity dial A->C before RemovePeer must succeed: %v", dialErr)
	}

	if err := aTr.RemovePeer(cAddr); err != nil {
		t.Fatalf("RemovePeer(C): %v", err)
	}

	// Now C dials A. A's accept-side AL3 gate must reject it: C's
	// fingerprint is no longer in A's allowlist.
	_, err = cTr.Dial(context.Background(), PeerConfig{Host: aAddr})
	if err == nil {
		t.Fatal("C dialing A after RemovePeer(C) under StrictPeerAllowlist=true must fail, got nil error")
	}

	capture.waitForReason(t, SecurityEventNotInAllowlist, 5*time.Second)
}
