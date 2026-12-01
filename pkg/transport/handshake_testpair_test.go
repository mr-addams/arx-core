package transport

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// handshakeTestPair stands up two real, running-enough *Transport instances
// (server Listen'ing, client able to Dial) sharing a mesh-wide
// PairingSecret, for exercising the handshake/pinning path over a REAL
// session (not mocked challenge exchanges — the mutual challenge commit
// logic lives inside runMutualChallenge, which needs a real *quic.Conn's
// TLS state to extract the peer's certificate).
type handshakeTestPair struct {
	serverTr, clientTr *Transport
	serverFP, clientFP string
	target             string
}

func newHandshakeTestPair(t *testing.T) *handshakeTestPair {
	t.Helper()
	serverDir, clientDir := t.TempDir(), t.TempDir()

	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	require.NoError(t, err, "New(server)")

	clientTr, err := New(validConfig(t, clientDir))
	require.NoError(t, err, "New(client)")

	// t.Cleanup waits for Listen to actually return (not just for the
	// context to be cancelled) — avoids a CI-observed flake where
	// TempDir's own cleanup races an in-flight listener teardown.
	listenCtx, cancel := context.WithCancel(context.Background())
	listenDone := make(chan struct{})
	go func() { defer close(listenDone); _ = serverTr.Listen(listenCtx) }()
	t.Cleanup(func() {
		cancel()
		<-listenDone
	})
	addr := waitForListenerBind(t, serverTr, 2*time.Second)

	return &handshakeTestPair{
		serverTr: serverTr,
		clientTr: clientTr,
		serverFP: serverTr.Identity().Fingerprint(),
		clientFP: clientTr.Identity().Fingerprint(),
		target:   addr.String(),
	}
}

// dial runs one full session (Dial + mutual challenge) and closes the
// resulting conn immediately — each call is a fresh QUIC connection, so
// each call exercises exactly one successful handshake.
//
// The server's own runMutualChallenge (handleAcceptedConn, spawned by
// acceptLoop on its own goroutine) commits its side of the session
// asynchronously relative to Dial returning — Dial only proves the
// CLIENT's half of the session completed. dial() polls briefly for the
// server's record to converge with the client's before returning, so
// every caller can read server-side state immediately afterward without
// its own race-guard.
func (p *handshakeTestPair) dial(t *testing.T) error {
	t.Helper()
	conn, err := p.clientTr.Dial(context.Background(), PeerConfig{Host: p.target})
	if err != nil {
		return err
	}
	_ = conn.CloseWithError(0, "test session done")

	// Inline of the old clientViewOfServer helper: read the client's own
	// record of the server fingerprint so we can wait for the server's
	// side to converge to the same derived secret.
	clientRec, ok := p.clientTr.KnownNodes().lookupRecord(p.serverFP)
	require.True(t, ok, "client has no record of server fingerprint")
	wantCurrent := clientRec.PairingSecretCurrent

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rec, ok := p.serverTr.KnownNodes().lookupRecord(p.clientFP); ok && rec.PairingSecretCurrent == wantCurrent {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("server-side ratchet commit did not converge with client within 2s")
	return nil
}

// TestHandshakeTestPairSingleSessionPinsBothSides verifies that a single
// successful session pins each side's fingerprint in the other's
// KnownNodes store — the handshake trust anchor that Decision 3's ratchet
// layer builds on top of.
func TestHandshakeTestPairSingleSessionPinsBothSides(t *testing.T) {
	p := newHandshakeTestPair(t)

	require.NoError(t, p.dial(t), "single session must succeed")

	assert.True(t, p.clientTr.KnownNodes().Check(p.serverFP),
		"client must pin server fingerprint after one session")
	assert.True(t, p.serverTr.KnownNodes().Check(p.clientFP),
		"server must pin client fingerprint after one session")
}

// readKnownNodesBytes returns the on-disk bytes of a side's known-nodes store.
// The path is the store's own bound path (unexported field, same package).
func readKnownNodesBytes(t *testing.T, kn *KnownNodes) []byte {
	t.Helper()
	b, err := os.ReadFile(kn.path)
	require.NoError(t, err, "read known-nodes file at %q", kn.path)
	return b
}

// TestKnownPeerReconnectsWithoutSecretCheck proves the ratchet removal: after
// the first session pins both sides, subsequent reconnects must succeed even
// though the pairing secret is no longer re-checked (Decision S3 of Flow 004).
// Before the ratchet was removed, a reconnect re-derived a per-pair secret and
// the two-sided commit had to converge; now a pinned fingerprint authenticates
// itself via TLS + the per-session signature alone.
func TestKnownPeerReconnectsWithoutSecretCheck(t *testing.T) {
	p := newHandshakeTestPair(t)

	require.NoError(t, p.dial(t), "first session (first contact) must succeed")
	require.NoError(t, p.dial(t), "second session (known peer) must succeed")
	require.NoError(t, p.dial(t), "third session (known peer) must succeed")
}

// TestKnownPeerReconnectDoesNotRewriteKnownNodes proves that a reconnect by a
// known peer does not mutate the trust store — no ratchet commit, no re-save.
// The known-nodes file bytes must be identical before and after two reconnects.
func TestKnownPeerReconnectDoesNotRewriteKnownNodes(t *testing.T) {
	p := newHandshakeTestPair(t)

	// First session pins both sides and writes the on-disk store.
	require.NoError(t, p.dial(t), "first session must succeed")

	serverBefore := readKnownNodesBytes(t, p.serverTr.KnownNodes())
	clientBefore := readKnownNodesBytes(t, p.clientTr.KnownNodes())

	// Two more reconnects by known peers must not rewrite either store.
	require.NoError(t, p.dial(t), "second session must succeed")
	require.NoError(t, p.dial(t), "third session must succeed")

	serverAfter := readKnownNodesBytes(t, p.serverTr.KnownNodes())
	clientAfter := readKnownNodesBytes(t, p.clientTr.KnownNodes())

	assert.Equal(t, serverBefore, serverAfter,
		"server known-nodes file must not change on reconnect (no ratchet commit)")
	assert.Equal(t, clientBefore, clientAfter,
		"client known-nodes file must not change on reconnect (no ratchet commit)")
}

// TestUnknownPeerWithWrongPairingSecretRejectedAndNotPinned is a NEG test: an
// unrecognised peer that cannot prove the mesh pairing secret must be rejected
// on first contact and must NOT gain trust on either side.
func TestUnknownPeerWithWrongPairingSecretRejectedAndNotPinned(t *testing.T) {
	t.Helper()
	serverDir, clientDir := t.TempDir(), t.TempDir()

	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	require.NoError(t, err, "New(server)")

	// Deliberate mismatch: the client uses a pairing secret that does not
	// match the mesh, so its HMAC tag cannot satisfy the server's check.
	clientCfg := validConfig(t, clientDir)
	clientCfg.PairingSecret = "wrong-secret-does-not-match-mesh"
	clientTr, err := New(clientCfg)
	require.NoError(t, err, "New(client)")

	listenCtx, cancel := context.WithCancel(context.Background())
	listenDone := make(chan struct{})
	go func() { defer close(listenDone); _ = serverTr.Listen(listenCtx) }()
	t.Cleanup(func() {
		cancel()
		<-listenDone
	})
	addr := waitForListenerBind(t, serverTr, 2*time.Second)
	target := addr.String()

	serverFP := serverTr.Identity().Fingerprint()
	clientFP := clientTr.Identity().Fingerprint()

	// First contact with a wrong secret: the server is unknown, so the client
	// expects the mesh secret; the mismatch rejects the session.
	_, dialErr := clientTr.Dial(context.Background(), PeerConfig{Host: target})
	require.Error(t, dialErr, "first contact with wrong pairing secret must be rejected")
	require.True(t, errors.Is(dialErr, errPairingSecretMismatch),
		"rejection must be a pairing-secret mismatch, got: %v", dialErr)

	// Neither side may pin the other — an attacker without the mesh secret
	// must not gain any trust.
	assert.False(t, clientTr.KnownNodes().Check(serverFP),
		"client must not pin server fingerprint when pairing secret is wrong")
	assert.False(t, serverTr.KnownNodes().Check(clientFP),
		"server must not pin client fingerprint when pairing secret is wrong")
}

// TestKnownPeerWithForgedSignatureStillRejected is a NEG test that pins the
// core invariant of Decision S3: knownness only skips the pairing-secret
// re-check — it NEVER skips the per-session signature verification. A peer
// that presents a valid cert (matching a pinned fingerprint) but signs with a
// different private key must be rejected, even though it is already known.
func TestKnownPeerWithForgedSignatureStillRejected(t *testing.T) {
	t.Helper()
	serverDir1, clientDir := t.TempDir(), t.TempDir()

	// honestID is the cert identity (presented during TLS). wrongID is the
	// forged signer used on the second connection — same cert, different
	// private key.
	honestID, err := Generate()
	if err != nil {
		t.Fatalf("Generate honestID: %v", err)
	}
	wrongID, err := Generate()
	if err != nil {
		t.Fatalf("Generate wrongID: %v", err)
	}
	if bytesEqualPubKeys(honestID.PublicKey(), wrongID.PublicKey()) {
		t.Fatal("honestID and wrongID produced the same pub key; setup is broken")
	}
	honestFP := honestID.Fingerprint()

	// --- Session 1: honest server (signs with honestID). Client pins honestFP.
	serverCfg1 := validConfig(t, serverDir1)
	if err := honestID.Save(serverCfg1.IdentityPath); err != nil {
		t.Fatalf("save honestID to server identity path: %v", err)
	}
	serverTr1, err := New(serverCfg1)
	if err != nil {
		t.Fatalf("New(server1): %v", err)
	}
	clientTr, err := New(validConfig(t, clientDir))
	if err != nil {
		t.Fatalf("New(client): %v", err)
	}

	listenCtx1, cancel1 := context.WithCancel(context.Background())
	listenDone1 := make(chan struct{})
	go func() { defer close(listenDone1); _ = serverTr1.Listen(listenCtx1) }()
	t.Cleanup(func() { cancel1(); <-listenDone1 })
	addr1 := waitForListenerBind(t, serverTr1, 2*time.Second)

	conn1, err := clientTr.Dial(context.Background(), PeerConfig{Host: addr1.String()})
	if err != nil {
		t.Fatalf("session 1 (honest) must succeed: %v", err)
	}
	_ = conn1.CloseWithError(0, "test session done")

	// Client now knows honestFP. Capture the known-nodes bytes as the
	// baseline before the forged reconnect.
	clientKnownPath := clientTr.KnownNodes().path
	baseline, err := os.ReadFile(clientKnownPath)
	if err != nil {
		t.Fatalf("read client known-nodes after session 1: %v", err)
	}

	// --- Session 2: same cert (honestID), but signs with wrongID.
	serverDir2 := t.TempDir()
	serverCfg2 := validConfig(t, serverDir2)
	if err := honestID.Save(serverCfg2.IdentityPath); err != nil {
		t.Fatalf("save honestID to server2 identity path: %v", err)
	}
	serverTr2, err := newTestTransportWithChallengeSigner(serverCfg2, wrongID)
	if err != nil {
		t.Fatalf("newTestTransportWithChallengeSigner(server2): %v", err)
	}
	// Sanity: presents honestID's cert but signs with a different key.
	if got := serverTr2.Identity().Fingerprint(); got != honestFP {
		t.Fatalf("server2 cert identity fingerprint = %q, want %q (setup broken)", got, honestFP)
	}
	if got := serverTr2.effectiveSigner().Fingerprint(); got == honestFP {
		t.Fatal("server2 effectiveSigner = honestFP; setup must sign with a different key")
	}

	listenCtx2, cancel2 := context.WithCancel(context.Background())
	listenDone2 := make(chan struct{})
	go func() { defer close(listenDone2); _ = serverTr2.Listen(listenCtx2) }()
	t.Cleanup(func() { cancel2(); <-listenDone2 })
	addr2 := waitForListenerBind(t, serverTr2, 2*time.Second)

	// Session 2: peer is KNOWN (honestFP pinned), so the pairing secret is
	// NOT re-checked — but the signature is ALWAYS checked. wrongID's
	// signature fails against honestID's pub key, so the session is rejected
	// despite the peer being known.
	_, err = clientTr.Dial(context.Background(), PeerConfig{Host: addr2.String()})
	if err == nil {
		t.Fatal("session 2 (forged signature) must be rejected even though peer is known")
	}
	if !strings.Contains(err.Error(), "signed challenge") {
		t.Errorf("session 2 error %q must mention 'signed challenge', got: %v", err.Error(), err)
	}

	// The forged reconnect must NOT corrupt the client's trust state:
	//   - known-nodes file bytes unchanged (no rewrite on a rejected session)
	after, err := os.ReadFile(clientKnownPath)
	if err != nil {
		t.Fatalf("read client known-nodes after session 2: %v", err)
	}
	assert.Equal(t, baseline, after,
		"client known-nodes must not change on a rejected forged reconnect")
	//   - honestFP is still pinned (session 1 trust survives the forged attempt)
	assert.True(t, clientTr.KnownNodes().Check(honestFP),
		"honestFP must remain pinned after the forged reconnect")
}
