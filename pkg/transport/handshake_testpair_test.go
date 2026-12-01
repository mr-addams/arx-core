package transport

import (
	"context"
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
