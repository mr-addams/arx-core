package transport

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ratchetTestPair stands up two real, running-enough *Transport instances
// (server Listen'ing, client able to Dial) sharing a mesh-wide
// PairingSecret, for exercising the Decision 3 ratchet lifecycle over
// multiple REAL sessions (not mocked challenge exchanges — the ratchet
// commit logic lives inside runMutualChallenge, which needs a real
// *quic.Conn's TLS state to extract the peer's certificate).
type ratchetTestPair struct {
	serverTr, clientTr *Transport
	serverFP, clientFP string
	target             string
}

func newRatchetTestPair(t *testing.T) *ratchetTestPair {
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

	return &ratchetTestPair{
		serverTr: serverTr,
		clientTr: clientTr,
		serverFP: serverTr.Identity().Fingerprint(),
		clientFP: clientTr.Identity().Fingerprint(),
		target:   addr.String(),
	}
}

// dial runs one full session (Dial + mutual challenge) and closes the
// resulting conn after the server has committed — each call is a fresh QUIC
// connection, so each call exercises exactly one Decision 3 "successful
// session" ratchet commit on both sides.
//
// The server's own runMutualChallenge (handleAcceptedConn, spawned by
// acceptLoop on its own goroutine) commits its side of the ratchet
// asynchronously relative to Dial returning — Dial only proves the
// CLIENT's half of the session completed. So we poll for convergence FIRST
// (leaving the conn open so the server has time to commit), then close via
// defer. With first-contact seeding both slots must converge, so the poll
// compares current AND previous.
func (p *ratchetTestPair) dial(t *testing.T) error {
	t.Helper()
	conn, err := p.clientTr.Dial(context.Background(), PeerConfig{Host: p.target})
	if err != nil {
		return err
	}
	// Close after the caller is done — defer so the conn is torn down even
	// if a later assertion fails.
	defer func() { _ = conn.CloseWithError(0, "test session done") }()

	want := p.clientViewOfServer(t)
	wantCurrent := want.PairingSecretCurrent
	wantPrevious := want.PairingSecretPrevious
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rec, ok := p.serverTr.KnownNodes().lookupRecord(p.clientFP); ok &&
			rec.PairingSecretCurrent == wantCurrent &&
			rec.PairingSecretPrevious == wantPrevious {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("server-side ratchet commit did not converge with client within 2s")
	return nil
}

// clientViewOfServer / serverViewOfClient read each side's OWN stored
// ratchet record for the OTHER side's fingerprint — see the file header
// comment on why there are two independent records (client's known-nodes
// keyed by serverFP, server's known-nodes keyed by clientFP) that both
// converge to the same derived secret after a successful session.
func (p *ratchetTestPair) clientViewOfServer(t *testing.T) nodeRecord {
	t.Helper()
	rec, ok := p.clientTr.KnownNodes().lookupRecord(p.serverFP)
	require.True(t, ok, "client has no record of server fingerprint")
	return rec
}

func (p *ratchetTestPair) serverViewOfClient(t *testing.T) nodeRecord {
	t.Helper()
	rec, ok := p.serverTr.KnownNodes().lookupRecord(p.clientFP)
	require.True(t, ok, "server has no record of client fingerprint")
	return rec
}

// TestRatchetRotatesAfterEachSuccessfulSession is the Decision 3 steady-
// state happy path: every successful session derives and commits a new
// PairingSecretCurrent (moving the prior value to PairingSecretPrevious)
// on BOTH sides, and — because the HKDF derivation is deterministic and
// salted symmetrically by the sorted fingerprint pair — both sides
// independently arrive at the IDENTICAL next value without ever
// exchanging it.
func TestRatchetRotatesAfterEachSuccessfulSession(t *testing.T) {
	p := newRatchetTestPair(t)

	require.NoError(t, p.dial(t), "session 1 (first contact) must succeed")
	rec1 := p.clientViewOfServer(t)
	require.NotEmpty(t, rec1.PairingSecretCurrent, "first contact must seed a ratchet secret")

	var prevCurrent string
	for session := 2; session <= 4; session++ {
		require.NoError(t, p.dial(t), "session %d must succeed", session)

		clientRec := p.clientViewOfServer(t)
		serverRec := p.serverViewOfClient(t)

		assert.NotEqual(t, rec1.PairingSecretCurrent, clientRec.PairingSecretCurrent,
			"session %d: current secret must have rotated since first contact", session)
		assert.Equal(t, clientRec.PairingSecretCurrent, serverRec.PairingSecretCurrent,
			"session %d: client and server must independently derive the IDENTICAL current secret", session)
		assert.Equal(t, clientRec.PairingSecretPrevious, serverRec.PairingSecretPrevious,
			"session %d: client and server must independently derive the IDENTICAL previous secret", session)

		if prevCurrent != "" {
			assert.Equal(t, prevCurrent, clientRec.PairingSecretPrevious,
				"session %d: this session's previous must equal last session's current", session)
		}
		prevCurrent = clientRec.PairingSecretCurrent
	}
}

// TestRatchetSelfHealsViaPreviousAndLookaheadSlots is the Decision 3 ±1-
// window recovery test (DECISIONS.md's "Correction during implementation"
// — a lookback-only window fails when the CHECKING side is the one whose
// earlier commit was lost, not the presenting side; the fix adds a
// lookahead candidate).
//
// Setup: run one real session to reach a synced state (both at secret
// S1). Then FORCIBLY desync by manually advancing ONLY the client's own
// record of the server one extra step (simulating "the client rotated
// again somehow, e.g. a duplicate/replayed commit, while the server did
// not") — the client now holds {previous: S1, current: S2}, the server
// is untouched at {current: S1}.
//
// Running a THIRD session (real Dial) must still succeed, and BOTH
// directions of the mutual challenge exercise a different recovery path
// simultaneously:
//   - The CLIENT verifies the SERVER's incoming proof (S1, unchanged) —
//     S1 matches the client's PREVIOUS slot (client is ahead) — the
//     "peer is behind us, we do not move" branch.
//   - The SERVER verifies the CLIENT's incoming proof — the client's
//     outgoing proof is ITS OWN current (S2) — S2 equals
//     HKDF(server's current=S1) exactly, i.e. the server's LOOKAHEAD
//     candidate (server is behind) — the "we catch up to the peer's
//     value" branch.
//
// After this session, both sides must have fully converged back to the
// SAME state (current=S2), proving the self-healing design closes a
// one-step desync in exactly one session regardless of which side was
// behind.
func TestRatchetSelfHealsViaPreviousAndLookaheadSlots(t *testing.T) {
	p := newRatchetTestPair(t)

	require.NoError(t, p.dial(t), "session 1 (first contact) must succeed")
	synced := p.clientViewOfServer(t)
	s1 := synced.PairingSecretCurrent
	require.NotEmpty(t, s1)

	// Force the client one step ahead of the server. next = HKDF(S1),
	// same derivation runMutualChallenge itself would have used for a
	// normal rotation — this is exactly what "client rotated but server's
	// commit was lost" would leave behind.
	s2 := nextPairingSecret(s1, p.clientTr.Identity().Fingerprint(), p.serverFP)
	require.NoError(t, p.clientTr.KnownNodes().RotatePairingSecret(p.serverFP, s2))

	preClient := p.clientViewOfServer(t)
	require.Equal(t, s1, preClient.PairingSecretPrevious, "sanity: client's previous must be S1 after the forced advance")
	require.Equal(t, s2, preClient.PairingSecretCurrent, "sanity: client's current must be S2 after the forced advance")

	preServer := p.serverViewOfClient(t)
	require.Equal(t, s1, preServer.PairingSecretCurrent, "sanity: server must be untouched, still at S1")

	require.NoError(t, p.dial(t), "recovery session must succeed despite the one-step desync")

	postClient := p.clientViewOfServer(t)
	postServer := p.serverViewOfClient(t)

	assert.Equal(t, s1, postClient.PairingSecretPrevious, "client matched via its PREVIOUS slot — it must not have moved")
	assert.Equal(t, s2, postClient.PairingSecretCurrent, "client matched via its PREVIOUS slot — it must not have moved")

	assert.Equal(t, s1, postServer.PairingSecretPrevious, "server must have caught up: previous = the old S1")
	assert.Equal(t, s2, postServer.PairingSecretCurrent, "server must have caught up via its LOOKAHEAD slot to S2")

	// Fully converged: one more normal session must advance both sides
	// together to the same next secret, proving steady-state resumed.
	require.NoError(t, p.dial(t), "post-recovery session must succeed")
	finalClient := p.clientViewOfServer(t)
	finalServer := p.serverViewOfClient(t)
	assert.Equal(t, finalClient.PairingSecretCurrent, finalServer.PairingSecretCurrent,
		"after recovery, both sides must be back in lockstep")
	assert.NotEqual(t, s2, finalClient.PairingSecretCurrent,
		"the post-recovery session must have advanced the ratchet again, not repeated S2")
}

// TestRatchetHardRejectsWhenNoCandidateMatches is the Decision 3 desync
// hard-reject: a presented pairing secret matching NEITHER the previous,
// current, nor lookahead candidate must fail the session — this is the
// fingerprint-keyed store's replacement for the old host-keyed "TOFU
// mismatch" hard-reject (tofu.go's file header).
//
// Setup: after a synced first session, force the CLIENT's record two
// full steps ahead (S1 -> S2 -> S3) while the server stays at S1. The
// server's candidates are {previous: <pre-S1>, current: S1,
// lookahead: HKDF(S1)=S2} — none of which is S3, the value the
// client will now present as its proof — so the server's verification
// of the client must fail.
func TestRatchetHardRejectsWhenNoCandidateMatches(t *testing.T) {
	p := newRatchetTestPair(t)

	require.NoError(t, p.dial(t), "session 1 (first contact) must succeed")
	s1 := p.clientViewOfServer(t).PairingSecretCurrent
	require.NotEmpty(t, s1)

	s2 := nextPairingSecret(s1, p.clientTr.Identity().Fingerprint(), p.serverFP)
	s3 := nextPairingSecret(s2, p.clientTr.Identity().Fingerprint(), p.serverFP)
	require.NoError(t, p.clientTr.KnownNodes().RotatePairingSecret(p.serverFP, s2))
	require.NoError(t, p.clientTr.KnownNodes().RotatePairingSecret(p.serverFP, s3))

	err := p.dial(t)
	require.Error(t, err, "a two-step desync must hard-reject, not silently recover")
}
