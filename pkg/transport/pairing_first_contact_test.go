package transport

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// deleteKnownRecord removes fingerprint from kn's package-internal entries map
// under its mutex, simulating "the other side has no record of us" — the
// stranded half of an interrupted first pairing.
func deleteKnownRecord(t *testing.T, kn *KnownNodes, fingerprint string) {
	t.Helper()
	kn.mu.Lock()
	defer kn.mu.Unlock()
	delete(kn.entries, fingerprint)
}

// dialAndClose runs one session and closes the conn immediately — before the
// server's async ratchet commit lands. This reproduces the "connection drops
// between the two sides' commits" scenario: Dial proves the CLIENT's half
// completed (and the client committed), while the server's own
// runMutualChallenge commit is still in flight and gets torn down by the
// close. Over repeated calls this leaves one side holding a ratchet and the
// other holding nothing — exactly the lockout the fix closes.
func (p *ratchetTestPair) dialAndClose(t *testing.T) {
	t.Helper()
	conn, err := p.clientTr.Dial(context.Background(), PeerConfig{Host: p.target})
	if err != nil {
		// Interrupted/failed session — nothing to close. The point is to
		// leave the server's async commit unlanded, not to succeed.
		return
	}
	_ = conn.CloseWithError(0, "test interrupted before server commit")
}

// TestFirstContactSeedsBothSlots (c): after first contact both sides hold
// previous == mesh secret and current == HKDF(mesh), proving seedPairingSecret
// ran. On the unfixed code first contact only sets current (RotatePairingSecret
// shifts an empty previous into previous), so previous == "" and this fails.
func TestFirstContactSeedsBothSlots(t *testing.T) {
	p := newRatchetTestPair(t)
	require.NoError(t, p.dial(t), "first contact must succeed")

	mesh := p.clientTr.pairingSecret
	expected := nextPairingSecret(mesh, p.clientFP, p.serverFP)

	clientView := p.clientViewOfServer(t)
	assert.Equal(t, mesh, clientView.PairingSecretPrevious, "client: previous must be the mesh secret")
	assert.Equal(t, expected, clientView.PairingSecretCurrent, "client: current must be HKDF(mesh)")

	serverView := p.serverViewOfClient(t)
	assert.Equal(t, p.serverTr.pairingSecret, serverView.PairingSecretPrevious, "server: previous must be the mesh secret")
	assert.Equal(t, expected, serverView.PairingSecretCurrent, "server: current must be HKDF(mesh)")
}

// TestFirstContactReconnectAfterServerRecordDeleted (a): after one good session
// the server's record of the client is removed; the next dial must still
// succeed and both sides must converge. On the unfixed code the committed
// client holds {previous:"", current:HKDF(mesh)} and the record-less server
// accepts only the mesh secret, so the client's HKDF proof is rejected forever.
func TestFirstContactReconnectAfterServerRecordDeleted(t *testing.T) {
	p := newRatchetTestPair(t)
	require.NoError(t, p.dial(t), "session 1 (first contact)")

	deleteKnownRecord(t, p.serverTr.KnownNodes(), p.clientFP)
	require.NoError(t, p.dial(t), "reconnect must succeed after server record deleted")

	clientView := p.clientViewOfServer(t)
	serverView := p.serverViewOfClient(t)
	assert.Equal(t, clientView.PairingSecretPrevious, serverView.PairingSecretPrevious, "both sides must converge on previous")
	assert.Equal(t, clientView.PairingSecretCurrent, serverView.PairingSecretCurrent, "both sides must converge on current")
}

// TestFirstContactReconnectAfterClientRecordDeleted (b): same, but the client's
// record of the server is removed. On the unfixed code the record-less client
// presents the mesh secret, which the committed server (candidates
// {"", HKDF(mesh), HKDF(HKDF(mesh))}) rejects — permanent lockout.
func TestFirstContactReconnectAfterClientRecordDeleted(t *testing.T) {
	p := newRatchetTestPair(t)
	require.NoError(t, p.dial(t), "session 1 (first contact)")

	deleteKnownRecord(t, p.clientTr.KnownNodes(), p.serverFP)
	require.NoError(t, p.dial(t), "reconnect must succeed after client record deleted")

	clientView := p.clientViewOfServer(t)
	serverView := p.serverViewOfClient(t)
	assert.Equal(t, clientView.PairingSecretPrevious, serverView.PairingSecretPrevious, "both sides must converge on previous")
	assert.Equal(t, clientView.PairingSecretCurrent, serverView.PairingSecretCurrent, "both sides must converge on current")
}

// TestFirstContactInterruptedThenConverges (d): ten interrupted first pairings
// (dial + immediate close, so the server's async commit is cut off), then one
// more dial must succeed and both sides must converge. On the unfixed code the
// first interrupted pairing leaves the client committed and the server with no
// record, after which every dial is rejected — the final dial fails.
func TestFirstContactInterruptedThenConverges(t *testing.T) {
	p := newRatchetTestPair(t)

	for i := 0; i < 10; i++ {
		p.dialAndClose(t)
	}

	require.NoError(t, p.dial(t), "final dial must succeed after interrupted pairings")

	clientView := p.clientViewOfServer(t)
	serverView := p.serverViewOfClient(t)
	assert.Equal(t, clientView.PairingSecretPrevious, serverView.PairingSecretPrevious, "both sides must converge on previous")
	assert.Equal(t, clientView.PairingSecretCurrent, serverView.PairingSecretCurrent, "both sides must converge on current")
}

// TestFirstContactRejectsWrongMeshSecret (e): a client presenting a DIFFERENT
// mesh secret is still rejected — the fix's added HKDF(mesh) candidate must not
// widen acceptance to a wrong-mesh peer. Two cases: (1) the server has no
// record of the client, (2) the server has a record but with no ratchet state
// yet (the mesh secret is still the gate).
func TestFirstContactRejectsWrongMeshSecret(t *testing.T) {
	t.Run("without server record", func(t *testing.T) {
		p := newRatchetTestPair(t)
		p.clientTr.pairingSecret = "wrong-mesh-secret"
		err := p.dial(t)
		require.Error(t, err, "client with a different mesh secret must be rejected (no server record)")
	})

	t.Run("with empty-ratchet server record", func(t *testing.T) {
		p := newRatchetTestPair(t)
		// Give the server a record of the client but with no ratchet state
		// yet — the mesh secret remains the first-contact gate.
		require.NoError(t, p.serverTr.KnownNodes().Pin(p.target, p.clientFP, nil))
		p.clientTr.pairingSecret = "wrong-mesh-secret"
		err := p.dial(t)
		require.Error(t, err, "client with a different mesh secret must be rejected (with server record)")
	})
}

// TestSeedPairingSecretUnknownFingerprint (f): seeding on a fingerprint with no
// pinned record returns an error, matching RotatePairingSecret's contract.
func TestSeedPairingSecretUnknownFingerprint(t *testing.T) {
	p := newRatchetTestPair(t)
	err := p.serverTr.KnownNodes().seedPairingSecret("unknown-fingerprint", "prev", "cur")
	require.Error(t, err, "seedPairingSecret on an unknown fingerprint must return an error")
}

// ========================== Healing legacy lockout ==========================

// seedLegacy writes a ratchet record DIRECTLY into kn's in-memory entries,
// bypassing Pin/seedPairingSecret, to reproduce the exact state the earlier
// seeding code could leave behind: {previous: prev, current: cur}. It is a
// test-only helper — production code never writes a record without persisting
// it; here we only need the in-memory record that runMutualChallenge reads.
func seedLegacy(t *testing.T, kn *KnownNodes, fingerprint, prev, cur string) {
	t.Helper()
	kn.mu.Lock()
	defer kn.mu.Unlock()
	kn.entries[fingerprint] = nodeRecord{PairingSecretPrevious: prev, PairingSecretCurrent: cur}
}

// dialRaw runs one session and closes the conn, but only after polling until
// BOTH sides' ratchet records reach the explicitly expected states. This is the
// opposite of the old dialAndClose (which closed immediately, before the
// server's async ratchet commit landed) and the old waitForConvergence (which
// waited for the two records to become IDENTICAL — wrong, because after the
// first healing session the two records are SUPPOSED to differ in `previous`:
// one side healed locally and did not commit, the other seeded). So we keep
// the conn open so the server's async commit can land, poll up to 2s for the
// exact expected previous/current on each side, then close via defer.
//
// wantClient is the expected client record of the server; wantServer is the
// expected server record of the client. A missing record polls as the zero
// nodeRecord so the loop keeps waiting instead of failing on a not-yet-seeded
// record.
func (p *ratchetTestPair) dialRaw(t *testing.T, wantClient, wantServer nodeRecord) {
	t.Helper()
	conn, err := p.clientTr.Dial(context.Background(), PeerConfig{Host: p.target})
	if err != nil {
		t.Fatalf("dialRaw: Dial: %v", err)
	}
	defer func() { _ = conn.CloseWithError(0, "test session done") }()

	// Compare only the ratchet slots, not Host: the real records carry the
	// remote address in Host, which we cannot know before the dial.
	deadline := time.Now().Add(2 * time.Second)
	var cv, sv nodeRecord
	for time.Now().Before(deadline) {
		if rec, ok := p.clientTr.KnownNodes().lookupRecord(p.serverFP); ok {
			cv = rec
		}
		if rec, ok := p.serverTr.KnownNodes().lookupRecord(p.clientFP); ok {
			sv = rec
		}
		if cv.PairingSecretPrevious == wantClient.PairingSecretPrevious &&
			cv.PairingSecretCurrent == wantClient.PairingSecretCurrent &&
			sv.PairingSecretPrevious == wantServer.PairingSecretPrevious &&
			sv.PairingSecretCurrent == wantServer.PairingSecretCurrent {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("dialRaw: ratchet slots did not reach expected states within 2s — client{prev=%q cur=%q} server{prev=%q cur=%q} (want client{prev=%q cur=%q} server{prev=%q cur=%q})",
		cv.PairingSecretPrevious, cv.PairingSecretCurrent, sv.PairingSecretPrevious, sv.PairingSecretCurrent,
		wantClient.PairingSecretPrevious, wantClient.PairingSecretCurrent, wantServer.PairingSecretPrevious, wantServer.PairingSecretCurrent)
}

// TestHealLegacyStateOnClientThenConverges: the committed side (client)
// holds the legacy state {previous:"", current:HKDF(mesh)} left by the old
// code, and the other side (server) has no record at all and proves the mesh
// secret. Without the fix the client's candidates {"", HKDF(mesh),
// HKDF(HKDF(mesh))} reject the mesh proof forever. With the fix the empty
// previous slot is healed to the mesh secret, the first dial succeeds, and one
// more dial rotates both sides to the same next value.
func TestHealLegacyStateOnClientThenConverges(t *testing.T) {
	p := newRatchetTestPair(t)

	require.NoError(t, p.dial(t), "session 1 (first contact)")

	mesh := p.clientTr.pairingSecret
	h1 := nextPairingSecret(mesh, p.clientFP, p.serverFP)

	// Overwrite the client's record of the server with the legacy state.
	seedLegacy(t, p.clientTr.KnownNodes(), p.serverFP, "", h1)
	// The server has no record of the client — the stranded half.
	deleteKnownRecord(t, p.serverTr.KnownNodes(), p.clientFP)

	// Healing dial 1: the client heals its own previous slot to the mesh secret
	// but does not move (the record-less server proved the mesh secret, i.e. it
	// is behind us), so the client stays {"", h1}; the server seeds {mesh, h1}.
	p.dialRaw(t,
		nodeRecord{PairingSecretPrevious: "", PairingSecretCurrent: h1},
		nodeRecord{PairingSecretPrevious: mesh, PairingSecretCurrent: h1},
	)

	// Healing dial 2: both sides now hold an established ratchet and rotate
	// together to the same next value.
	h2 := nextPairingSecret(h1, p.clientFP, p.serverFP)
	p.dialRaw(t,
		nodeRecord{PairingSecretPrevious: h1, PairingSecretCurrent: h2},
		nodeRecord{PairingSecretPrevious: h1, PairingSecretCurrent: h2},
	)
}

// TestHealLegacyStateOnServerThenConverges: the committed side is now the
// SERVER, holding {previous:"", current:HKDF(mesh)}, and the client has
// no record and proves the mesh secret. Symmetric to the client-legacy case —
// the fix heals the server's empty previous slot, the first dial succeeds, and
// one more dial converges both sides.
func TestHealLegacyStateOnServerThenConverges(t *testing.T) {
	p := newRatchetTestPair(t)

	require.NoError(t, p.dial(t), "session 1 (first contact)")

	mesh := p.clientTr.pairingSecret
	h1 := nextPairingSecret(mesh, p.clientFP, p.serverFP)

	// Overwrite the server's record of the client with the legacy state.
	seedLegacy(t, p.serverTr.KnownNodes(), p.clientFP, "", h1)
	// The client has no record of the server — the stranded half.
	deleteKnownRecord(t, p.clientTr.KnownNodes(), p.serverFP)

	// Healing dial 1: the server heals its own previous slot to the mesh secret
	// but does not move, so it stays {"", h1}; the record-less client seeds
	// {mesh, h1} on its side (committed synchronously by Dial).
	p.dialRaw(t,
		nodeRecord{PairingSecretPrevious: mesh, PairingSecretCurrent: h1},
		nodeRecord{PairingSecretPrevious: "", PairingSecretCurrent: h1},
	)

	// Healing dial 2: both sides now hold an established ratchet and rotate
	// together to the same next value.
	h2 := nextPairingSecret(h1, p.clientFP, p.serverFP)
	p.dialRaw(t,
		nodeRecord{PairingSecretPrevious: h1, PairingSecretCurrent: h2},
		nodeRecord{PairingSecretPrevious: h1, PairingSecretCurrent: h2},
	)
}

// TestHealLegacyStateStillRejectsWrongMeshSecret: the heal only adds the
// REAL mesh secret as the healed previous slot — it does not widen acceptance
// to any other value. A client presenting a DIFFERENT mesh secret is still
// rejected even though the server holds the legacy state.
func TestHealLegacyStateStillRejectsWrongMeshSecret(t *testing.T) {
	p := newRatchetTestPair(t)

	mesh := p.clientTr.pairingSecret
	h1 := nextPairingSecret(mesh, p.clientFP, p.serverFP)

	// Server holds the legacy state {previous:"", current:HKDF(mesh)} for the
	// client — the fix heals previous to the REAL mesh secret only.
	seedLegacy(t, p.serverTr.KnownNodes(), p.clientFP, "", h1)

	// A client presenting a different mesh secret must still be rejected.
	p.clientTr.pairingSecret = "wrong-mesh-secret"
	err := p.dial(t)
	require.Error(t, err, "client with a different mesh secret must be rejected even with legacy state present")
}

// TestLegacyEmptyPreviousNonHKDFCurrentDoesNotAcceptMesh: the heal is
// PRECISE — it fires only when current == HKDF(mesh). A record with
// previous=="" but a current that is NOT HKDF(mesh) must not heal, so the mesh
// secret is not accepted through the heal path.
func TestLegacyEmptyPreviousNonHKDFCurrentDoesNotAcceptMesh(t *testing.T) {
	p := newRatchetTestPair(t)

	// Server holds {previous:"", current:X} where X is not HKDF(mesh). The heal
	// requires current == HKDF(mesh), so it must not fire.
	staleCurrent := "stale-current-not-hkdf-of-mesh"
	seedLegacy(t, p.serverTr.KnownNodes(), p.clientFP, "", staleCurrent)

	err := p.dial(t)
	require.Error(t, err, `mesh secret must not be accepted when previous=="" and current is not HKDF(mesh)`)
}
