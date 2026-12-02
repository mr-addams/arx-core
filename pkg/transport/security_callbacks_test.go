package transport

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// capturingSecurityCallbacks is a test-only SecurityCallbacks that
// records every call, safe for concurrent use — OnSecurityEvent may fire
// from either side's independent goroutine (client's Dial call, or the
// server's handleAcceptedConn goroutine spawned by acceptLoop).
type capturingSecurityCallbacks struct {
	mu     sync.Mutex
	events []securityEventRecord
}

type securityEventRecord struct {
	sourceAddr  string
	fingerprint string
	reason      SecurityEventReason
}

func newCapturingSecurityCallbacks() (*capturingSecurityCallbacks, *SecurityCallbacks) {
	c := &capturingSecurityCallbacks{}
	return c, &SecurityCallbacks{
		OnSecurityEvent: func(ev SecurityEvent) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.events = append(c.events, securityEventRecord{
				sourceAddr:  ev.SourceAddr,
				fingerprint: ev.Fingerprint,
				reason:      ev.Reason,
			})
		},
	}
}

// lastRecord returns a copy of the most recently recorded event, or the zero
// record when nothing has been recorded yet. It reads through the same mutex
// as the recorder — iterating c.events from the test without the lock would
// race the callback (see the type comment: OnSecurityEvent can fire from
// either side's goroutine).
func (c *capturingSecurityCallbacks) lastRecord() securityEventRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.events) == 0 {
		return securityEventRecord{}
	}
	return c.events[len(c.events)-1]
}

// panickingSecurityCallbacks is the NEG test's recorder: its closure behaves
// like a broken product implementation (panic), but records the call first so
// the test can prove the callback was actually reached. Without that proof the
// test would only show that a panic does not crash something it never
// exercised — the difference between asserting "the recovery runs" and
// asserting "the recovery is never called".
//
// The recorder is shared across both sides because the failing side (the one
// that physically calls emitSecurityEvent) depends on which goroutine observes
// the forged-key failure first; covering both sides avoids guessing, and the
// counter is read through its mutex so it stays race-safe.
type panickingSecurityCallbacks struct {
	mu    sync.Mutex
	calls int
}

func newPanickingSecurityCallbacks() (*panickingSecurityCallbacks, *SecurityCallbacks) {
	p := &panickingSecurityCallbacks{}
	return p, &SecurityCallbacks{
		OnSecurityEvent: func(ev SecurityEvent) {
			p.mu.Lock()
			p.calls++
			p.mu.Unlock()
			panic("boom")
		},
	}
}

func (p *panickingSecurityCallbacks) invoked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *panickingSecurityCallbacks) waitInvoked(t *testing.T, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n := p.invoked(); n > 0 {
			return n
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("panicking SecurityCallbacks was never invoked within %s — the recovery path was not exercised", timeout)
	return 0
}

func (c *capturingSecurityCallbacks) hasReason(reason SecurityEventReason) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.events {
		if e.reason == reason {
			return true
		}
	}
	return false
}

func (c *capturingSecurityCallbacks) waitForReason(t *testing.T, reason SecurityEventReason, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c.hasReason(reason) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("SecurityCallbacks never recorded reason %v within %s", reason, timeout)
}

// TestSecurityCallbacksFirePinnedCrossCheckMismatch drives the same
// scenario as TestDialTOFUMismatchEndToEnd (operator declares an expected
// fingerprint via PeerConfig.Fingerprint, server presents a different
// one) with a captured SecurityCallbacks on the client, and asserts the
// callback actually fires with SecurityEventPinnedCrossCheckMismatch and
// the dial target as the source address — Decision 5's whole point is
// that a product wires this in to react to security events, so the
// callback firing (not just the error return) is the property that
// matters for that integration.
func TestSecurityCallbacksFirePinnedCrossCheckMismatch(t *testing.T) {
	serverDir, clientDir := t.TempDir(), t.TempDir()

	honestID, err := Generate()
	require.NoError(t, err)
	attackerID, err := Generate()
	require.NoError(t, err)

	serverCfg := validConfig(t, serverDir)
	require.NoError(t, attackerID.Save(serverCfg.IdentityPath))
	serverTr, err := New(serverCfg)
	require.NoError(t, err)

	clientTr, err := New(validConfig(t, clientDir))
	require.NoError(t, err)
	capture, cb := newCapturingSecurityCallbacks()
	clientTr.WithSecurityCallbacks(cb)

	// t.Cleanup waits for Listen to actually return — avoids a CI-observed
	// flake where TempDir's own cleanup races an in-flight listener
	// teardown.
	listenCtx, cancel := context.WithCancel(context.Background())
	listenDone := make(chan struct{})
	go func() { defer close(listenDone); _ = serverTr.Listen(listenCtx) }()
	t.Cleanup(func() {
		cancel()
		<-listenDone
	})
	addr := waitForListenerBind(t, serverTr, 2*time.Second)
	target := addr.String()

	_, err = clientTr.Dial(context.Background(), PeerConfig{Host: target, Fingerprint: honestID.Fingerprint()})
	require.Error(t, err, "fingerprint cross-check mismatch must hard-reject")

	capture.waitForReason(t, SecurityEventPinnedCrossCheckMismatch, 2*time.Second)
}

// TestSecurityCallbacksFireChallengeFailure drives the existing forged-
// key scenario (honest cert, wrong signing key — VerifyChallenge fails)
// with a captured SecurityCallbacks, and asserts SecurityEventChallengeFailure
// fires. Mirrors TestDialForgedKeyEndToEnd's setup but adds the callback
// assertion that test does not make.
func TestSecurityCallbacksFireChallengeFailure(t *testing.T) {
	serverDir, clientDir := t.TempDir(), t.TempDir()

	honestID, err := Generate()
	require.NoError(t, err)
	wrongSignerID, err := Generate()
	require.NoError(t, err)

	serverCfg := validConfig(t, serverDir)
	require.NoError(t, honestID.Save(serverCfg.IdentityPath))
	// Present honestID's cert but sign challenges with a different key —
	// the Q4 test-injection point.
	serverTr, err := newTestTransportWithChallengeSigner(serverCfg, wrongSignerID)
	require.NoError(t, err)

	clientTr, err := New(validConfig(t, clientDir))
	require.NoError(t, err)
	capture, cb := newCapturingSecurityCallbacks()
	clientTr.WithSecurityCallbacks(cb)

	// t.Cleanup waits for Listen to actually return — avoids a CI-observed
	// flake where TempDir's own cleanup races an in-flight listener
	// teardown.
	listenCtx, cancel := context.WithCancel(context.Background())
	listenDone := make(chan struct{})
	go func() { defer close(listenDone); _ = serverTr.Listen(listenCtx) }()
	t.Cleanup(func() {
		cancel()
		<-listenDone
	})
	addr := waitForListenerBind(t, serverTr, 2*time.Second)

	_, err = clientTr.Dial(context.Background(), PeerConfig{Host: addr.String()})
	require.Error(t, err, "forged-key signature verification must fail")

	capture.waitForReason(t, SecurityEventChallengeFailure, 2*time.Second)
}

// TestSecurityEventCarriesFingerprint asserts the event delivered to
// OnSecurityEvent carries the fingerprint the peer actually PRESENTed, not
// the operator-configured expected one (SecurityEvent's Fingerprint field,
// Decision S8). The address alone is not enough for a product that escalates
// into scoring: the same address can present a different key, and the
// fingerprint is what identifies the connection that fired the event.
//
// Setup mirrors TestSecurityCallbacksFireChallengeFailure (honest cert, wrong
// signing key): the callback fires on the client side, whose challenge
// verification sees honestID's certificate, so the event must carry
// honestID.Fingerprint().
func TestSecurityEventCarriesFingerprint(t *testing.T) {
	serverDir, clientDir := t.TempDir(), t.TempDir()

	honestID, err := Generate()
	require.NoError(t, err)
	wrongSignerID, err := Generate()
	require.NoError(t, err)

	serverCfg := validConfig(t, serverDir)
	require.NoError(t, honestID.Save(serverCfg.IdentityPath))
	serverTr, err := newTestTransportWithChallengeSigner(serverCfg, wrongSignerID)
	require.NoError(t, err)

	clientTr, err := New(validConfig(t, clientDir))
	require.NoError(t, err)
	capture, cb := newCapturingSecurityCallbacks()
	clientTr.WithSecurityCallbacks(cb)

	// t.Cleanup waits for Listen to actually return — avoids a CI-observed
	// flake where TempDir's own cleanup races an in-flight listener
	// teardown.
	listenCtx, cancel := context.WithCancel(context.Background())
	listenDone := make(chan struct{})
	go func() { defer close(listenDone); _ = serverTr.Listen(listenCtx) }()
	t.Cleanup(func() {
		cancel()
		<-listenDone
	})
	addr := waitForListenerBind(t, serverTr, 2*time.Second)

	_, err = clientTr.Dial(context.Background(), PeerConfig{Host: addr.String()})
	require.Error(t, err, "forged-key signature verification must fail")

	capture.waitForReason(t, SecurityEventChallengeFailure, 2*time.Second)

	rec := capture.lastRecord()
	require.NotEmpty(t, rec.fingerprint,
		"the challenge-failure path has a presented fingerprint, so the event must carry it")
	assert.Equal(t, honestID.Fingerprint(), rec.fingerprint,
		"the event must carry the presented fingerprint, not a configured expected one")
}

// TestRateLimitedConnectionFiresEvent is the NEG case for Decision S8: the
// Tier 2 cooldown branch in acceptLoop must report the rejection it performs
// to a configured SecurityCallbacks as SecurityEventRateLimited. Without the
// event, a product that escalates security conditions into scoring only sees
// connections — it never learns that a source was hard-rejected by rate
// limiting, which is exactly the signal scoring needs.
//
// Setup mirrors the Tier 2 unit tests (one handshake allowed, the next trips
// cooldown) but through a real Run/Dial pair, because the emission point
// lives in acceptLoop and the rateLimiter alone cannot exercise it. The
// callback is attached to the SERVER side: the cooldown decision is made on
// the accept side, not by the dialing peer. Run (not Listen) is what the test
// drives: Tier 2 is wired into acceptLoop, which Run owns, while Listen's own
// accept loop does not call checkCooldown — a Listen-based test would never
// reach the emission point.
//
// The over-threshold connection must come from an UNPINNED fingerprint.
// Decision S8 (EV4) exempts a fingerprint already present in the server's
// known-nodes store from Tier 2, so a second dial from the same identity that
// was pinned by the first handshake is no longer rejected — it is accepted,
// no event fires, and the test would pass for the wrong reason. Two clients
// are used instead: the first pins its own fingerprint, the second presents a
// fingerprint the store has never seen and must still be limited.
func TestRateLimitedConnectionFiresEvent(t *testing.T) {
	serverDir, pinnedDir, unpinnedDir := t.TempDir(), t.TempDir(), t.TempDir()

	serverCfg := validConfig(t, serverDir)
	// MaxAttemptsPerWindow = 1: the first completed handshake is within the
	// threshold, the second is over it and trips the cooldown. Window and
	// CooldownDuration must both be > 0 when MaxAttemptsPerWindow > 0 —
	// Validate rejects either zero (Decision H9 of Flow 004).
	serverCfg.RateLimit = RateLimitConfig{
		MaxAttemptsPerWindow: 1,
		Window:               time.Second,
		CooldownDuration:     5 * time.Second,
	}

	serverTr, err := New(serverCfg)
	require.NoError(t, err)
	capture, cb := newCapturingSecurityCallbacks()
	serverTr.WithSecurityCallbacks(cb)

	pinnedTr, err := New(validConfig(t, pinnedDir))
	require.NoError(t, err)
	unpinnedTr, err := New(validConfig(t, unpinnedDir))
	require.NoError(t, err)
	if pinnedTr.Identity().Fingerprint() == unpinnedTr.Identity().Fingerprint() {
		t.Fatal("the two clients share an identity fingerprint — the rejected connection must come from an unpinned one")
	}

	// t.Cleanup waits for Run to actually return — the same reason the other
	// end-to-end tests here wait for the listener goroutine: TempDir's own
	// cleanup must not race an in-flight listener teardown.
	runCtx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { defer close(runDone); _ = serverTr.Run(runCtx) }()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})
	addr := waitForListenerBind(t, serverTr, 2*time.Second)
	target := addr.String()

	// Handshake 1 is inside the threshold, so it must be accepted normally.
	// The test needs this baseline: without an accepted first handshake the
	// cooldown could never trip, and the test would only prove that a
	// rejection happens, not that the event describes the right one. This
	// handshake pins pinnedTr's fingerprint on the server — that pin must not
	// be what keeps the second connection alive.
	first, err := pinnedTr.Dial(context.Background(), PeerConfig{Host: target})
	require.NoError(t, err, "first handshake must be accepted — cooldown can only trip after an allowed one")
	t.Cleanup(func() { _ = first.CloseWithError(0, "test cleanup") })

	// Handshake 2 is over the threshold and from an identity the store has
	// never seen, so S8's exemption does not apply to it: acceptLoop closes it
	// immediately, before handleAcceptedConn spends a challenge on it. That
	// close is the rejection the event must report — the client side sees it
	// as an error.
	_, err = unpinnedTr.Dial(context.Background(), PeerConfig{Host: target})
	require.Error(t, err, "second handshake must be hard-rejected by the Tier 2 cooldown")
	assert.Contains(t, err.Error(), "source in cooldown",
		"the client must be told the rejection is a rate-limit close, not an unrelated handshake failure")

	capture.waitForReason(t, SecurityEventRateLimited, 2*time.Second)

	// The handshake was already complete when the rejection happened, so the
	// event must carry the fingerprint the peer presented — the same property
	// TestSecurityEventCarriesFingerprint asserts on the challenge path.
	rec := capture.lastRecord()
	assert.Contains(t, rec.sourceAddr, "127.0.0.1",
		"the event must carry the source address the cooldown rejection was made against")
	// The rejected connection presents an identity the store has never seen,
	// so the event must carry THAT fingerprint — the same property
	// TestSecurityEventCarriesFingerprint asserts on the challenge path.
	assert.Equal(t, unpinnedTr.Identity().Fingerprint(), rec.fingerprint,
		"a rate-limited connection still has a presented certificate, so the event must carry its fingerprint")
}

// TestSecurityCallbacksNilIsSafe proves a Transport that never calls
// WithSecurityCallbacks (the zero-value / default state every production
// Transport starts in) does not panic on a security-relevant failure
// path — every invocation site must nil-check both t.securityCallbacks
// and its OnSecurityEvent field before calling. Reuses the forged-key
// failure path (any of the four reasons would do; this one is simplest
// to set up without a pre-existing pair).
func TestSecurityCallbacksNilIsSafe(t *testing.T) {
	serverDir, clientDir := t.TempDir(), t.TempDir()

	honestID, err := Generate()
	require.NoError(t, err)
	wrongSignerID, err := Generate()
	require.NoError(t, err)

	serverCfg := validConfig(t, serverDir)
	require.NoError(t, honestID.Save(serverCfg.IdentityPath))
	// No WithSecurityCallbacks call on either side — this is the default
	// nil state the test is verifying is safe.
	serverTr, err := newTestTransportWithChallengeSigner(serverCfg, wrongSignerID)
	require.NoError(t, err)

	clientTr, err := New(validConfig(t, clientDir))
	require.NoError(t, err)

	// t.Cleanup waits for Listen to actually return — avoids a CI-observed
	// flake where TempDir's own cleanup races an in-flight listener
	// teardown.
	listenCtx, cancel := context.WithCancel(context.Background())
	listenDone := make(chan struct{})
	go func() { defer close(listenDone); _ = serverTr.Listen(listenCtx) }()
	t.Cleanup(func() {
		cancel()
		<-listenDone
	})
	addr := waitForListenerBind(t, serverTr, 2*time.Second)

	assert.NotPanics(t, func() {
		_, _ = clientTr.Dial(context.Background(), PeerConfig{Host: addr.String()})
	}, "a nil SecurityCallbacks must not panic on a challenge-failure path")

	// Give the server's independent goroutine (also nil-callbacks) a
	// moment to hit the same failure path before the test ends.
	time.Sleep(50 * time.Millisecond)
}

// TestPanickingSecurityCallbackDoesNotCrashAndStillRejects is the NEG case for
// Decision S8: a broken product-side implementation must not crash the process
// and must not interrupt the hard-reject already in progress on the calling
// goroutine. Transport.emitSecurityEvent catches the panic and logs it, so the
// caller's error return is still delivered — the peer is rejected and Dial
// returns an error.
//
// Reuses the forged-key setup from TestSecurityCallbacksNilIsSafe. The
// panicking callback is attached to both sides rather than one, because which
// side physically fires depends on which goroutine observes the failure first
// (the client's outbound challenge sees the bad signature; the server's own
// path may or not) — attaching to both makes the test cover the real
// emission point on whichever side it actually runs, and the call counter
// proves the recovery path was exercised rather than skipped.
func TestPanickingSecurityCallbackDoesNotCrashAndStillRejects(t *testing.T) {
	serverDir, clientDir := t.TempDir(), t.TempDir()

	honestID, err := Generate()
	require.NoError(t, err)
	wrongSignerID, err := Generate()
	require.NoError(t, err)

	serverCfg := validConfig(t, serverDir)
	require.NoError(t, honestID.Save(serverCfg.IdentityPath))
	serverTr, err := newTestTransportWithChallengeSigner(serverCfg, wrongSignerID)
	require.NoError(t, err)

	clientTr, err := New(validConfig(t, clientDir))
	require.NoError(t, err)
	panicCB, cb := newPanickingSecurityCallbacks()
	serverTr.WithSecurityCallbacks(cb)
	clientTr.WithSecurityCallbacks(cb)

	// t.Cleanup waits for Listen to actually return — avoids a CI-observed
	// flake where TempDir's own cleanup races an in-flight listener
	// teardown.
	listenCtx, cancel := context.WithCancel(context.Background())
	listenDone := make(chan struct{})
	go func() { defer close(listenDone); _ = serverTr.Listen(listenCtx) }()
	t.Cleanup(func() {
		cancel()
		<-listenDone
	})
	addr := waitForListenerBind(t, serverTr, 2*time.Second)

	// NotPanics guards the client's goroutine. A panic escaping on the
	// server's goroutine would crash the test binary outright, so surviving
	// to this assertion is itself the recovery-path proof.
	var dialErr error
	assert.NotPanics(t, func() {
		_, dialErr = clientTr.Dial(context.Background(), PeerConfig{Host: addr.String()})
	}, "a panicking OnSecurityEvent implementation must not crash the process")

	require.Error(t, dialErr, "the hard-reject must still be delivered despite the panicking callback")

	assert.Positive(t, panicCB.waitInvoked(t, 2*time.Second),
		"the panicking callback must actually be invoked — otherwise this test does not exercise the recovery path")
}

// TestPinFiresPeerAddressChanged is the Decision 5 informational-event
// unit test at the tofu.go level: a known fingerprint reconnecting from a
// different IP fires SecurityEventPeerAddressChanged (never a rejection —
// see Pin's doc comment) and a SAME-IP-different-port reconnect does NOT
// fire it (the whole reason the comparison is IP-only, not full
// host:port — see tofu.go's file header on ephemeral source ports).
func TestPinFiresPeerAddressChanged(t *testing.T) {
	kn := NewKnownNodes(t.TempDir() + "/known-nodes")
	capture, cb := newCapturingSecurityCallbacks()

	require.NoError(t, kn.Pin("203.0.113.10:4097", fpA, cb), "first-contact pin must succeed")
	assert.False(t, capture.hasReason(SecurityEventPeerAddressChanged),
		"first contact must not fire the informational event")

	require.NoError(t, kn.Pin("203.0.113.10:5555", fpA, cb),
		"same IP, different port — must not fire (port churn is expected, not a signal)")
	assert.False(t, capture.hasReason(SecurityEventPeerAddressChanged),
		"same-IP reconnect (different port) must not fire PeerAddressChanged")

	require.NoError(t, kn.Pin("203.0.113.99:4097", fpA, cb),
		"different IP — must fire the informational event")
	assert.True(t, capture.hasReason(SecurityEventPeerAddressChanged),
		"a genuine IP change for a known fingerprint must fire PeerAddressChanged")
}

// TestPinCallbackMayReenterKnownNodes proves EV2: a SecurityCallbacks
// implementation that calls back into the same KnownNodes (e.g. to check
// whether a fingerprint is already known) does not deadlock against Pin's own
// lock, because the callback now fires after kn.mu is released. Without the
// EV2 split this test hangs and fails — it is the executable proof that the
// callback runs outside the lock, not inside it.
func TestPinCallbackMayReenterKnownNodes(t *testing.T) {
	kn := NewKnownNodes(t.TempDir() + "/known-nodes")

	reentered := make(chan bool, 1)
	cb := &SecurityCallbacks{
		OnSecurityEvent: func(ev SecurityEvent) {
			// Re-enter KnownNodes from inside the callback — this is
			// exactly what would deadlock if Pin still held kn.mu here.
			reentered <- kn.Check(ev.Fingerprint)
		},
	}

	require.NoError(t, kn.Pin("203.0.113.10:4097", fpA, cb), "first-contact pin must succeed")

	done := make(chan error, 1)
	go func() {
		done <- kn.Pin("203.0.113.99:4097", fpA, cb)
	}()

	select {
	case err := <-done:
		require.NoError(t, err, "address-change pin must succeed")
	case <-time.After(2 * time.Second):
		t.Fatal("Pin did not return within 2s — callback re-entering KnownNodes likely deadlocked on kn.mu")
	}

	select {
	case known := <-reentered:
		assert.True(t, known, "Check must see the fingerprint as known from inside the callback")
	case <-time.After(2 * time.Second):
		t.Fatal("callback never ran (or never completed its reentrant Check call)")
	}
}

// TestPinCallbackNotFiredWhenPersistFails locks down the second half of
// Pin's contract (the half the reentrancy test cannot cover): the
// informational event fires only for a change that actually landed. When
// saveLocked fails on the address-change path, the in-memory record is
// rolled back and no event may be reported — reporting PeerAddressChanged
// for a rolled-back change would tell the product "the peer moved" while the
// store still says it is at the old address. Persist failure is forced by
// pointing the store at a path inside a non-existent directory (ENOENT on
// os.CreateTemp), the same technique as TestPinAtomicOnDiskFailure in
// tofu_test.go, which covers the rollback itself but not the callback.
func TestPinCallbackNotFiredWhenPersistFails(t *testing.T) {
	kn := NewKnownNodes(t.TempDir() + "/known-nodes")
	capture, cb := newCapturingSecurityCallbacks()

	require.NoError(t, kn.Pin("203.0.113.10:4097", fpA, cb),
		"first-contact pin must succeed so the fingerprint is known before the address change")

	// Point the store at a non-existent directory so the persist step of the
	// address-change path fails. The first Pin already created the file, so
	// only the second persist is forced to fail.
	kn.path = t.TempDir() + "/no-such-subdir/known-nodes"

	err := kn.Pin("203.0.113.99:4097", fpA, cb)
	require.Error(t, err, "address-change pin must fail when persist fails")

	assert.False(t, capture.hasReason(SecurityEventPeerAddressChanged),
		"a rolled-back address change must not fire the informational event")

	// Rollback must be visible to consumers: the recorded host is the one the
	// store persisted before the failed write, not the failed attempt.
	assert.Equal(t, "203.0.113.10:4097", kn.entries[fpA].Host,
		"failed persist must roll the recorded host back to the pre-change value")
	assert.True(t, kn.Check(fpA),
		"the fingerprint must remain known after a failed persist — only the host change was rolled back")
}
