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
	sourceAddr string
	reason     SecurityEventReason
}

func newCapturingSecurityCallbacks() (*capturingSecurityCallbacks, *SecurityCallbacks) {
	c := &capturingSecurityCallbacks{}
	return c, &SecurityCallbacks{
		OnSecurityEvent: func(sourceAddr string, reason SecurityEventReason) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.events = append(c.events, securityEventRecord{sourceAddr: sourceAddr, reason: reason})
		},
	}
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

// TestSecurityCallbacksFireRatchetDesync drives a forced two-step ratchet
// desync (same construction as TestRatchetHardRejectsWhenNoCandidateMatches)
// with a captured SecurityCallbacks on the client, and asserts the
// callback fires with SecurityEventRatchetDesync — this is the
// fingerprint-keyed store's replacement for the old TOFU-mismatch signal
// (tofu.go's file header), and Decision 5 requires it to be observable
// through the same product-facing hook as every other security event.
func TestSecurityCallbacksFireRatchetDesync(t *testing.T) {
	p := newRatchetTestPair(t)
	capture, cb := newCapturingSecurityCallbacks()
	p.clientTr.WithSecurityCallbacks(cb)

	require.NoError(t, p.dial(t), "session 1 (first contact) must succeed")
	s1 := p.clientViewOfServer(t).PairingSecretCurrent
	require.NotEmpty(t, s1)

	s2 := nextPairingSecret(s1, p.clientTr.Identity().Fingerprint(), p.serverFP)
	s3 := nextPairingSecret(s2, p.clientTr.Identity().Fingerprint(), p.serverFP)
	require.NoError(t, p.clientTr.KnownNodes().RotatePairingSecret(p.serverFP, s2))
	require.NoError(t, p.clientTr.KnownNodes().RotatePairingSecret(p.serverFP, s3))

	err := p.dial(t)
	require.Error(t, err, "a two-step desync must hard-reject")

	capture.waitForReason(t, SecurityEventRatchetDesync, 2*time.Second)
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
