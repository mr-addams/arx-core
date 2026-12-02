// Package transport (adversary_test.go): test-only adversary connection
// helper for H3-H5 — establishes a bare TLS/QUIC connection WITHOUT running
// runMutualChallenge, so a test can drive the wire protocol by hand (stay
// silent, send a partial frame, etc.) to verify the transport's
// handshake-timeout / deadline / pending-slot defenses.
//
// This file is part of Flow 004 (feat/004-hot-peer-reload-security). Per the
// flow's LANGUAGE-RULE, all comments here are in English to match the rest of
// the package.
//
// The helper is intentionally NOT an attacker: it only completes the TLS
// handshake and hands the bare *quic.Conn to the test. H3/H4/H5 build the
// actual "honest cert, no challenge" scenarios on top of it — this file does
// not guess or implement them.
package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

// dialRawAdversary establishes a TLS/QUIC connection to addr WITHOUT running
// the mutual-challenge handshake. It returns the bare *quic.Conn (which the
// test drives by hand) and the *Transport that owns it (so the test can
// inspect its state or reuse its builders).
//
// Why this exists: H3/H4/H5 need a peer that passes the TLS requirement (it
// holds a valid self-signed Ed25519 cert — that is all TLS 1.3 asks) but does
// NOT proceed past runMutualChallenge (silent, or a partial frame). The
// production Dial path always runs runMutualChallenge after the handshake, so
// there is no public way to obtain a post-TLS, pre-challenge connection. This
// helper dials directly with quic.DialAddr, which stops after the TLS
// handshake and returns the raw conn — exactly the state the adversarial
// tests need.
//
// The returned *Transport is created from a valid config in a fresh temp dir,
// so it carries a real self-signed cert derived from a fresh Ed25519 identity.
// A t.Cleanup closes the conn with error code 0.
func dialRawAdversary(t *testing.T, addr string) (*quic.Conn, *Transport) {
	t.Helper()
	dir := t.TempDir()
	atk, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New(adversary): %v", err)
	}

	tlsConf := atk.buildTLSConfig("")
	conn, err := quic.DialAddr(context.Background(), addr, tlsConf, atk.buildQUICConfig())
	if err != nil {
		t.Fatalf("dialRawAdversary: quic.DialAddr(%q): %v", addr, err)
	}
	t.Cleanup(func() {
		_ = conn.CloseWithError(0, "adversary test cleanup")
	})
	return conn, atk
}

// TestDialRawAdversaryCompletesTLSOnly verifies that dialRawAdversary reaches
// a completed TLS handshake against a real listening Transport — the minimum
// precondition every H3/H4/H5 adversarial scenario relies on.
//
// Setup mirrors the Q3 loopback pattern in quic_test.go: a Transport Listen on
// 127.0.0.1:0, polled for the bound address. The adversary dials that address
// via dialRawAdversary; the assertion is that conn.ConnectionState().TLS.
// HandshakeComplete is true — the TLS layer is up, and the test now owns a raw
// QUIC stream to drive by hand.
func TestDialRawAdversaryCompletesTLSOnly(t *testing.T) {
	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}

	// Start Listen in a goroutine and wait for it to return on cleanup. This
	// mirrors TestListenDialLoopbackHandshake's lifecycle handling.
	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		// Drain the listen error channel AND check the error: a plain
		// <-listenErrCh would silently swallow a fatal Listen failure
		// (e.g. accept/ListenAddr error) that was queued before cancel,
		// hiding it behind the later dialRawAdversary error. errcheck
		// requires the returned error to be handled.
		if err := <-listenErrCh; err != nil {
			t.Errorf("server Listen returned error on cancel: %v", err)
		}
	})

	// Poll for the bound address, mirroring the Q3 loopback helper. quic-go's
	// Listen binds the UDP socket synchronously, so the listener field is
	// non-nil shortly after Listen returns to its goroutine.
	var addr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			if udp, ok := ln.Addr().(*net.UDPAddr); ok {
				addr = udp.String()
				break
			}
			t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server listener did not bind within 2s")
	}

	conn, _ := dialRawAdversary(t, addr)

	if !conn.ConnectionState().TLS.HandshakeComplete {
		t.Fatal("dialRawAdversary: TLS handshake did not complete (HandshakeComplete == false)")
	}
}

// TestHandshakeTimeoutClosesSilentAdversary verifies that a peer which
// completes the TLS handshake but never speaks the signed-challenge
// protocol is closed by the server within handshakeTimeout (H3 of Flow
// 004, DECISION H3). The deadline is enforced on the server side: the
// honest server's runMutualChallenge ctx is bounded, so a silent peer's
// challenge fails and the server closes the conn — the peer is never
// pinned (the handshake never completed successfully).
func TestHandshakeTimeoutClosesSilentAdversary(t *testing.T) {
	// Shrink the deadline so the test runs fast; restore afterwards.
	orig := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = orig })

	// Stand up a real listening Transport (same loopback pattern as
	// TestDialRawAdversaryCompletesTLSOnly) so the server runs
	// handleAcceptedConn -> runMutualChallenge on the accepted conn.
	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}

	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		<-listenErrCh
	})

	// Poll for the bound address, mirroring the Q3 loopback helper.
	var addr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			if udp, ok := ln.Addr().(*net.UDPAddr); ok {
				addr = udp.String()
				break
			}
			t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server listener did not bind within 2s")
	}

	// Adversary completes TLS but does nothing else — no stream open,
	// no nonce, no signature. It just waits, exercising the exact
	// "completed TLS but never speaks the challenge protocol" case.
	conn, atk := dialRawAdversary(t, addr)

	advFP := atk.Identity().Fingerprint()

	// The server must close the conn within 2s (the 300ms deadline fires
	// on the server side well before this). Detect the close by watching
	// the connection's own ctx: quic-go cancels conn.Context() when the
	// CONNECTION_CLOSE is processed — which happens when the honest
	// server drops the silent peer after the handshake deadline. This is
	// a real assertion: if the deadline did not actually tear the conn
	// down, conn.Context().Done() never fires and this times out at 2s.
	select {
	case <-conn.Context().Done():
		// closed, as expected
	case <-time.After(2 * time.Second):
		t.Fatal("server did not close the silent adversary conn within 2s of the 300ms handshake deadline")
	}

	// The adversary must NOT be pinned — the handshake never completed.
	if serverTr.KnownNodes().Check(advFP) {
		t.Fatal("silent adversary was pinned in known-nodes; handshake should have failed before Pin")
	}
}

// TestHandshakePartialNonceStallRejected verifies that a peer which completes
// the TLS handshake, opens a challenge stream, and writes only PART of the
// expected nonce (challengeNonceSize bytes) before going silent is closed by
// the server well within the deadline (H4 of Flow 004).
//
// This is the "partial nonce stall" variant of TestHandshakeTimeoutClosesSilentAdversary:
// the peer speaks enough to open a stream but never finishes the nonce, so the
// server's runChallengeInbound blocks on io.ReadFull waiting for the remaining
// bytes. H4's SetDeadline on the accepted stream is what tears that blocking
// Read down — the ctx alone does not, because quic-go derives stream reads from
// the connection's internal ctx, not the ctx passed to AcceptStream.
func TestHandshakePartialNonceStallRejected(t *testing.T) {
	// Shrink the deadline so the test runs fast; restore afterwards.
	orig := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = orig })

	// Stand up a real listening Transport (same loopback pattern as
	// TestDialRawAdversaryCompletesTLSOnly and TestHandshakeTimeoutClosesSilentAdversary)
	// so the server runs handleAcceptedConn -> runMutualChallenge on the accepted conn.
	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}

	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		// Drain the listen error channel AND check the error: a plain
		// <-listenErrCh would silently swallow a fatal Listen failure
		// (e.g. accept/ListenAddr error) that was queued before cancel,
		// hiding it behind the later dialRawAdversary error. errcheck
		// requires the returned error to be handled.
		if err := <-listenErrCh; err != nil {
			t.Errorf("server Listen returned error on cancel: %v", err)
		}
	})

	// Poll for the bound address, mirroring the Q3 loopback helper.
	var addr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			if udp, ok := ln.Addr().(*net.UDPAddr); ok {
				addr = udp.String()
				break
			}
			t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server listener did not bind within 2s")
	}

	// Adversary completes TLS, opens a bi stream, writes only PART of the
	// expected nonce, then goes silent (no close, no rest of nonce). The
	// server expects the peer to open a bi stream on the challenge protocol,
	// so this is exactly the connection the server's runChallengeInbound
	// accepts.
	conn, atk := dialRawAdversary(t, addr)

	atkStream, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("adversary open stream: %v", err)
	}
	// 10 bytes < challengeNonceSize (32): enough to open the stream and start
	// the nonce, not enough to satisfy io.ReadFull(stream, nonce).
	if _, err := atkStream.Write(make([]byte, 10)); err != nil {
		t.Fatalf("adversary write partial nonce: %v", err)
	}
	// Deliberately stay silent: do not write the remaining bytes, do not close
	// the stream. This is the stall the H4 stream deadline must break.

	advFP := atk.Identity().Fingerprint()

	// The server must close the conn well within 2s (the 300ms deadline fires
	// on the server's accepted-stream Read well before this). Detect the close
	// by watching the connection's own ctx: quic-go cancels conn.Context()
	// when CONNECTION_CLOSE is processed — which happens when the honest
	// server drops the stalled peer after the stream deadline. If the
	// deadline did not actually tear the conn down, conn.Context().Done()
	// never fires and this times out at 2s.
	select {
	case <-conn.Context().Done():
		// closed, as expected
	case <-time.After(2 * time.Second):
		t.Fatal("server did not close the stalled adversary conn within 2s of the 300ms stream deadline")
	}

	// The adversary must NOT be pinned — the handshake never completed.
	if serverTr.KnownNodes().Check(advFP) {
		t.Fatal("stalled adversary was pinned in known-nodes; handshake should have failed before Pin")
	}
}

// TestRunChallengeInboundStreamDeadlineExceeded verifies that H4's SetDeadline
// on the accepted challenge stream is what actually tears the blocking
// io.ReadFull down with os.ErrDeadlineExceeded — isolated from H3.
//
// This is the low-level counterpart to TestHandshakePartialNonceStallRejected.
// The latter drives the full Transport (Dial -> runMutualChallenge), where H3's
// ctx timeout + closeWithChallengeErr ALSO close the conn, so it cannot prove
// that the stream deadline specifically is what fires — it passes on baseline
// (HEAD without the two SetDeadline lines). Here we call runChallengeInbound
// directly on a raw accepted *quic.Conn with a ctx that has NO deadline, so the
// ONLY thing that can end the blocked Read is the H4 stream deadline. Remove
// SetDeadline and this test times out and fails — which is exactly the
// regression it must catch.
//
// Setup replicates peer_test.go's setupSendHalfLoopback accept wiring (raw
// quic.ListenAddr + manual Accept) so handleAcceptedConn / runMutualChallenge
// never run — there is no H3 conn-close backstop. The adversary dials, opens a
// stream, writes only 10 < challengeNonceSize bytes, then goes silent.
func TestRunChallengeInboundStreamDeadlineExceeded(t *testing.T) {
	// Shrink the deadline so the test runs fast; restore afterwards.
	orig := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = orig })

	// Server side: a real Transport identity + TLS config, but we accept the
	// conn ourselves (raw quic.ListenAddr) instead of routing through
	// Transport.Listen -> handleAcceptedConn -> runMutualChallenge. That is the
	// whole point: no H3 conn-close backstop, so the stream deadline is the
	// sole thing that can end the blocked Read.
	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}
	self := serverTr.Identity()
	if self == nil {
		t.Fatal("server Identity is nil")
	}

	tlsConf := serverTr.buildTLSConfig("")
	// Mirror production's per-host GetConfigForClient wiring (peer_test.go
	// setupSendHalfLoopback) so the handshake behaves identically to Dial.
	tlsConf.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		host := ""
		if info.Conn != nil {
			host = info.Conn.RemoteAddr().String()
		}
		return serverTr.buildTLSConfig(host), nil
	}
	listener, err := quic.ListenAddr(serverCfg.Listen, tlsConf, serverTr.buildQUICConfig())
	if err != nil {
		t.Fatalf("quic.ListenAddr: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	// Accept the conn and run runChallengeInbound directly. ctx is
	// context.Background() — NO deadline — so the only thing that can end the
	// blocked io.ReadFull is the H4 stream deadline set inside
	// runChallengeInbound.
	acceptCtx, cancelAccept := context.WithCancel(context.Background())
	t.Cleanup(cancelAccept)
	acceptedCh := make(chan *quic.Conn, 1)
	go func() {
		conn, err := listener.Accept(acceptCtx)
		if err != nil {
			return
		}
		acceptedCh <- conn
	}()

	// Adversary dials the raw listener (completes TLS; InsecureSkipVerify).
	atkDir := t.TempDir()
	atk, err := New(validConfig(t, atkDir))
	if err != nil {
		t.Fatalf("New(adversary): %v", err)
	}
	atkTLS := atk.buildTLSConfig("")
	atkConn, err := quic.DialAddr(context.Background(), listener.Addr().String(), atkTLS, atk.buildQUICConfig())
	if err != nil {
		t.Fatalf("adversary quic.DialAddr: %v", err)
	}
	t.Cleanup(func() { _ = atkConn.CloseWithError(0, "adversary test cleanup") })

	// Drive the challenge: open a stream, write only PART of the nonce, then
	// go silent. This is exactly the stall runChallengeInbound's io.ReadFull
	// blocks on.
	var serverConn *quic.Conn
	select {
	case serverConn = <-acceptedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not accept the adversary conn within 2s")
	}
	t.Cleanup(func() { _ = serverConn.CloseWithError(0, "test cleanup") })

	stream, err := atkConn.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("adversary open stream: %v", err)
	}
	// 10 bytes < challengeNonceSize (32): enough to open the stream and start
	// the nonce, not enough to satisfy io.ReadFull(stream, nonce).
	if _, err := stream.Write(make([]byte, 10)); err != nil {
		t.Fatalf("adversary write partial nonce: %v", err)
	}
	// Deliberately stay silent: no more bytes, no close. The H4 stream deadline
	// must break the server's blocking Read.

	// Run runChallengeInbound on the accepted conn. It must return with an
	// error wrapping os.ErrDeadlineExceeded within the deadline + margin.
	errCh := make(chan error, 1)
	go func() {
		// Stall happens at io.ReadFull(stream, nonce), before the transcript
		// is ever built — these values never reach that path, so any
		// placeholder satisfies the signature.
		errCh <- runChallengeInbound(context.Background(), serverConn, self, "", "server", "", "", 's', nil)
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("runChallengeInbound error = %v, want wrapping os.ErrDeadlineExceeded", err)
		}
		// Confirm it failed at the blocked Read (not somewhere else) — the
		// exact place H4's SetDeadline is placed.
		if !strings.Contains(err.Error(), "read nonce") {
			t.Fatalf("runChallengeInbound error %q does not reference the nonce read", err.Error())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runChallengeInbound did not return within 2s — the H4 stream deadline did not tear the blocking Read down (this test FAILS on baseline without SetDeadline)")
	}
}

// TestPendingHandshakeLimitRejectsExcess is H5's NEG test: a connection over
// maxPendingHandshakes must be rejected AT ACCEPT, before handleAcceptedConn
// spends a goroutine or a challenge round trip on it.
//
// Both knobs are shrunk. handshakeTimeout is deliberately LONG (5s) here, which
// is what makes the assertion meaningful: if the cap did not fire at accept
// time, the over-cap conn would only be closed by its own challenge deadline,
// so a 1s assertion proves immediate rejection rather than eventual one.
//
// The first two conns must still be open at that moment: the cap rejects the
// excess connection, it does not evict handshakes that already hold a slot.
func TestPendingHandshakeLimitRejectsExcess(t *testing.T) {
	origCap, origTimeout := maxPendingHandshakes, handshakeTimeout
	maxPendingHandshakes = 2
	handshakeTimeout = 5 * time.Second
	t.Cleanup(func() {
		maxPendingHandshakes = origCap
		handshakeTimeout = origTimeout
	})

	// A real listening Transport, so the accept loop (where the claim lives)
	// and handleAcceptedConn (where the release lives) both actually run.
	p := newHandshakeTestPair(t)

	// Three silent adversaries: each completes TLS and goes silent, so the
	// first two keep their slots claimed for the whole 5s deadline. The third
	// arrives while the pool is already full — that is the case the cap must
	// catch at accept.
	conn1, _ := dialRawAdversary(t, p.target)
	conn2, _ := dialRawAdversary(t, p.target)
	conn3, _ := dialRawAdversary(t, p.target)

	// The over-cap conn must be closed within 1s — far before any of the three
	// could reach the 5s challenge deadline. On baseline (no cap) this select
	// times out, so the test fails without H5.
	select {
	case <-conn3.Context().Done():
		// Closed by the cap, as expected.
	case <-time.After(1 * time.Second):
		t.Fatal("over-cap adversary conn was not closed within 1s of accept: the pending-handshake cap did not fire at accept time")
	}

	// The two handshakes that hold the slots must still be open. Without this
	// assertion the test would pass even if the cap closed connections for the
	// wrong reason — e.g. if every conn were rejected because the pool was
	// checked before the claim.
	select {
	case <-conn1.Context().Done():
		t.Fatal("first pending adversary was closed while holding its slot; the cap must reject only connections over maxPendingHandshakes")
	default:
	}
	select {
	case <-conn2.Context().Done():
		t.Fatal("second pending adversary was closed while holding its slot; the cap must reject only connections over maxPendingHandshakes")
	default:
	}
}

// TestPendingHandshakeSlotReleasedAfterSuccess verifies the release half of the
// H5 contract: the slot is released as soon as runMutualChallenge returns, not
// when handleAcceptedConn returns.
//
// With the pool sized to a single slot, three SEQUENTIAL successful handshakes
// must all complete. If the release were deferred to the end of
// handleAcceptedConn, the first conn would hold the only slot for the whole
// life of its dispatch loop, and the second dial would be rejected at accept —
// so this test fails on the "defer at the top of the function" reading, which
// is exactly the reading the H5 brief rules out.
//
// The dials are deliberately sequential: one slot cannot serve three concurrent
// handshakes, so all three can only pass if each handshake releases its slot
// before the next connection is accepted.
func TestPendingHandshakeSlotReleasedAfterSuccess(t *testing.T) {
	origCap := maxPendingHandshakes
	maxPendingHandshakes = 1
	t.Cleanup(func() { maxPendingHandshakes = origCap })

	p := newHandshakeTestPair(t)

	for i := 1; i <= 3; i++ {
		require.NoErrorf(t, p.dial(t), "sequential handshake %d failed — the single slot was not released after runMutualChallenge", i)
	}
}

// TestReflectionAttackRejected is P4's NEG test for Decision S1 of Flow 004:
// the cross-session reflection attack the v2 transcript (Task P3) is meant to
// close.
//
// Attack shape (see the Flow 004 TASKS.md P4 entry for the full writeup): the
// adversary M opens TWO independent connections to the honest server A —
// conn1 and conn2 — using two different (but both real) Ed25519 identities,
// so the test only needs to prove A never pins conn1's adversary fingerprint.
//
//  1. On conn1, A's runChallengeOutbound half opens a stream and sends its
//     challenge nonce (nonce_A1) to M, expecting back M's
//     signature+pairing-tag over transcript1 = challengeTranscript(roleClient,
//     advFP1, serverFP, nonce_A1, exporter_conn1).
//  2. M relays nonce_A1 to A over conn2, pretending to challenge A there. A's
//     runChallengeInbound half on conn2 honestly signs and tags
//     transcript2 = challengeTranscript(roleServer, serverFP, advFP2,
//     nonce_A1, exporter_conn2) — same nonce, but a DIFFERENT transcript: the
//     role byte is flipped (A is the prover on conn2, M was the prover on
//     conn1) and the TLS exporter is conn2's, not conn1's.
//  3. M then answers A's conn1 challenge with ITS OWN real signature over
//     transcript1 (trivial — M signs with its own key, which always passes
//     VerifyChallenge) spliced with the pairing tag stolen from conn2.
//
// Before P3 (raw-nonce tag/signature, no role/fp/exporter binding) this
// passed: the stolen tag was HMAC(secret, nonce_A1) regardless of which
// connection asked for it. After P3, the stolen tag is
// pairingTagV2(secret, transcript2) — bound to a transcript that differs
// from transcript1 in both the role byte and the exporter — so it fails the
// pairingTagV2(secret, transcript1) check runChallengeOutbound performs on
// conn1, and A must reject the connection without pinning M.
func TestReflectionAttackRejected(t *testing.T) {
	// Shrink the deadline so a failed attack doesn't make the test hang on
	// the honest side's feed-stream read (see below); same pattern as
	// TestHandshakePartialNonceStallRejected.
	orig := handshakeTimeout
	handshakeTimeout = 2 * time.Second
	t.Cleanup(func() { handshakeTimeout = orig })

	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}
	capture, cb := newCapturingSecurityCallbacks()
	serverTr.WithSecurityCallbacks(cb)

	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		if err := <-listenErrCh; err != nil {
			t.Errorf("server Listen returned error on cancel: %v", err)
		}
	})

	var addr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			if udp, ok := ln.Addr().(*net.UDPAddr); ok {
				addr = udp.String()
				break
			}
			t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server listener did not bind within 2s")
	}

	// conn1: the connection A's outbound half challenges and whose fingerprint
	// must never get pinned. conn2: the connection M abuses to get A to sign
	// something over the relayed nonce. Two distinct adversary identities —
	// the attack does not depend on M reusing one key across connections.
	conn1, atk1 := dialRawAdversary(t, addr)
	conn2, _ := dialRawAdversary(t, addr)
	advFP1 := atk1.Identity().Fingerprint()

	// Step 1: receive A's outbound challenge nonce on conn1. A's
	// runChallengeOutbound opens a stream and writes the 32-byte nonce first.
	srvStream1, err := conn1.AcceptStream(context.Background())
	if err != nil {
		t.Fatalf("adversary accept server's challenge stream on conn1: %v", err)
	}
	nonceA1 := make([]byte, challengeNonceSize)
	if _, err := io.ReadFull(srvStream1, nonceA1); err != nil {
		t.Fatalf("adversary read nonce_A1 on conn1: %v", err)
	}

	// Step 2: relay nonce_A1 to A via conn2, pretending to challenge A there.
	// A's runChallengeInbound half on conn2 accepts the stream, reads the
	// nonce, and replies with sig_A2||tag_A2 computed over transcript2 — A's
	// OWN transcript for conn2, not transcript1.
	relayStream, err := conn2.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("adversary open relay stream on conn2: %v", err)
	}
	if _, err := writeAll(relayStream, nonceA1); err != nil {
		t.Fatalf("adversary relay nonce_A1 on conn2: %v", err)
	}
	stolenResp := make([]byte, challengeSignatureSize+challengeHMACSize)
	if _, err := io.ReadFull(relayStream, stolenResp); err != nil {
		t.Fatalf("adversary read stolen sig+tag from conn2: %v", err)
	}
	stolenTag := stolenResp[challengeSignatureSize:]

	// Step 3: answer A's conn1 challenge with M's OWN real signature over the
	// RAW nonce — this is the historically accurate attack shape (pre-P3, the
	// server verified Sign(nonce) with no transcript at all, so this is
	// exactly what the original exploit needed: M signs with its own key,
	// which trivially produces a valid Ed25519 signature over any bytes,
	// including nonceA1 itself) — spliced with the tag stolen from conn2.
	//
	// On the CURRENT (post-P3) server this signature is verified against
	// transcript1, not nonceA1, so VerifyChallenge fails here regardless of
	// the tag — an even earlier rejection than the tag-binding property this
	// test is really about. That is fine and expected: the assertions below
	// only require A to not pin M, however early the rejection happens. What
	// matters is that this SAME construction, run against the pre-P3 code
	// (pin this to commit 00d69b8, checked once by the coordinator — see
	// Flow 004 TASKS.md push point 3), passes A's signature check (sig_M1
	// verifies against the raw nonceA1 under pre-P3's Sign(nonce) scheme)
	// and then the pre-P3 tag check ALSO passes, because the stolen tag was
	// HMAC(secret, nonceA1) with no session/role binding — identical
	// regardless of which connection computed it. That combination is what
	// proves P3 fixes a real, not hypothetical, regression.
	sigM1, err := atk1.Identity().SignChallenge(nonceA1)
	if err != nil {
		t.Fatalf("adversary sign nonceA1: %v", err)
	}

	forged := make([]byte, 0, challengeSignatureSize+challengeHMACSize)
	forged = append(forged, sigM1...)
	forged = append(forged, stolenTag...)
	if _, err := writeAll(srvStream1, forged); err != nil {
		t.Fatalf("adversary write forged response on conn1: %v", err)
	}

	// Step 4: feed A's inbound half on conn1 so runMutualChallenge there does
	// not stall waiting for A's OTHER goroutine (A also expects M to open a
	// challenge stream of its own on conn1). The content of this feed is
	// irrelevant to the attack — it only needs to complete.
	feedStream, err := conn1.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("adversary open feed stream on conn1: %v", err)
	}
	feedNonce := make([]byte, challengeNonceSize)
	if _, err := io.ReadFull(rand.Reader, feedNonce); err != nil {
		t.Fatalf("adversary generate feed nonce: %v", err)
	}
	if _, err := writeAll(feedStream, feedNonce); err != nil {
		t.Fatalf("adversary write feed nonce on conn1: %v", err)
	}
	feedResp := make([]byte, challengeSignatureSize+challengeHMACSize)
	_, _ = io.ReadFull(feedStream, feedResp) // best-effort; A's reply content is not needed.

	// The reflection attack must not result in A pinning the adversary's
	// conn1 fingerprint, and A must have recorded a challenge failure.
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) && !serverTr.KnownNodes().Check(advFP1) {
		time.Sleep(5 * time.Millisecond)
	}
	if serverTr.KnownNodes().Check(advFP1) {
		t.Fatal("reflection attack must not result in A pinning the adversary's fingerprint")
	}
	capture.waitForReason(t, SecurityEventChallengeFailure, 2*time.Second)
}

// TestRelayAttackViaThirdNodeRejected is P5's NEG test for Decision S1 of
// Flow 004: a transparent man-in-the-middle M sits between two HONEST peers
// A and B who share the same pairing secret, with two real connections —
// connAM (M dials A) and connMB (M dials B) — but no direct A-B link.
//
// Analysis (Flow 004 TASKS.md P5): a literal signature-substitution variant
// of this attack — forwarding B's signature to A as if it were M's own — is
// structurally impossible regardless of P3, because A always verifies a
// signature against the public key M ACTUALLY presented on connAM; Ed25519
// cannot verify B's signature against M's key. The surface that WAS
// exploitable pre-P3 is the pairing TAG: it was bound only to the raw
// nonce, not to which TLS session produced it, so a nonce relayed from one
// honest peer's challenge to the other honest peer could come back with a
// tag that was also valid on the original connection.
//
// This test realizes that tag-relay attack in the direction where M tries
// to get B to pin it: M relays the nonce from B's own outbound challenge
// (read on connMB) over to A's inbound half (fed on connAM), lets A
// honestly sign+tag it, and splices A's stolen tag onto M's own
// (self-signed, always-valid) response to B's challenge. Before P3 this
// worked — the tag depended only on the nonce, identical on both
// connections. After P3, A's tag is pairingTagV2(secret, transcript_A),
// where transcript_A embeds connAM's own TLS exporter value —
// cryptographically distinct from connMB's exporter — so the stolen tag can
// never equal pairingTagV2(secret, transcript_B) that B's check requires.
func TestRelayAttackViaThirdNodeRejected(t *testing.T) {
	orig := handshakeTimeout
	handshakeTimeout = 2 * time.Second
	t.Cleanup(func() { handshakeTimeout = orig })

	aDir, bDir := t.TempDir(), t.TempDir()
	aCfg, bCfg := validConfig(t, aDir), validConfig(t, bDir)
	aCfg.Listen, bCfg.Listen = "127.0.0.1:0", "127.0.0.1:0"
	aTr, err := New(aCfg)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	bTr, err := New(bCfg)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	_, cbA := newCapturingSecurityCallbacks()
	aTr.WithSecurityCallbacks(cbA)
	captureB, cbB := newCapturingSecurityCallbacks()
	bTr.WithSecurityCallbacks(cbB)

	startListener := func(tr *Transport) string {
		listenCtx, cancelListen := context.WithCancel(context.Background())
		listenErrCh := make(chan error, 1)
		go func() {
			listenErrCh <- tr.Listen(listenCtx)
		}()
		t.Cleanup(func() {
			cancelListen()
			if err := <-listenErrCh; err != nil {
				t.Errorf("Listen returned error on cancel: %v", err)
			}
		})
		var addr string
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			tr.listenerMu.Lock()
			ln := tr.listener
			tr.listenerMu.Unlock()
			if ln != nil {
				if udp, ok := ln.Addr().(*net.UDPAddr); ok {
					addr = udp.String()
					break
				}
				t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
			}
			time.Sleep(5 * time.Millisecond)
		}
		if addr == "" {
			t.Fatal("listener did not bind within 2s")
		}
		return addr
	}
	addrA := startListener(aTr)
	addrB := startListener(bTr)

	// M dials both A and B with two independent real adversary identities —
	// the attack does not depend on M reusing one key across connections.
	connAM, atkOnAM := dialRawAdversary(t, addrA)
	connMB, atkOnMB := dialRawAdversary(t, addrB)
	advFPOnAM := atkOnAM.Identity().Fingerprint()
	advFPOnMB := atkOnMB.Identity().Fingerprint()

	// Step 1: accept B's outbound challenge on connMB — B opens a stream and
	// writes nonce_B first.
	bStream, err := connMB.AcceptStream(context.Background())
	if err != nil {
		t.Fatalf("adversary accept B's challenge stream on connMB: %v", err)
	}
	nonceB := make([]byte, challengeNonceSize)
	if _, err := io.ReadFull(bStream, nonceB); err != nil {
		t.Fatalf("adversary read nonce_B on connMB: %v", err)
	}

	// Step 2: relay nonce_B to A via connAM, feeding A's inbound half — A
	// accepts the stream M opens and treats nonce_B as the nonce to sign.
	relayStream, err := connAM.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("adversary open relay stream on connAM: %v", err)
	}
	if _, err := writeAll(relayStream, nonceB); err != nil {
		t.Fatalf("adversary relay nonce_B on connAM: %v", err)
	}
	stolenResp := make([]byte, challengeSignatureSize+challengeHMACSize)
	if _, err := io.ReadFull(relayStream, stolenResp); err != nil {
		t.Fatalf("adversary read stolen sig+tag from connAM: %v", err)
	}
	stolenTagA := stolenResp[challengeSignatureSize:]

	// Step 3: answer B's original challenge on connMB with M's OWN real
	// signature over the RAW nonce_B — the historically accurate attack
	// shape (pre-P3, the server verified Sign(nonce) with no transcript at
	// all; M's own key trivially produces a valid signature over any bytes,
	// including nonce_B itself) — spliced with the tag stolen from A.
	//
	// On the CURRENT (post-P3) server this fails VerifyChallenge against
	// transcript_B (not nonce_B), rejecting even earlier than the
	// tag-binding property this test is really about — fine, the assertions
	// below only require neither side to pin M. What matters is that this
	// SAME construction, run against the pre-P3 code (commit 00d69b8,
	// checked once by the coordinator per Flow 004 TASKS.md push point 3),
	// passes B's signature check AND the pre-P3 tag check (HMAC(secret,
	// nonce_B) with no session/role binding, identical on both connections)
	// — proving P3 fixes a real regression, not a hypothetical one.
	sigMForB, err := atkOnMB.Identity().SignChallenge(nonceB)
	if err != nil {
		t.Fatalf("adversary sign nonceB: %v", err)
	}

	forged := make([]byte, 0, challengeSignatureSize+challengeHMACSize)
	forged = append(forged, sigMForB...)
	forged = append(forged, stolenTagA...)
	if _, err := writeAll(bStream, forged); err != nil {
		t.Fatalf("adversary write forged response on connMB: %v", err)
	}

	// Step 4: feed the two remaining honest halves so neither handshake
	// stalls for the full handshakeTimeout waiting on M — content is
	// irrelevant to the attack, only completion matters.
	//
	// 4a: A's outbound half on connAM — a stream separate from the one used
	// to relay nonce_B in Step 2 (A independently challenges M too).
	aOutboundStream, err := connAM.AcceptStream(context.Background())
	if err != nil {
		t.Fatalf("adversary accept A's own challenge stream on connAM: %v", err)
	}
	nonceA2 := make([]byte, challengeNonceSize)
	if _, err := io.ReadFull(aOutboundStream, nonceA2); err != nil {
		t.Fatalf("adversary read A's own nonce on connAM: %v", err)
	}
	junkResp := make([]byte, challengeSignatureSize+challengeHMACSize)
	_, _ = writeAll(aOutboundStream, junkResp) // content irrelevant; this half's outcome does not matter to the attack.

	// 4b: B's inbound half on connMB — separate stream from the one used in
	// Steps 1/3.
	feedStream, err := connMB.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("adversary open feed stream on connMB: %v", err)
	}
	feedNonce := make([]byte, challengeNonceSize)
	if _, err := io.ReadFull(rand.Reader, feedNonce); err != nil {
		t.Fatalf("adversary generate feed nonce: %v", err)
	}
	if _, err := writeAll(feedStream, feedNonce); err != nil {
		t.Fatalf("adversary write feed nonce on connMB: %v", err)
	}
	feedResp := make([]byte, challengeSignatureSize+challengeHMACSize)
	_, _ = io.ReadFull(feedStream, feedResp) // best-effort; B's reply content is not needed.

	// B must not pin M: the forged response's tag doesn't match what B's
	// own transcript (bound to connMB's exporter) requires. A must not pin
	// M either (A's own half was fed junk regardless of the attack).
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) && !bTr.KnownNodes().Check(advFPOnMB) {
		time.Sleep(5 * time.Millisecond)
	}
	if bTr.KnownNodes().Check(advFPOnMB) {
		t.Fatal("relay-via-third-node attack must not result in B pinning the adversary")
	}
	if aTr.KnownNodes().Check(advFPOnAM) {
		t.Fatal("relay-via-third-node attack must not result in A pinning the adversary")
	}
	captureB.waitForReason(t, SecurityEventChallengeFailure, 2*time.Second)
}

// TestChallengeResponseIsNotRawNonceSignature is P6's NEG test for Decision
// S1 of Flow 004: closing the signature-oracle gap. Before P3, a honest
// node signed whatever 32 bytes a peer sent as its "nonce" — Sign(nonce),
// with no binding — turning the node into a signing oracle: an adversary
// could send ANY chosen 32 bytes m (e.g. a hash of a message it wants to
// pass off as signed by the honest node OUTSIDE this protocol's context)
// and get back a valid Ed25519 signature over m itself.
//
// After P3, the honest node signs the TRANSCRIPT T = challengeTranscript(...),
// not the raw bytes m directly — m is only ONE field of T, wrapped in a
// domain prefix, a role byte, and length-prefixed fingerprints. This test
// proves ed25519.Verify(serverPub, m, sig) fails for the signature the
// server returns — the server never signs m on its own.
//
// This test does NOT assert anything about whether the overall handshake
// succeeds or fails, or about Pin/KnownNodes — that is P4/P5's concern. It
// only proves the returned signature is useless as a signature over m by
// itself.
func TestChallengeResponseIsNotRawNonceSignature(t *testing.T) {
	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}

	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		if err := <-listenErrCh; err != nil {
			t.Errorf("server Listen returned error on cancel: %v", err)
		}
	})

	var addr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			if udp, ok := ln.Addr().(*net.UDPAddr); ok {
				addr = udp.String()
				break
			}
			t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server listener did not bind within 2s")
	}

	conn, _ := dialRawAdversary(t, addr)

	// M chooses m — any 32 bytes, e.g. a message M wants the server to
	// appear to have "signed" outside this protocol's context.
	m := []byte("M-chosen-32-byte-message-abcdef!")
	if len(m) != challengeNonceSize {
		t.Fatalf("test fixture m is %d bytes, want %d", len(m), challengeNonceSize)
	}

	// M opens a stream playing the "challenger" role — exactly what a real
	// runChallengeOutbound caller would do — writes m as if it were a
	// genuine nonce, and reads back signature+tag.
	stream, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatalf("adversary open stream: %v", err)
	}
	if _, err := writeAll(stream, m); err != nil {
		t.Fatalf("adversary write chosen message m: %v", err)
	}

	resp := make([]byte, challengeSignatureSize+challengeHMACSize)
	if _, err := io.ReadFull(stream, resp); err != nil {
		t.Fatalf("server must still respond — it has no way to know m is not a real nonce: %v", err)
	}
	sig := resp[:challengeSignatureSize]

	serverPub := serverTr.Identity().PublicKey()
	if ed25519.Verify(serverPub, m, sig) {
		t.Fatal("the server's response must NOT be a valid signature over the raw chosen bytes m — it signs the v2 transcript, not m directly")
	}
}

// TestStrictAllowlistRejectsUnlistedFingerprintWithValidSecret is the AL3 NEG
// test for Decision S9 of Flow 004: a dialing peer that knows the correct
// PairingSecret but whose fingerprint is absent from the server's
// StrictPeerAllowlist must still be hard-rejected — identity-only admission,
// independent of pairing-secret knowledge (see runMutualChallenge's AL3 gate
// comment in quic.go).
//
// Unlike the P4-P6 adversary tests above, this is not an adversary driving
// the wire protocol by hand — the client is an entirely honest *Transport
// running the real Dial path. The gate fires on the accept side before
// either half of the challenge runs, so the honest client's own
// runMutualChallenge("client", ...) observes the connection closing out from
// under it and Dial returns an error — the same "hard-reject surfaces here"
// behavior documented on Dial's call to runMutualChallenge.
func TestStrictAllowlistRejectsUnlistedFingerprintWithValidSecret(t *testing.T) {
	serverDir := t.TempDir()
	clientDir := t.TempDir()

	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverCfg.StrictPeerAllowlist = true
	// Peers intentionally does NOT include clientTr's fingerprint — this is
	// the "unlisted" case under test. An empty-but-strict allowlist rejects
	// every fingerprint.
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	capture, cbs := newCapturingSecurityCallbacks()
	serverTr.WithSecurityCallbacks(cbs)

	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		<-listenErrCh
	})

	deadline := time.Now().Add(2 * time.Second)
	var addr string
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			if udp, ok := ln.Addr().(*net.UDPAddr); ok {
				addr = udp.String()
				break
			}
			t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server listener did not bind within 2s")
	}

	dialCtx, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial()
	conn, err := clientTr.Dial(dialCtx, PeerConfig{Host: addr})
	if err == nil {
		_ = conn.CloseWithError(0, "test cleanup")
		t.Fatal("Dial to a server with StrictPeerAllowlist=true and an unlisted fingerprint must fail, got nil error")
	}

	capture.waitForReason(t, SecurityEventNotInAllowlist, 2*time.Second)
}

// TestStrictAllowlistAcceptsListedFingerprint is AL3's happy-path companion:
// the same StrictPeerAllowlist=true server, but with the dialing client's
// fingerprint present in Peers — the gate must let it through, and the
// handshake completes normally.
func TestStrictAllowlistAcceptsListedFingerprint(t *testing.T) {
	serverDir := t.TempDir()
	clientDir := t.TempDir()

	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}
	clientFP := clientTr.Identity().Fingerprint()

	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverCfg.StrictPeerAllowlist = true
	serverCfg.Peers = []PeerConfig{{Host: "127.0.0.1:0", Fingerprint: clientFP}}
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}

	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		<-listenErrCh
	})

	deadline := time.Now().Add(2 * time.Second)
	var addr string
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			if udp, ok := ln.Addr().(*net.UDPAddr); ok {
				addr = udp.String()
				break
			}
			t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server listener did not bind within 2s")
	}

	dialCtx, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial()
	conn, err := clientTr.Dial(dialCtx, PeerConfig{Host: addr})
	if err != nil {
		t.Fatalf("Dial to a server with StrictPeerAllowlist=true but a LISTED fingerprint must succeed: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test cleanup") })
}

// TestNonStrictAcceptsUnlistedWithValidSecret is AL3's regression control:
// with StrictPeerAllowlist left at its default (false), an unlisted
// fingerprint that knows the correct PairingSecret must still be accepted —
// Decision S9 only tightens behavior when the operator opts in. Without this
// test, a bug that accidentally defaulted the gate to "on" would only be
// caught by the two tests above looking "suspiciously both green" rather than
// by an explicit assertion that the pre-S9 behavior survives untouched.
func TestNonStrictAcceptsUnlistedWithValidSecret(t *testing.T) {
	serverDir := t.TempDir()
	clientDir := t.TempDir()

	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	// StrictPeerAllowlist left at its zero value (false) and Peers empty —
	// this is the pre-S9 default behavior under test.
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}

	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		<-listenErrCh
	})

	deadline := time.Now().Add(2 * time.Second)
	var addr string
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			if udp, ok := ln.Addr().(*net.UDPAddr); ok {
				addr = udp.String()
				break
			}
			t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("server listener did not bind within 2s")
	}

	dialCtx, cancelDial := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDial()
	conn, err := clientTr.Dial(dialCtx, PeerConfig{Host: addr})
	if err != nil {
		t.Fatalf("Dial to a non-strict server with an unlisted fingerprint must succeed: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test cleanup") })
}
