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
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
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
