// Package transport (shutdown_test.go): Run / Dial shutdown-contract tests.
// These prove that a stalled peer (completes TLS, never answers the
// signed challenge) cannot keep a goroutine — and therefore Run — alive past
// ctx cancellation, and that a Dial'd conn stays usable after its own ctx is
// cancelled.

package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// waitFor polls cond until it returns true or the timeout elapses.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

// stackDump returns a full goroutine stack dump (all=true).
func stackDump() []byte {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return buf[:n]
}

// stalledRawClient completes TLS against serverTr and reads the server's
// challenge nonce (proving handleAcceptedConn is running and blocked waiting
// for our response), then stays silent forever. The returned clientConn must
// be kept open for the duration of the test — closing it would unblock the
// server's read without exercising the fix under test.
func stalledRawClient(t *testing.T, ctx context.Context, serverTr, clientTr *Transport) *quic.Conn {
	t.Helper()
	host := serverTr.listener.Addr().String()
	clientConn, err := quic.DialAddr(ctx, host, clientTr.buildTLSConfig(host), clientTr.buildQUICConfig())
	if err != nil {
		t.Fatalf("stalledRawClient quic.DialAddr: %v", err)
	}
	if st := clientConn.ConnectionState(); !st.TLS.HandshakeComplete {
		t.Fatal("stalledRawClient: client did not complete TLS")
	}
	// The server's handleAcceptedConn -> runMutualChallenge ->
	// runChallengeOutbound opens a bidirectional stream and writes a
	// 32-byte nonce. Reading it proves the handler is running and
	// blocked on our reply. (quic-go v0.66 exposes bidirectional
	// streams as quic.Stream via OpenStreamSync/AcceptStream.)
	stream, err := clientConn.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("stalledRawClient AcceptStream: %v", err)
	}
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(stream, nonce); err != nil || len(nonce) != 32 {
		t.Fatalf("stalledRawClient: did not read the server's challenge nonce: %v (n=%d)", err, len(nonce))
	}
	// Stay silent: never write the signature + pairing tag. The server's
	// io.ReadFull blocks forever, kept alive by QUIC keepalive.
	return clientConn
}

// a) Run must return within 5s of cancel when a stalled server conn is
// accepted, and no handleAcceptedConn goroutine may remain after return.
func TestRunShutdownOnStalledServerConn(t *testing.T) {
	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverCfg.Peers = nil // isolate the accept-loop path (no peer.run goroutines)
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { _ = serverTr.Run(ctx); close(runDone) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(10 * time.Second):
		}
	})

	if !waitFor(t, 2*time.Second, func() bool {
		serverTr.listenerMu.Lock()
		defer serverTr.listenerMu.Unlock()
		return serverTr.listener != nil
	}) {
		t.Fatal("server listener did not come up")
	}

	clientDir := t.TempDir()
	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New(client): %v", err)
	}
	clientConn := stalledRawClient(t, ctx, serverTr, clientTr)
	t.Cleanup(func() {
		_ = clientConn.CloseWithError(0, "test cleanup")
	})

	start := time.Now()
	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatalf("Run did not return within 5s of cancel (stalled conn kept alive: %s)", time.Since(start))
	}

	if dump := stackDump(); bytes.Contains(dump, []byte("handleAcceptedConn")) {
		t.Fatal("stack dump still contains handleAcceptedConn after Run returned")
	}
}

// b) Dial with a ctx that gets cancelled must return within 5s when the server
// accepts QUIC but never answers the challenge.
func TestDialShutdownOnStalledServer(t *testing.T) {
	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}
	tlsConf := serverTr.buildTLSConfig("")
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

	// Accept one conn and hold it open without answering the challenge.
	accepted := make(chan struct{})
	go func() {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		close(accepted)
		_ = conn // hold open, never run the challenge
	}()

	clientDir := t.TempDir()
	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New(client): %v", err)
	}
	host := listener.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_, _ = clientTr.Dial(ctx, PeerConfig{Host: host})
		close(done)
	}()

	if !waitFor(t, 2*time.Second, func() bool {
		select {
		case <-accepted:
			return true
		default:
			return false
		}
	}) {
		cancel()
		_ = listener.Close()
		t.Fatal("server did not accept the QUIC connection (Dial would fail at DialAddr, not hang in the challenge)")
	}

	start := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("Dial did not return within 5s of cancel (stalled server kept conn alive: %s)", time.Since(start))
	}

	cancel()
	_ = listener.Close()
}

// c) A successful Dial followed by cancelling that Dial ctx must leave the
// conn usable (the conn returned by Dial must NOT be closed by a later ctx
// cancel — stop() runs on return).
func TestDialConnUsableAfterCtxCancel(t *testing.T) {
	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}
	tlsConf := serverTr.buildTLSConfig("")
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

	sctx, scancel := context.WithCancel(context.Background())
	type res struct {
		conn *quic.Conn
		err  error
	}
	sch := make(chan res, 1)
	go func() {
		conn, err := listener.Accept(sctx)
		if err != nil {
			sch <- res{nil, err}
			return
		}
		if _, err := serverTr.runMutualChallenge(sctx, conn, "server", ""); err != nil {
			sch <- res{nil, err}
			return
		}
		sch <- res{conn, nil}
	}()

	clientDir := t.TempDir()
	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New(client): %v", err)
	}
	host := listener.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	clientConn, err := clientTr.Dial(ctx, PeerConfig{Host: host})
	if err != nil {
		cancel()
		scancel()
		_ = listener.Close()
		t.Fatalf("Dial: %v", err)
	}

	// Server must complete the mutual challenge within 5s of a successful Dial.
	select {
	case r := <-sch:
		if r.err != nil {
			cancel()
			scancel()
			_ = listener.Close()
			t.Fatalf("server accept/challenge: %v", r.err)
		}
	case <-time.After(5 * time.Second):
		cancel()
		scancel()
		_ = listener.Close()
		t.Fatalf("server did not finish mutual challenge within 5s")
	}

	// Cancel the SAME ctx that Dial used. With change 1, stop() has already
	// run on Dial's return, so the AfterFunc will NOT fire and the conn
	// stays usable.
	cancel()

	if err := clientConn.Context().Err(); err != nil {
		t.Fatalf("conn.Context().Err() = %v after Dial ctx cancel; conn must stay usable", err)
	}

	// Sanity: the conn is still usable — open a bidirectional stream on it.
	if _, err := clientConn.OpenStreamSync(context.Background()); err != nil {
		t.Fatalf("OpenStreamSync on post-cancel conn: %v", err)
	}

	scancel()
	_ = clientConn.CloseWithError(0, "test cleanup")
	_ = listener.Close()
}

// d) Run with a configured, unreachable peer must return within 5s after cancel,
// and no (*Peer).run or heartbeatLoop goroutine may remain after return.
func TestRunShutdownWithUnreachablePeer(t *testing.T) {
	// Reserve a port that nothing will listen on (unreachable target).
	pconn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("net.ListenUDP: %v", err)
	}
	unreachable := pconn.LocalAddr().String()
	if err := pconn.Close(); err != nil {
		t.Fatalf("close reserved port: %v", err)
	}

	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverCfg.Peers = []PeerConfig{{Host: unreachable}}
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { _ = serverTr.Run(ctx); close(runDone) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(10 * time.Second):
		}
	})

	if !waitFor(t, 2*time.Second, func() bool {
		serverTr.rosterMu.RLock()
		defer serverTr.rosterMu.RUnlock()
		return serverTr.roster != nil
	}) {
		t.Fatal("roster was not populated by Run")
	}

	// Let peer.run start its first dial, then cancel.
	time.Sleep(200 * time.Millisecond)

	start := time.Now()
	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s of cancel with an unreachable peer")
	}
	t.Logf("Run returned %s after cancel", time.Since(start))

	dump := stackDump()
	if bytes.Contains(dump, []byte("(*Peer).run")) {
		t.Fatal("stack dump still contains (*Peer).run after Run returned")
	}
	if bytes.Contains(dump, []byte("heartbeatLoop")) {
		t.Fatal("stack dump still contains heartbeatLoop after Run returned")
	}
}

// e) The stalled shutdown (ctx cancel) must fire NO security event.
func TestStalledShutdownFiresNoSecurityEvent(t *testing.T) {
	var mu sync.Mutex
	var events []SecurityEventReason

	serverDir := t.TempDir()
	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverCfg.Peers = nil
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}
	serverTr.WithSecurityCallbacks(&SecurityCallbacks{
		OnSecurityEvent: func(sourceAddr string, reason SecurityEventReason) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, reason)
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { _ = serverTr.Run(ctx); close(runDone) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(10 * time.Second):
		}
	})

	if !waitFor(t, 2*time.Second, func() bool {
		serverTr.listenerMu.Lock()
		defer serverTr.listenerMu.Unlock()
		return serverTr.listener != nil
	}) {
		t.Fatal("server listener did not come up")
	}

	clientDir := t.TempDir()
	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New(client): %v", err)
	}
	clientConn := stalledRawClient(t, ctx, serverTr, clientTr)
	t.Cleanup(func() {
		_ = clientConn.CloseWithError(0, "test cleanup")
	})

	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s of cancel")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 0 {
		t.Fatalf("stalled shutdown fired %d security event(s): %v", len(events), events)
	}
}
