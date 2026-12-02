// Package transport (peer_test.go): tests for the R1/R2/R3
// peer-lifecycle primitives.
//
// The R1 tests are:
//
//   - TestRosterFromConfigPreservesEntries
//     — happy path: N PeerConfig entries → N *Peer with
//     matching Host / Fingerprint fields.
//   - TestRosterFromConfigEmptyFingerprintPreserved
//     — D24 §5: empty cfg.Fingerprint is the TOFU-on-first-
//     contact path; RosterFromConfig MUST NOT default it
//     to a placeholder.
//   - TestRosterFromConfigEmptyInput
//     — edge: nil / len-0 input → empty (non-nil) result.
//   - TestNewPeerBackoffDefaults
//     — R2 spec: NewPeer applies the documented defaults
//     (1s initial, 30s max, 0.2 jitter).
//
// The R2 tests are:
//
//   - TestPeerRunDialFailureTriggersBackoff
//     — fake dialer that always errors; with a short
//     backoff initial the test runs in well under a
//     second and asserts the dialer was called only
//     a handful of times (proving backoff is happening,
//     not tight-looping).
//   - TestPeerRunContextCancelDuringBackoffReturns
//     — start peer.run, wait for at least one dial
//     attempt, cancel ctx, assert peer.run returns
//     within 50ms (proving the backoff sleep is
//     ctx-aware).
//
// The R3 tests are:
//
//   - TestDispatchStreamTelemetryFrameReceived
//     — hermetic unit test: build a telemetry frame,
//     encode it, hand the bytes to DispatchStream as
//     a telemetry stream ID; assert the no-op
//     telemetry handler's capture variant recorded
//     the frame.
//   - TestDispatchStreamControlFrameRoundTrips
//     — hermetic unit test: build a Ping frame, hand
//     the bytes to DispatchStream as a control stream
//     ID; the echo-Pong handler returns a Pong;
//     DispatchStream writes it back; the test reads
//     the response from the writer buffer and asserts
//     Pong.Nonce == Ping.Nonce.
//   - TestDispatchStreamUnknownVersionDrops
//     — protocol.go's DropIfUnknownVersion contract:
//     a frame with the wrong protocol_version is
//     dropped, the handler is not called.
//
// All tests are hermetic: no real QUIC connections,
// no t.TempDir() (no on-disk state), no goroutines that
// survive past t.Cleanup. The dispatch tests use
// bytes.Buffer as the stream I/O surface, which is
// the standard pattern for unit-testing a function
// that reads from an io.Reader and writes to an
// io.Writer.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	pb "github.com/mr-addams/arx-core/pkg/transport/proto"
)

// ========================== R1 tests ==========================

// TestRosterFromConfigPreservesEntries is the R1 happy path:
// N PeerConfig entries produce N *Peer values, each with
// matching Host and Fingerprint fields. The Peer struct
// copies the PeerConfig by value (see RosterFromConfig's
// "Copy the PeerConfig by value" comment), so the assertion
// is a per-field equality, not a pointer-identity check —
// the function MUST produce distinct *Peer values, not
// aliases of the same backing array entry.
func TestRosterFromConfigPreservesEntries(t *testing.T) {
	input := []PeerConfig{
		{Host: "10.0.0.1:7000", Fingerprint: "sha256:aaaa"},
		{Host: "10.0.0.2:7000", Fingerprint: "sha256:bbbb"},
		{Host: "10.0.0.3:7000", Fingerprint: ""}, // TOFU
	}
	roster := RosterFromConfig(input)
	if len(roster) != len(input) {
		t.Fatalf("roster length = %d, want %d", len(roster), len(input))
	}
	for i, p := range roster {
		if p == nil {
			t.Errorf("roster[%d] is nil", i)
			continue
		}
		if p.cfg.Host != input[i].Host {
			t.Errorf("roster[%d].Host = %q, want %q", i, p.cfg.Host, input[i].Host)
		}
		if p.cfg.Fingerprint != input[i].Fingerprint {
			t.Errorf("roster[%d].Fingerprint = %q, want %q", i, p.cfg.Fingerprint, input[i].Fingerprint)
		}
	}
}

// TestRosterFromConfigEmptyFingerprintPreserved pins the
// D24 §5 "TOFU on first contact" behaviour at the
// RosterFromConfig layer: an empty PeerConfig.Fingerprint
// MUST survive RosterFromConfig as an empty
// Peer.Fingerprint. A naive "default to placeholder" would
// silently enable the cross-check on first contact, which
// would change D24's first-contact pin semantics.
//
// The test is the smallest possible assertion: one entry
// with empty fingerprint, one assertion on the output.
// Minimal because the property is binary — a regression
// here would be one misplaced `if cfg.Fingerprint == ""`
// branch.
func TestRosterFromConfigEmptyFingerprintPreserved(t *testing.T) {
	input := []PeerConfig{
		{Host: "10.0.0.1:7000", Fingerprint: ""},
	}
	roster := RosterFromConfig(input)
	if len(roster) != 1 {
		t.Fatalf("roster length = %d, want 1", len(roster))
	}
	if roster[0].cfg.Fingerprint != "" {
		t.Errorf("roster[0].Fingerprint = %q, want empty (TOFU on first contact, D24 §5)",
			roster[0].cfg.Fingerprint)
	}
}

// TestRosterFromConfigEmptyInput is the edge case: nil
// or len-0 input. The expected result is a non-nil empty
// slice. A nil result would force every caller to
// nil-check before iterating; an empty (non-nil) slice
// makes "no peers" a zero-friction state.
func TestRosterFromConfigEmptyInput(t *testing.T) {
	cases := []struct {
		name string
		in   []PeerConfig
	}{
		{"nil", nil},
		{"zero-length", []PeerConfig{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			roster := RosterFromConfig(tc.in)
			if roster == nil {
				t.Errorf("RosterFromConfig(%v) returned nil; want empty (non-nil) slice", tc.in)
			}
			if len(roster) != 0 {
				t.Errorf("RosterFromConfig(%v) length = %d, want 0", tc.in, len(roster))
			}
		})
	}
}

// TestNewPeerBackoffDefaults is the R2 backoff-default
// assertion: NewPeer applies the documented defaults
// (initial 1s, max 30s, jitter 0.2). The test reads the
// unexported fields directly because it lives in the
// same package; this is the standard Go test-injection
// pattern for "verify the constructor set the right
// values".
func TestNewPeerBackoffDefaults(t *testing.T) {
	p := NewPeer(PeerConfig{Host: "x", Fingerprint: "y"})
	if p.backoffInitial != 1*time.Second {
		t.Errorf("backoffInitial = %v, want 1s", p.backoffInitial)
	}
	if p.backoffMax != 30*time.Second {
		t.Errorf("backoffMax = %v, want 30s", p.backoffMax)
	}
	if p.backoffJitter != 0.2 {
		t.Errorf("backoffJitter = %v, want 0.2", p.backoffJitter)
	}
	if p.state != peerStateIdle {
		t.Errorf("initial state = %v, want peerStateIdle", p.state)
	}
	if p.dialer != nil {
		t.Errorf("dialer should be nil after NewPeer; got %v", p.dialer)
	}
}

// TestNewPeerSendHalfIdleState is the Flow 004 B2 zero-value contract:
// a freshly constructed Peer has both conn and lanes nil (the "idle,
// nothing to send to" state SendToPeer checks for). The two fields are
// asserted together because B3/B4 always set/clear them as a pair —
// a Peer with one nil and the other non-nil would be an invariant
// violation this test would not catch on its own, so the pair-check is
// deliberate.
func TestNewPeerSendHalfIdleState(t *testing.T) {
	p := NewPeer(PeerConfig{Host: "x", Fingerprint: "y"})

	p.sendMu.Lock()
	conn, lanes := p.conn, p.lanes
	p.sendMu.Unlock()

	if conn != nil {
		t.Errorf("NewPeer(...).conn = %v, want nil", conn)
	}
	if lanes != nil {
		t.Errorf("NewPeer(...).lanes = %v, want nil", lanes)
	}
}

// TestPeerSendHalfFieldsUnderMutex is a direct read/write-under-sendMu
// sanity check: setting lanes under sendMu and reading them back under
// sendMu round-trips correctly. This is the Go test-injection pattern
// the file-level comment documents (peer_test.go is in package
// transport, so unexported field assignment is the standard way to
// set up B3/B4's preconditions without a real QUIC dial).
func TestPeerSendHalfFieldsUnderMutex(t *testing.T) {
	p := NewPeer(PeerConfig{Host: "x"})
	ch := make(chan sendJob, sendBufferSize)

	p.sendMu.Lock()
	p.lanes = map[string]chan sendJob{"q1": ch}
	p.sendMu.Unlock()

	p.sendMu.Lock()
	got := p.lanes["q1"]
	p.sendMu.Unlock()

	if got != ch {
		t.Errorf("lanes[\"q1\"] read back = %v, want the channel set above (%v)", got, ch)
	}
}

// ========================== R2 tests ==========================

// fakeDialer is the test injection point for R2's dialer
// interface. It records every call (for "backoff is
// happening" assertions) and returns scripted responses.
//
// The "dial count" uses atomic.Int64 because peer.run
// may call Dial from a goroutine the test's main thread
// observes (the typical pattern for "wait until N
// attempts have been made" polling loops).
type fakeDialer struct {
	calls atomic.Int64
	// err, when non-nil, is returned by every Dial call.
	// When nil, Dial returns a nil conn — the test that
	// wants a successful dial would set this and assert
	// the conn is ignored / the dispatch loop is not
	// called. v0.1.0 R2 tests only exercise the
	// failure path; the success path is R3's test
	// surface.
	err error
}

func (f *fakeDialer) Dial(ctx context.Context, peer PeerConfig) (*quic.Conn, error) {
	// The fake dialer never returns a real conn — the
	// R2 test path only exercises the error branch
	// (peer.run on a permanently-down peer). The
	// (*quic.Conn)(nil) return is a typed nil, which
	// peer.run never dereferences because it always
	// short-circuits on the non-nil err. If a future
	// test wants the success branch, it would need a
	// different fake that constructs a *quic.Conn (not
	// possible in pure-Go unit tests — the conn comes
	// from a real handshake). v0.1.0 R2 has no
	// success-branch test; the dispatch-loop test
	// (R3) is the place where a real conn exists.
	f.calls.Add(1)
	return nil, f.err
}

// TestPeerRunDialFailureTriggersBackoff proves that
// peer.run applies backoff on dial failure, instead of
// tight-looping and re-dialling on every iteration.
//
// The test uses a short backoff initial (50ms) to keep
// the runtime under a second. The fake dialer always
// returns an error, so peer.run is in the
// dial-fail-then-backoff path for the entire test
// window. After 200ms we expect 2-3 dial attempts
// (one immediately, one after ~50ms backoff, one after
// ~100ms backoff) — NOT the 1000+ attempts a tight
// loop would produce.
//
// The 2-3 bound is conservative: a jittered 50ms
// backoff with ±20% jitter has a floor of ~40ms and a
// ceiling of ~60ms on the first failure. Two backoffs
// (after the first two failures) would have produced
// ~40-60ms each, so after 200ms we expect at least
// 1 + 2 = 3 attempts and at most ~5. We assert
// "less than 50" as a generous upper bound that proves
// backoff is happening (a tight loop would have
// produced thousands of attempts in 200ms).
func TestPeerRunDialFailureTriggersBackoff(t *testing.T) {
	// Construct a Peer directly (bypassing NewPeer)
	// so we can override backoffInitial to 50ms.
	// NewPeer would have set 1s, which makes the test
	// take 1s+ for the first backoff cycle — too slow
	// for a unit test.
	p := &Peer{
		cfg:            PeerConfig{Host: "test:1234"},
		state:          peerStateIdle,
		backoffInitial: 50 * time.Millisecond,
		backoffMax:     1 * time.Second,
		backoffJitter:  0.1, // small jitter for deterministic bounds
	}
	d := &fakeDialer{err: errors.New("simulated dial failure")}
	p.dialer = d

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	done := make(chan struct{})
	go func() {
		_ = p.run(ctx, nil, nil, nil) // nil handlers -> no-op defaults
		close(done)
	}()

	// Wait 200ms for several backoff cycles to elapse.
	time.Sleep(200 * time.Millisecond)
	cancel()

	// Wait for peer.run to exit (with a generous deadline
	// — the backoff sleep at the moment of cancel might
	// be up to ~60ms, plus the close channel roundtrip).
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("peer.run did not return within 500ms after ctx cancel")
	}

	gotCalls := d.calls.Load()
	if gotCalls < 2 {
		t.Errorf("fake dialer called %d times in 200ms; expected at least 2 (proving peer.run made progress before the first backoff)", gotCalls)
	}
	if gotCalls > 50 {
		t.Errorf("fake dialer called %d times in 200ms; expected at most 50 (a tight loop would produce thousands)", gotCalls)
	}
}

// TestPeerRunContextCancelDuringBackoffReturns proves the
// backoff sleep is ctx-aware: cancelling ctx during the
// sleep returns peer.run within a short deadline, not
// after the full backoff duration.
//
// The test uses a 500ms backoff initial so the test
// has a clear "would have slept for 500ms" baseline.
// We start peer.run in a goroutine, wait for the first
// dial attempt (so peer.run is in the backoff sleep),
// cancel ctx, and assert peer.run returns within 50ms.
//
// The 50ms return deadline is the assertion: a
// non-ctx-aware sleep would have taken ~500ms to
// return. 50ms is generous enough to absorb the
// goroutine-scheduling latency on a busy CI host but
// tight enough to catch a `time.Sleep` regression.
func TestPeerRunContextCancelDuringBackoffReturns(t *testing.T) {
	p := &Peer{
		cfg:            PeerConfig{Host: "test:1234"},
		state:          peerStateIdle,
		backoffInitial: 500 * time.Millisecond,
		backoffMax:     1 * time.Second,
		backoffJitter:  0,
	}
	d := &fakeDialer{err: errors.New("simulated dial failure")}
	p.dialer = d

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	// We want to cancel during the backoff sleep, NOT
	// during the dial call. The fake dialer returns
	// immediately, so the first iteration of peer.run is:
	//   1. dial (immediate fail)
	//   2. enter backoff sleep (500ms)
	// Run peer.run in a goroutine and observe its
	// return via a channel. Wait for at least one
	// dial before cancelling so we are sure the
	// goroutine is in the sleep, not in the dial.
	done := make(chan struct{})
	go func() {
		_ = p.run(ctx, nil, nil, nil)
		close(done)
	}()

	// Poll for the first dial. Ceiling: 1s, well above
	// the immediate-fake-dial latency and well below
	// the 500ms backoff.
	deadline := time.Now().Add(1 * time.Second)
	for d.calls.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("fake dialer was never called within 1s; peer.run is not making progress")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// peer.run is now in the 500ms backoff sleep.
	// Cancel ctx and measure how long it takes to
	// return. The select on `<-done` is bounded by
	// 50ms; a non-ctx-aware sleep would block for
	// the full 500ms and the select would time out.
	started := time.Now()
	cancel()

	select {
	case <-done:
		elapsed := time.Since(started)
		if elapsed > 50*time.Millisecond {
			t.Errorf("peer.run took %v to return after ctx cancel; want < 50ms (proving backoff sleep is ctx-aware)", elapsed)
		}
	case <-time.After(50 * time.Millisecond):
		t.Fatal("peer.run did not return within 50ms of ctx cancel; backoff sleep is not ctx-aware")
	}
}

// TestPeerRunNilDialerErrors is the wire-up guard: a Peer
// with no dialer set must return an error from peer.run
// rather than nil-deref'ing inside the loop. The
// constructor (NewPeer) does not set a dialer — the
// bootstrap is responsible for that — so a missing
// dialer is a real wire-up bug, and a clear error
// message is the test contract.
func TestPeerRunNilDialerErrors(t *testing.T) {
	p := NewPeer(PeerConfig{Host: "test:1234"})
	err := p.run(context.Background(), nil, nil, nil)
	if err == nil {
		t.Fatal("peer.run with nil dialer returned nil; expected a wire-up error")
	}
}

// ========================== Flow 004 Group B tests ==========================
//
// B3/B4 need a REAL *quic.Conn pair — sendLoop calls concrete
// *quic.Conn methods (OpenUniStreamSync), not an interface, so a
// bytes.Buffer-style unit test (as R3's DispatchStream tests use) is
// not possible here. setupSendHalfLoopback stands up a genuine
// loopback QUIC connection by replicating Transport.Listen's TLS/accept
// wiring directly (rather than calling Listen itself), because Listen
// hands each accepted conn to handleAcceptedConn — which Group C has
// not yet wired to expose the raw conn to a test. Accepting directly
// off the *quic.Listener gives the test the server-side *quic.Conn it
// needs to read the uni-streams sendLoop writes.

// setupSendHalfLoopback stands up one real client/server QUIC
// connection pair for Group B tests. client is the *quic.Conn returned
// by Dial (what peer.run would hand to sendLoop in production); server
// is the raw accepted *quic.Conn (what a Group C router will consume
// once wired). cleanup tears down both conns and the listener.
func setupSendHalfLoopback(t *testing.T) (client *quic.Conn, server *quic.Conn, cleanup func()) {
	t.Helper()

	serverDir := t.TempDir()
	clientDir := t.TempDir()

	serverCfg := validConfig(t, serverDir)
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	// Mirrors Transport.Listen's TLS/GetConfigForClient wiring
	// exactly (quic.go ~line 1672-1690) so the handshake behaves
	// identically to production — the only difference is this test
	// calls listener.Accept itself instead of routing through
	// Listen's internal loop + handleAcceptedConn, so it can hold
	// onto the server-side *quic.Conn.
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

	ctx, cancel := context.WithCancel(context.Background())

	// Accept + the SERVER side of the mutual signed-challenge
	// handshake must run concurrently with the client's Dial call
	// below — Dial blocks inside its own (client-role)
	// runMutualChallenge until the server side responds, exactly
	// as production's Listen -> handleAcceptedConn does. Bypassing
	// Listen (to get our hands on the raw server *quic.Conn) means
	// this test must replicate that one call itself, or Dial hangs
	// forever waiting for a server that never showed up to the
	// challenge exchange.
	type serverResult struct {
		conn *quic.Conn
		err  error
	}
	serverCh := make(chan serverResult, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			serverCh <- serverResult{nil, err}
			return
		}
		if _, err := serverTr.runMutualChallenge(ctx, conn, "server", ""); err != nil {
			serverCh <- serverResult{nil, fmt.Errorf("server runMutualChallenge: %w", err)}
			return
		}
		serverCh <- serverResult{conn, nil}
	}()

	clientConn, err := clientTr.Dial(ctx, PeerConfig{Host: listener.Addr().String()})
	if err != nil {
		cancel()
		t.Fatalf("Dial: %v", err)
	}

	var serverConn *quic.Conn
	select {
	case res := <-serverCh:
		if res.err != nil {
			cancel()
			t.Fatalf("server-side accept/challenge: %v", res.err)
		}
		serverConn = res.conn
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("server did not complete accept + challenge within 5s")
	}

	cleanup = func() {
		cancel()
		_ = clientConn.CloseWithError(0, "test cleanup")
		_ = serverConn.CloseWithError(0, "test cleanup")
		_ = listener.Close()
	}
	return clientConn, serverConn, cleanup
}

// TestPeerRunConnectedStateHasSendCh is the B3 integration test: once
// peer.run successfully dials (via a fakeDialer wired to a real
// loopback conn), conn/lanes are non-nil while the dispatch loop is
// running (lanes as an empty, ready-to-populate map — individual lane
// channels are created lazily by laneFor, not eagerly by peer.run),
// and both revert to nil once ctx cancellation tears the dispatch
// loop down. This is peer.run's half of the send-half contract;
// sendLaneLoop's own frame-handling logic is covered separately below
// (TestSendLane*).
func TestPeerRunConnectedStateHasSendCh(t *testing.T) {
	clientConn, serverConn, cleanup := setupSendHalfLoopback(t)
	defer cleanup()

	p := NewPeer(PeerConfig{Host: "loopback-peer"})
	p.dialer = &oneShotDialer{conn: clientConn}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- p.run(ctx, nil, nil, nil)
	}()

	// Poll until peer.run has published conn/lanes — it does so
	// right after the dial succeeds, before running DispatchConn.
	deadline := time.Now().Add(2 * time.Second)
	var gotConn *quic.Conn
	var gotLanes map[string]chan sendJob
	for time.Now().Before(deadline) {
		p.sendMu.Lock()
		gotConn, gotLanes = p.conn, p.lanes
		p.sendMu.Unlock()
		if gotConn != nil && gotLanes != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if gotConn == nil || gotLanes == nil {
		cancel()
		<-runDone
		t.Fatalf("peer.run did not publish conn/lanes within 2s (conn=%v lanes=%v)", gotConn, gotLanes)
	}

	cancel()
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatal("peer.run did not return within 2s of ctx cancel")
	}

	p.sendMu.Lock()
	afterConn, afterLanes := p.conn, p.lanes
	p.sendMu.Unlock()
	if afterConn != nil {
		t.Errorf("after peer.run returns: conn = %v, want nil", afterConn)
	}
	if afterLanes != nil {
		t.Errorf("after peer.run returns: lanes = %v, want nil", afterLanes)
	}

	_ = serverConn // accepted but unused in this test — TestSendLane* reads from it
}

// oneShotDialer is a B3-test dialer that returns a single pre-built
// *quic.Conn once, then errors on any further call — enough to drive
// peer.run through exactly one successful dial without a real second
// redial attempt racing the test's assertions.
type oneShotDialer struct {
	conn *quic.Conn
	used atomic.Bool
}

func (d *oneShotDialer) Dial(ctx context.Context, peer PeerConfig) (*quic.Conn, error) {
	if d.used.CompareAndSwap(false, true) {
		return d.conn, nil
	}
	// Block until ctx is cancelled instead of busy-erroring — a
	// real redial after the test's assertions have already run
	// would otherwise spin peer.run's backoff loop pointlessly
	// fast (dial "succeeds" with a used-up nil, or errors
	// instantly) right as the test is tearing down.
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestSendLoopDeliversFrame is the B4 happy-path test: a job pushed
// onto sendCh is written to the wire as a real EventForward frame, and
// the server side (a bare AcceptUniStream + DecodeFrame read, no
// router — Group C is not wired yet) receives byte-identical content.
// ackCh receives nil (success).
func TestSendLoopDeliversFrame(t *testing.T) {
	clientConn, serverConn, cleanup := setupSendHalfLoopback(t)
	defer cleanup()

	p := NewPeer(PeerConfig{Host: "loopback-peer"})
	sendCh := make(chan sendJob, sendBufferSize)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.sendLaneLoop(ctx, clientConn, sendCh, discardPeerDebugLogger{})

	frame := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_EventForward{
			EventForward: &pb.EventForward{
				SenderNodeId: "node-A",
				QueueName:    "edge-raw",
				EventKind:    pb.EventKind_RAW_LINE,
				Payload:      []byte("hello from sendLoop"),
			},
		},
	}
	ackCh := make(chan error, 1)
	sendCh <- sendJob{frame: frame, ackCh: ackCh}

	select {
	case err := <-ackCh:
		if err != nil {
			t.Fatalf("sendLoop ackCh delivered error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sendLoop did not ack the job within 5s")
	}

	// Read the frame off the server side directly (no router —
	// Group C is a later task). AcceptUniStream + readFrame +
	// DecodeFrame is the same primitive DispatchStream uses
	// internally.
	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer acceptCancel()
	stream, err := serverConn.AcceptUniStream(acceptCtx)
	if err != nil {
		t.Fatalf("serverConn.AcceptUniStream: %v", err)
	}
	raw, err := readFrame(stream)
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	decoded, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	ef, ok := decoded.Body.(*pb.Frame_EventForward)
	if !ok {
		t.Fatalf("decoded.Body = %T, want *pb.Frame_EventForward", decoded.Body)
	}
	if ef.EventForward.QueueName != "edge-raw" {
		t.Errorf("EventForward.QueueName = %q, want %q", ef.EventForward.QueueName, "edge-raw")
	}
	if string(ef.EventForward.Payload) != "hello from sendLoop" {
		t.Errorf("EventForward.Payload = %q, want %q", ef.EventForward.Payload, "hello from sendLoop")
	}
}

// TestSendLoopQUICErrorReportsAckAndBreaksConn is the B4 failure path:
// once the conn is closed out from under sendLoop, OpenUniStreamSync
// fails, the job's ackCh receives a wrapped error, and — per the
// "broken" latch — a SECOND job queued afterward gets ErrPeerUnavailable
// without sendLoop attempting another real send.
func TestSendLoopQUICErrorReportsAckAndBreaksConn(t *testing.T) {
	clientConn, serverConn, cleanup := setupSendHalfLoopback(t)
	defer cleanup()
	_ = serverConn

	p := NewPeer(PeerConfig{Host: "loopback-peer"})
	sendCh := make(chan sendJob, sendBufferSize)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.sendLaneLoop(ctx, clientConn, sendCh, discardPeerDebugLogger{})

	// Kill the conn so the next OpenUniStreamSync fails.
	_ = clientConn.CloseWithError(0, "test: force conn failure")

	frame := &pb.Frame{ProtocolVersion: CurrentProtocolVersion, Body: &pb.Frame_EventForward{
		EventForward: &pb.EventForward{QueueName: "q1", Payload: []byte("x")},
	}}

	ack1 := make(chan error, 1)
	sendCh <- sendJob{frame: frame, ackCh: ack1}
	select {
	case err := <-ack1:
		if err == nil {
			t.Fatal("sendLoop ackCh delivered nil error on a closed conn; expected an open-stream error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sendLoop did not ack the first job within 5s")
	}

	ack2 := make(chan error, 1)
	sendCh <- sendJob{frame: frame, ackCh: ack2}
	select {
	case err := <-ack2:
		if !errors.Is(err, ErrPeerUnavailable) {
			t.Errorf("second job ackCh = %v, want ErrPeerUnavailable (conn already marked broken)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sendLoop did not ack the second job within 5s")
	}
}

// TestSendLoopChannelCloseDrainsWithErrPeerUnavailable is the B4
// "sendCh close (redial)" path: jobs still queued when sendCh is
// closed (peer.run's cleanup, simulated directly here) are drained
// with ErrPeerUnavailable, and sendLoop returns (goroutine leak-free —
// verified by the test waiting on a done channel rather than just
// trusting the close call).
func TestSendLoopChannelCloseDrainsWithErrPeerUnavailable(t *testing.T) {
	clientConn, serverConn, cleanup := setupSendHalfLoopback(t)
	defer cleanup()
	_ = serverConn

	p := NewPeer(PeerConfig{Host: "loopback-peer"})
	sendCh := make(chan sendJob, sendBufferSize)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Kill the conn up front so sendLoop marks itself "broken" on
	// the first job and drains the rest without attempting real
	// sends — isolates the close-drain path from network timing.
	_ = clientConn.CloseWithError(0, "test: force conn failure")

	loopDone := make(chan struct{})
	go func() {
		p.sendLaneLoop(ctx, clientConn, sendCh, discardPeerDebugLogger{})
		close(loopDone)
	}()

	frame := &pb.Frame{ProtocolVersion: CurrentProtocolVersion, Body: &pb.Frame_EventForward{
		EventForward: &pb.EventForward{QueueName: "q1", Payload: []byte("x")},
	}}

	// First job trips the "broken" latch (real open-stream error).
	primeAck := make(chan error, 1)
	sendCh <- sendJob{frame: frame, ackCh: primeAck}
	<-primeAck

	// Queue two more jobs, then close — both must drain with
	// ErrPeerUnavailable, and sendLoop must return.
	ack1 := make(chan error, 1)
	ack2 := make(chan error, 1)
	sendCh <- sendJob{frame: frame, ackCh: ack1}
	sendCh <- sendJob{frame: frame, ackCh: ack2}
	close(sendCh)

	for i, ch := range []chan error{ack1, ack2} {
		select {
		case err := <-ch:
			if !errors.Is(err, ErrPeerUnavailable) {
				t.Errorf("job %d ackCh = %v, want ErrPeerUnavailable", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("job %d was not acked within 5s of sendCh close", i)
		}
	}

	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("sendLoop did not return within 5s of sendCh close (goroutine leak)")
	}
}

// ========================== HP-B3 tests (Decision 9 of Flow 004) ==========================

// hpB3Dialer is HP-B3's dialer for the concurrent-teardown regression
// test. It hands peer.run the pre-built loopback conn on every Dial
// call — no real handshake, so the test can run thousands of
// connect → dispatch → teardown → redial cycles inside its bounded
// window — and closes that conn immediately after returning it so
// peer.run's own teardown block (the one Decision 9 protects) fires as
// production code rather than as a test-side copy of it.
//
// Closing on the first Dial is what makes the cycle tight: every
// subsequent iteration publishes a fresh empty lanes map, DispatchConn
// returns at once on the already-closed conn, and the teardown block
// closes whatever lane the sender managed to create during that
// publish window — which is exactly the interleave the old
// laneFor-then-send pattern could not make mutually exclusive with the
// enqueue.
type hpB3Dialer struct {
	conn      *quic.Conn
	closeOnce sync.Once
	calls     atomic.Int64
}

func (d *hpB3Dialer) Dial(ctx context.Context, peer PeerConfig) (*quic.Conn, error) {
	d.calls.Add(1)
	d.closeOnce.Do(func() {
		_ = d.conn.CloseWithError(0, "hp-b3: force peer.run teardown")
	})
	return d.conn, nil
}

// TestSendToPeerNoRaceOnConcurrentTeardown is the HP-B3 regression
// proof for Decision 9 of Flow 004. It runs peer.run in a goroutine so
// the teardown block is production code, and concurrently calls
// SendToPeer (which is what the fix must make atomic: lookup +
// non-blocking enqueue under one sendMu critical section) from several
// sender goroutines for the whole test window.
//
// Before the fix, the enqueue happened after sendMu was released, so
// peer.run could close the lane between laneFor returning and the
// caller's send — a send on a closed channel panics, and the select's
// default branch does not help because it only guards against blocking
// on a full lane. The sender goroutines therefore recover: a recovered
// panic is recorded and asserted as a failure, which is what makes this
// test fail on the pre-fix code instead of crashing the test binary.
//
// Run with -race and -count=20: the window is timing-dependent, so one
// pass alone is not evidence.
func TestSendToPeerNoRaceOnConcurrentTeardown(t *testing.T) {
	clientConn, _, cleanup := setupSendHalfLoopback(t)
	defer cleanup()

	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	host := "teardown-race.example:4097"
	p := NewPeer(PeerConfig{Host: host})
	d := &hpB3Dialer{conn: clientConn}
	p.dialer = d

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{host: p}
	tr.rosterMu.Unlock()

	// Bounded window, and a slightly longer ctx so a sender stuck
	// waiting on ackCh is released by cancellation rather than hanging
	// the test. peer.run exits on ctx cancel, so the goroutine cannot
	// outlive the test.
	window := 3 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), window+2*time.Second)
	defer cancel()

	runDone := make(chan error, 1)
	go func() { runDone <- p.run(ctx, nil, nil, nil) }()

	frame := &pb.Frame{ProtocolVersion: CurrentProtocolVersion, Body: &pb.Frame_EventForward{
		EventForward: &pb.EventForward{QueueName: "hp-b3", Payload: []byte("racing")},
	}}

	var (
		panics       atomic.Int64
		iterations   atomic.Int64
		liveLaneHits atomic.Int64 // an enqueue reached a live lane (not nil-map)
		deadline     = time.Now().Add(window)
	)

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(deadline) {
				// Recover inside the loop, not around it: a send on a
				// closed channel panics per call, so one hit must not
				// end the whole window — the test reports it instead of
				// letting the binary die.
				func() {
					defer func() {
						if r := recover(); r != nil {
							panics.Add(1)
							t.Logf("hp-b3: send on closed channel detected: %v", r)
						}
					}()
					iterations.Add(1)
					err := tr.SendToPeer(ctx, host, frame)
					if err != nil && !errors.Is(err, ErrPeerUnavailable) && !errors.Is(err, ErrPeerBufferFull) {
						liveLaneHits.Add(1)
					}
				}()
			}
		}()
	}
	wg.Wait()

	if err := <-runDone; err != nil {
		t.Fatalf("peer.run returned error: %v", err)
	}

	if panics.Load() > 0 {
		t.Fatalf("HP-B3 race: %d send-on-closed-channel panic(s) in %d iterations — Decision 9's atomic enqueue under sendMu is not holding", panics.Load(), iterations.Load())
	}

	// The harness must have actually exercised the shape Decision 9
	// protects: at least one teardown → redial cycle AND at least one
	// enqueue that reached a live lane. Without these the test would be
	// asserting nothing about the concurrency it is named for.
	if d.calls.Load() < 2 {
		t.Fatalf("dial cycles = %d, want >= 2 (no concurrent teardown/redial happened, so the window was never exercised)", d.calls.Load())
	}
	if liveLaneHits.Load() == 0 {
		t.Fatalf("live-lane enqueues = 0, want > 0 (every call hit the nil lanes map, so enqueue and teardown never overlapped — the test is not testing the race): iterations = %d", iterations.Load())
	}

	t.Logf("hp-b3: %d iterations, %d dial cycles, %d live-lane enqueues, 0 panic", iterations.Load(), d.calls.Load(), liveLaneHits.Load())
}

// TestTryEnqueueSucceedsWhenLaneLive is HP-B3's happy path: an
// enqueue on a live lanes map returns nil and the job actually reaches
// the lane. tryEnqueue spawns sendLaneLoop for a newly created lane,
// so the job can be consumed either by the test's read of the channel
// or by that goroutine's wire write — both prove the same thing, so
// the test accepts whichever wins, with a timeout guard.
func TestTryEnqueueSucceedsWhenLaneLive(t *testing.T) {
	clientConn, _, cleanup := setupSendHalfLoopback(t)
	defer cleanup()

	p := NewPeer(PeerConfig{Host: "live-lane.example:4097"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p.sendMu.Lock()
	p.conn = clientConn
	p.connCtx = ctx
	p.connDbg = discardPeerDebugLogger{}
	p.lanes = make(map[string]chan sendJob)
	p.sendMu.Unlock()

	job := sendJob{
		frame: &pb.Frame{ProtocolVersion: CurrentProtocolVersion, Body: &pb.Frame_EventForward{
			EventForward: &pb.EventForward{QueueName: "q1", Payload: []byte("live")},
		}},
		ackCh: make(chan error, 1),
	}

	if err := p.tryEnqueue("q1", job); err != nil {
		t.Fatalf("tryEnqueue(live lane) = %v, want nil", err)
	}

	p.sendMu.Lock()
	ch := p.lanes["q1"]
	p.sendMu.Unlock()
	if ch == nil {
		t.Fatal("tryEnqueue did not create the \"q1\" lane")
	}

	select {
	case got := <-ch:
		if got.frame == nil || got.ackCh != job.ackCh {
			t.Errorf("lane received %+v, want the job tryEnqueue enqueued", got)
		}
	case err := <-job.ackCh:
		if err != nil {
			t.Fatalf("sendLaneLoop acked %v, want nil (job reached the live lane but failed to reach the wire)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("job neither read from the lane nor acked within 5s")
	}
}

// TestTryEnqueueRejectsWhenLanesNil is HP-B3's "peer is not connected"
// path: a Peer with lanes == nil (idle, dialing or backing off — the
// state peer.run publishes before any lane exists) must return
// ErrPeerUnavailable without touching a channel, because returning
// before the enqueue is precisely what makes the two outcomes of
// Decision 9 mutually exclusive.
func TestTryEnqueueRejectsWhenLanesNil(t *testing.T) {
	p := NewPeer(PeerConfig{Host: "idle.example:4097"})

	job := sendJob{
		frame: &pb.Frame{ProtocolVersion: CurrentProtocolVersion},
		ackCh: make(chan error, 1),
	}

	if err := p.tryEnqueue("", job); !errors.Is(err, ErrPeerUnavailable) {
		t.Errorf("tryEnqueue(nil lanes) = %v, want ErrPeerUnavailable", err)
	}
}

// TestTryEnqueueRejectsWhenLaneFull is HP-B3's backpressure path: a
// lane already holding sendBufferSize jobs (no drain goroutine — the
// lane is deliberately orphaned, as in TestSendToPeerBufferFull) must
// return ErrPeerBufferFull rather than block. The lane is pre-filled
// BEFORE tryEnqueue is called, so tryEnqueue finds an existing channel
// and does not spawn a goroutine that would drain the test's evidence.
func TestTryEnqueueRejectsWhenLaneFull(t *testing.T) {
	p := NewPeer(PeerConfig{Host: "full.example:4097"})

	ch := make(chan sendJob, sendBufferSize)
	for i := 0; i < sendBufferSize; i++ {
		ch <- sendJob{frame: &pb.Frame{}, ackCh: make(chan error, 1)}
	}
	p.sendMu.Lock()
	p.lanes = map[string]chan sendJob{"q1": ch}
	p.sendMu.Unlock()

	job := sendJob{frame: &pb.Frame{}, ackCh: make(chan error, 1)}
	if err := p.tryEnqueue("q1", job); !errors.Is(err, ErrPeerBufferFull) {
		t.Errorf("tryEnqueue(full lane) = %v, want ErrPeerBufferFull", err)
	}
	if len(ch) != sendBufferSize {
		t.Errorf("lane len = %d, want unchanged at %d (the rejected job must not have been added)", len(ch), sendBufferSize)
	}
}

// TestTryEnqueueFindsExistingLaneSharesChannel is HP-B3's isolation
// guard: two enqueues on the same laneKey must land on the same
// channel, so tryEnqueue's lazy creation does not fork a second lane
// (and a second sendLaneLoop goroutine) per laneKey.
func TestTryEnqueueFindsExistingLaneSharesChannel(t *testing.T) {
	p := NewPeer(PeerConfig{Host: "same-lane.example:4097"})
	p.sendMu.Lock()
	p.lanes = map[string]chan sendJob{"q1": make(chan sendJob, sendBufferSize)}
	existing := p.lanes["q1"]
	p.sendMu.Unlock()

	if err := p.tryEnqueue("q1", sendJob{frame: &pb.Frame{}, ackCh: make(chan error, 1)}); err != nil {
		t.Fatalf("tryEnqueue(existing lane) = %v, want nil", err)
	}
	if err := p.tryEnqueue("q1", sendJob{frame: &pb.Frame{}, ackCh: make(chan error, 1)}); err != nil {
		t.Fatalf("tryEnqueue(existing lane, second call) = %v, want nil", err)
	}

	p.sendMu.Lock()
	after := p.lanes["q1"]
	p.sendMu.Unlock()
	if after != existing {
		t.Errorf("lane \"q1\" resolved to %v, want the same channel as the first call (%v)", after, existing)
	}
}

// TestRouterTelemetryHandlerDispatchesRegisteredQueue is the C2 happy
// path: an EventForward frame whose queue_name matches a registered
// InboundHandler is delivered to it verbatim.
func TestRouterTelemetryHandlerDispatchesRegisteredQueue(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := &captureInboundHandler{}
	if err := tr.RegisterInboundQueue("edge-raw", h); err != nil {
		t.Fatalf("RegisterInboundQueue: %v", err)
	}
	router := routerTelemetryHandler{t: tr}

	frame := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_EventForward{
			EventForward: &pb.EventForward{QueueName: "edge-raw", Payload: []byte("hi")},
		},
	}
	if err := router.HandleTelemetry(frame); err != nil {
		t.Fatalf("HandleTelemetry: %v", err)
	}

	got := h.received()
	if len(got) != 1 || got[0] != frame {
		t.Errorf("handler received %v, want exactly [frame]", got)
	}
}

// TestRouterTelemetryHandlerUnregisteredQueueRecordsDrop is the C2 +
// C1a integration: an EventForward frame for an unregistered
// queue_name is NOT delivered anywhere, returns nil (graceful), and
// increments the unknown-queue drop counter — the visible-misconfig
// path per Konstantin's OQ2 decision.
func TestRouterTelemetryHandlerUnregisteredQueueRecordsDrop(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	router := routerTelemetryHandler{t: tr}

	frame := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_EventForward{
			EventForward: &pb.EventForward{QueueName: "typo-name", Payload: []byte("hi")},
		},
	}
	if err := router.HandleTelemetry(frame); err != nil {
		t.Errorf("HandleTelemetry(unregistered queue) = %v, want nil (graceful drop)", err)
	}

	drops := tr.UnknownQueueDrops()
	if drops["typo-name"] != 1 {
		t.Errorf("UnknownQueueDrops()[%q] = %d, want 1", "typo-name", drops["typo-name"])
	}
}

// TestRouterTelemetryHandlerLegacyFramesSilent is the C2 forward-
// compat path: v0.1.0 legacy frame types (Heartbeat, TelemetryBatch,
// Alert) are dropped silently — no InboundHandler call, no
// unknown-queue counter increment, nil error. This is the "rolling
// upgrade, not misconfig" branch (see routerTelemetryHandler's type
// doc) — asserting the counter stays at zero is what actually proves
// this path is distinct from the unregistered-queue_name path above.
func TestRouterTelemetryHandlerLegacyFramesSilent(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	router := routerTelemetryHandler{t: tr}

	frames := []*pb.Frame{
		{ProtocolVersion: 1, Body: &pb.Frame_Heartbeat{Heartbeat: &pb.Heartbeat{SenderNodeId: "n"}}},
		{ProtocolVersion: 1, Body: &pb.Frame_TelemetryBatch{TelemetryBatch: &pb.TelemetryBatch{SenderNodeId: "n"}}},
		{ProtocolVersion: 1, Body: &pb.Frame_Alert{Alert: &pb.Alert{SenderNodeId: "n", RuleId: "r"}}},
	}
	for _, frame := range frames {
		t.Run(bodyTypeName(frame.Body), func(t *testing.T) {
			if err := router.HandleTelemetry(frame); err != nil {
				t.Errorf("HandleTelemetry(%s) = %v, want nil", bodyTypeName(frame.Body), err)
			}
		})
	}

	drops := tr.UnknownQueueDrops()
	if len(drops) != 0 {
		t.Errorf("UnknownQueueDrops() = %v after legacy frames, want empty (legacy path must not touch the drop counter)", drops)
	}
}

// ========================== R3 tests ==========================

// captureTelemetryHandler is the test-injection variant
// of TelemetryHandler. It records every frame it
// receives so the test can assert "the dispatch loop
// delivered this frame to the handler".
type captureTelemetryHandler struct {
	mu     sync.Mutex
	frames []*pb.Frame
}

func (h *captureTelemetryHandler) HandleTelemetry(f *pb.Frame) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.frames = append(h.frames, f)
	return nil
}

func (h *captureTelemetryHandler) received() []*pb.Frame {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*pb.Frame, len(h.frames))
	copy(out, h.frames)
	return out
}

// echoPongControlHandler is the test-injection variant
// of ControlHandler that returns a Pong for every Ping.
// The Pong's nonce equals the Ping's nonce so the test
// can assert "the response is the right Pong".
type echoPongControlHandler struct {
	mu     sync.Mutex
	frames []*pb.Frame
}

func (h *echoPongControlHandler) HandleControl(f *pb.Frame) (*pb.Frame, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.frames = append(h.frames, f)
	ping := f.GetPing()
	if ping == nil {
		return nil, nil
	}
	return &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body:            &pb.Frame_Pong{Pong: &pb.Pong{Nonce: ping.GetNonce()}},
	}, nil
}

func (h *echoPongControlHandler) received() []*pb.Frame {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*pb.Frame, len(h.frames))
	copy(out, h.frames)
	return out
}

// captureDebugLogger is the test-injection variant of
// peerDebugLogger. It records every message for
// assertions on dispatch-loop trace events.
type captureDebugLogger struct {
	mu   sync.Mutex
	msgs []string
}

func (l *captureDebugLogger) Debugf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// Format lazily to avoid the cost when no
	// assertion reads the log. Tests that assert
	// on the log call l.messages() and compare.
	_ = format
	_ = args
	// We do NOT call fmt.Sprintf here for the
	// "messages" slice — instead we store the
	// raw format + args and let the test assert
	// on the formatted string. Storing the
	// formatted string would lose the format
	// verb info that tests might want.
	l.msgs = append(l.msgs, format)
}

func (l *captureDebugLogger) messages() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, len(l.msgs))
	copy(out, l.msgs)
	return out
}

// telemetryStreamID is a stream ID whose low bit 1 is
// set, marking it as a unidirectional telemetry stream
// per protocol.go's IsTelemetryStream contract. The
// exact value is arbitrary; the bit pattern is what
// IsTelemetryStream tests. Value 3 is the third stream
// opened by a client (the client-initiated uni-stream
// counter is per-conn; 3 is a representative value, not
// a wire contract).
const telemetryStreamID uint64 = 3

// controlStreamID is a stream ID whose low bit 1 is
// clear, marking it as a bidirectional control stream
// per protocol.go's IsControlStream contract. Value 0
// is the first bi stream a client opens (the
// client-initiated bidi-stream counter starts at 0).
const controlStreamID uint64 = 0

// TestDispatchStreamTelemetryFrameReceived proves the
// dispatch loop reads a telemetry frame off a
// unidirectional stream and delivers it to the
// TelemetryHandler.
//
// The test is hermetic: bytes.Buffer as the stream
// reader (preloaded with one encoded Heartbeat), nil
// writer (uni streams have no write side), and a
// captureTelemetryHandler. After DispatchStream
// returns (it returns when the reader is exhausted),
// the test asserts the handler received exactly one
// frame and that the frame is the Heartbeat we sent.
func TestDispatchStreamTelemetryFrameReceived(t *testing.T) {
	heartbeat := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_Heartbeat{
			Heartbeat: &pb.Heartbeat{
				SenderNodeId:     "test-node",
				MonotonicClockMs: 42,
			},
		},
	}
	enc, err := EncodeFrame(heartbeat)
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	reader := bytes.NewReader(enc)

	telem := &captureTelemetryHandler{}
	ctrl := &echoPongControlHandler{}
	dbg := &captureDebugLogger{}

	err = DispatchStream(context.Background(), telemetryStreamID, reader, nil, telem, ctrl, dbg)
	if err != nil {
		t.Fatalf("DispatchStream: %v", err)
	}

	frames := telem.received()
	if len(frames) != 1 {
		t.Fatalf("telemetry handler received %d frames, want 1", len(frames))
	}
	got := frames[0]
	if got.GetHeartbeat() == nil {
		t.Errorf("received frame is not a Heartbeat: %T", got.GetBody())
	} else {
		if got.GetHeartbeat().GetSenderNodeId() != "test-node" {
			t.Errorf("Heartbeat.SenderNodeId = %q, want %q",
				got.GetHeartbeat().GetSenderNodeId(), "test-node")
		}
		if got.GetHeartbeat().GetMonotonicClockMs() != 42 {
			t.Errorf("Heartbeat.MonotonicClockMs = %d, want 42",
				got.GetHeartbeat().GetMonotonicClockMs())
		}
	}
}

// TestDispatchStreamControlFrameRoundTrips proves the
// dispatch loop's control round-trip path: a Ping on a
// bi stream is read, the handler returns a Pong, the
// dispatch loop encodes the Pong and writes it back to
// the same stream. The test reads the response from
// the writer buffer and asserts Pong.Nonce ==
// Ping.Nonce.
//
// Hermetic: bytes.Buffer for the input (preloaded with
// a Ping), bytes.Buffer for the output (the dispatch
// loop writes the Pong here; the test reads it back).
// No real QUIC stream needed.
func TestDispatchStreamControlFrameRoundTrips(t *testing.T) {
	nonce := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	ping := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_Ping{
			Ping: &pb.Ping{
				Nonce:            nonce,
				MonotonicClockMs: 100,
			},
		},
	}
	enc, err := EncodeFrame(ping)
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	reader := bytes.NewReader(enc)
	writer := &bytes.Buffer{}

	telem := &captureTelemetryHandler{}
	ctrl := &echoPongControlHandler{}
	dbg := &captureDebugLogger{}

	err = DispatchStream(context.Background(), controlStreamID, reader, writer, telem, ctrl, dbg)
	if err != nil {
		t.Fatalf("DispatchStream: %v", err)
	}

	// Decode the response.
	respBytes, err := io.ReadAll(writer)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if len(respBytes) == 0 {
		t.Fatal("dispatch loop wrote no response; control round-trip failed")
	}
	resp, err := DecodeFrame(respBytes)
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	pong := resp.GetPong()
	if pong == nil {
		t.Fatalf("response is not a Pong: %T", resp.GetBody())
	}
	if !bytes.Equal(pong.GetNonce(), nonce) {
		t.Errorf("Pong.Nonce = %x, want %x", pong.GetNonce(), nonce)
	}

	// Also assert the handler saw exactly one frame
	// (the Ping) and the telemetry handler saw none.
	ctrlFrames := ctrl.received()
	if len(ctrlFrames) != 1 {
		t.Errorf("control handler received %d frames, want 1", len(ctrlFrames))
	}
	if len(telem.received()) != 0 {
		t.Errorf("telemetry handler received %d frames, want 0 (this was a control stream)", len(telem.received()))
	}
}

// TestDispatchStreamUnknownVersionDrops proves the
// D27 §3 contract: a frame with a non-current
// protocol_version is dropped, the handler is NOT
// called. The test uses a telemetry stream ID (so the
// handler is the telemetry one) and a frame with
// protocol_version=999 (anything != 1).
func TestDispatchStreamUnknownVersionDrops(t *testing.T) {
	frame := &pb.Frame{
		ProtocolVersion: 999, // anything != CurrentProtocolVersion
		Body: &pb.Frame_Heartbeat{
			Heartbeat: &pb.Heartbeat{
				SenderNodeId: "should-be-dropped",
			},
		},
	}
	enc, err := EncodeFrame(frame)
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	reader := bytes.NewReader(enc)

	telem := &captureTelemetryHandler{}
	ctrl := &echoPongControlHandler{}
	dbg := &captureDebugLogger{}

	err = DispatchStream(context.Background(), telemetryStreamID, reader, nil, telem, ctrl, dbg)
	if err != nil {
		t.Fatalf("DispatchStream: %v", err)
	}
	if got := len(telem.received()); got != 0 {
		t.Errorf("telemetry handler received %d frames; want 0 (frame should have been dropped)", got)
	}
}

// TestDispatchStreamReadErrorPropagates proves the
// read-error path: a non-EOF error from the reader
// (e.g. a broken connection) is propagated from
// DispatchStream, not silently swallowed.
//
// The test uses a reader that always returns a
// sentinel error other than io.EOF. DispatchStream
// should wrap and return the error.
func TestDispatchStreamReadErrorPropagates(t *testing.T) {
	sentinel := errors.New("synthetic read error")
	reader := &erroringReader{err: sentinel}

	telem := &captureTelemetryHandler{}
	ctrl := &echoPongControlHandler{}
	dbg := &captureDebugLogger{}

	err := DispatchStream(context.Background(), telemetryStreamID, reader, nil, telem, ctrl, dbg)
	if err == nil {
		t.Fatal("DispatchStream returned nil; want a wrapped error from the reader")
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("DispatchStream error = %v, want it to wrap %v", err, sentinel)
	}
}

// erroringReader is a test helper: an io.Reader that
// returns a fixed error on every Read call.
type erroringReader struct {
	err error
}

func (r *erroringReader) Read(p []byte) (int, error) {
	return 0, r.err
}

// TestDispatchStreamCleanEOFReturns proves the clean
// end-of-stream path: a reader that returns io.EOF
// immediately (no frames) results in DispatchStream
// returning nil (no error). This is the "stream
// drained before any frames were sent" case.
func TestDispatchStreamCleanEOFReturns(t *testing.T) {
	reader := bytes.NewReader(nil) // empty buffer; Read returns io.EOF immediately

	telem := &captureTelemetryHandler{}
	ctrl := &echoPongControlHandler{}
	dbg := &captureDebugLogger{}

	err := DispatchStream(context.Background(), telemetryStreamID, reader, nil, telem, ctrl, dbg)
	if err != nil {
		t.Errorf("DispatchStream on empty reader returned %v, want nil", err)
	}
	if got := len(telem.received()); got != 0 {
		t.Errorf("telemetry handler received %d frames; want 0 (empty stream)", got)
	}
}

// TestSessionExporterEqualOnBothEnds is the P2 property test for the
// relay-attack defense (Decision S1): the TLS 1.3 exporter is a
// symmetric function of the session's key schedule, so both ends of
// the SAME session must derive the same value for the same label.
// The verifier needs this: it recomputes the prover's transcript
// using its own exporter value, and that only works if both ends
// agree. If this test fails, P3's transcript verification can never
// succeed for an honest peer.
func TestSessionExporterEqualOnBothEnds(t *testing.T) {
	clientConn, serverConn, cleanup := setupSendHalfLoopback(t)
	defer cleanup()

	clientValue, err := sessionExporter(clientConn)
	if err != nil {
		t.Fatalf("sessionExporter on client: %v", err)
	}
	serverValue, err := sessionExporter(serverConn)
	if err != nil {
		t.Fatalf("sessionExporter on server: %v", err)
	}

	if !bytes.Equal(clientValue, serverValue) {
		t.Fatalf("exporter is not symmetric across the two ends of the same session: client=%x server=%x", clientValue, serverValue)
	}

	// The transcript contract in challengeTranscript assumes a fixed-size
	// exporter (no len16 prefix), so a short value would silently break the
	// wire format — assert the length the contract expects.
	if len(clientValue) != challengeNonceSize {
		t.Fatalf("exporter is %d bytes; want %d (challengeTranscript treats exporter as fixed-size)", len(clientValue), challengeNonceSize)
	}
}

// TestSessionExporterDiffersAcrossConnections is the P2 property test for the
// cross-session half of the relay defense: two independent QUIC/TLS sessions
// have different key schedules, so the exporter for the same label must differ
// across them. This is exactly what makes a relayed challenge/response pair
// useless — the transcript the prover signed carries the signing session's
// exporter, and the attacker's session produces a different one. The P5
// integration test checks this at the handshake level; this test checks the
// primitive itself, so a divergence in ExportKeyingMaterial behaviour shows up
// here rather than in P3.
func TestSessionExporterDiffersAcrossConnections(t *testing.T) {
	clientA, serverA, cleanupA := setupSendHalfLoopback(t)
	defer cleanupA()

	clientB, serverB, cleanupB := setupSendHalfLoopback(t)
	defer cleanupB()

	expA, err := sessionExporter(clientA)
	if err != nil {
		t.Fatalf("sessionExporter session A client: %v", err)
	}
	expB, err := sessionExporter(clientB)
	if err != nil {
		t.Fatalf("sessionExporter session B client: %v", err)
	}

	if bytes.Equal(expA, expB) {
		t.Fatalf("exporter is not session-bound: session A produced %x and session B produced the same value", expA)
	}

	// Within-session agreement must still hold on both sides of both sessions:
	// the relay defense depends on cross-session difference combined with
	// within-session agreement, so checking only one half would hide a bug in
	// the other.
	expAOtherEnd, err := sessionExporter(serverA)
	if err != nil {
		t.Fatalf("sessionExporter session A server: %v", err)
	}
	if !bytes.Equal(expA, expAOtherEnd) {
		t.Fatalf("session A is not symmetric: client=%x server=%x", expA, expAOtherEnd)
	}

	expBOtherEnd, err := sessionExporter(serverB)
	if err != nil {
		t.Fatalf("sessionExporter session B server: %v", err)
	}
	if !bytes.Equal(expB, expBOtherEnd) {
		t.Fatalf("session B is not symmetric: client=%x server=%x", expB, expBOtherEnd)
	}

	if bytes.Equal(expAOtherEnd, expBOtherEnd) {
		t.Fatalf("session-bound exporter collides across sessions on the server side: %x and %x", expAOtherEnd, expBOtherEnd)
	}
}
