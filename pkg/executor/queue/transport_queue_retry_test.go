package queue

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/mr-addams/arx-core/pkg/transport"
)

// shrinkRetryTiming overrides the package-level retry timing vars
// (transport_queue.go) to millisecond scale for the duration of the
// calling test, restoring the originals via t.Cleanup. Every retry-
// lifecycle test in this file needs this — without it, tests would
// either wait out the full 40s production retryMaxWait or take the full
// 500ms production retryInterval per attempt, both far too slow for a
// unit test.
func shrinkRetryTiming(t *testing.T, interval, maxWait time.Duration) {
	t.Helper()
	origInterval, origMaxWait := transportQueueRetryInterval, transportQueueRetryMaxWait
	transportQueueRetryInterval = interval
	transportQueueRetryMaxWait = maxWait
	t.Cleanup(func() {
		transportQueueRetryInterval = origInterval
		transportQueueRetryMaxWait = origMaxWait
	})
}

// TestSendWithRetryDeliversAfterPeerComesUp is the Flow 006 Decision 6
// happy path: a payload Pushed while the peer is unreachable (dialing/
// backoff, SendToPeer returns transport.ErrPeerUnavailable) is NOT
// dropped immediately — sendWithRetry holds it and retries until the
// peer comes up within the retry window, at which point it is delivered.
//
// This is the regression test for the exact problem Decision 6 exists to
// fix: before this flow, ANY SendToPeer failure (including the ordinary,
// expected ErrPeerUnavailable state) was dropped instantly.
func TestSendWithRetryDeliversAfterPeerComesUp(t *testing.T) {
	shrinkRetryTiming(t, 20*time.Millisecond, 5*time.Second)

	bAddr := freeUDPPort(t)
	dirA := t.TempDir()
	dirB := t.TempDir()
	const pairingSecret = "98f66fdc837ab228bba89291a1c255d32969b97d5df46b8ffd5e7042b0fc091d"

	cfgA := transport.Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dirA, "node.key"),
		KnownNodesPath: filepath.Join(dirA, "known-nodes"),
		Listen:         "127.0.0.1:0",
		Peers:          []transport.PeerConfig{{Host: bAddr}},
		PairingSecret:  pairingSecret,
	}
	trA, err := transport.New(cfgA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	ctxA, cancelA := context.WithCancel(context.Background())
	runDoneA := make(chan struct{})
	go func() { _ = trA.Run(ctxA); close(runDoneA) }()
	t.Cleanup(func() { cancelA(); <-runDoneA })

	q, err := NewTransportQueue("retry-q", bAddr, "send", trA, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue: %v", err)
	}
	defer q.Close()

	// Give Run's roster population a moment before the first Push — this
	// package has no access to trA's unexported roster field (unlike
	// pkg/transport's OWN tests, which poll it directly), so a short
	// fixed wait is the simplest way to avoid the FIRST SendToPeer
	// attempt observing ErrTransportNotRunning (roster still nil, a
	// startup-only condition) instead of the ErrPeerUnavailable this
	// test actually wants to exercise — ErrTransportNotRunning is not
	// retried (it is not a transient-reconnect condition), so hitting it
	// here would drop the payload instantly and fail the test for the
	// wrong reason.
	time.Sleep(100 * time.Millisecond)

	// Push while B is not listening at all — sendLoop's SendToPeer
	// attempt observes ErrPeerUnavailable (A is still dialing/backing
	// off) and must start retrying, not drop.
	if err := q.Push(context.Background(), []byte("survives reconnect")); err != nil {
		t.Fatalf("Push: %v", err)
	}

	// Give sendLoop a moment to observe the unavailable state and enter
	// its retry loop before B comes up — proves the retry, not luck,
	// is what delivers the payload.
	time.Sleep(60 * time.Millisecond)
	if q.dropped.Load() != 0 {
		t.Fatalf("dropped = %d before B ever started listening; payload must not be dropped while retrying", q.dropped.Load())
	}

	// Now bring B up. A's own peer.run redial loop (independent of this
	// queue) will connect on its own backoff schedule; sendWithRetry's
	// polling should observe the connection once it exists.
	cfgB := transport.Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dirB, "node.key"),
		KnownNodesPath: filepath.Join(dirB, "known-nodes"),
		Listen:         bAddr,
		PairingSecret:  pairingSecret,
	}
	trB, err := transport.New(cfgB)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	ctxB, cancelB := context.WithCancel(context.Background())
	runDoneB := make(chan struct{})
	go func() { _ = trB.Run(ctxB); close(runDoneB) }()
	t.Cleanup(func() { cancelB(); <-runDoneB })

	recvQ, err := NewTransportQueue("retry-q", "", "recv", trB, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(recv): %v", err)
	}
	defer recvQ.Close()

	popCtx, popCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer popCancel()
	payload, err := recvQ.Pop(popCtx)
	if err != nil {
		t.Fatalf("Pop: %v (payload was dropped instead of retried-and-delivered)", err)
	}
	if string(payload) != "survives reconnect" {
		t.Errorf("Pop returned %q, want %q", payload, "survives reconnect")
	}
	if q.dropped.Load() != 0 {
		t.Errorf("dropped = %d, want 0 — the payload was delivered, it must not also be counted as dropped", q.dropped.Load())
	}
}

// TestSendWithRetryDropsAfterExhaustingWindow proves the retry is bounded:
// if the peer never comes up within transportQueueRetryMaxWait, the
// payload is eventually dropped (with the counter incremented), matching
// the pre-existing "fire-and-forget, bounded drop" contract — Decision 6
// narrows the loss window for the common transient case, it does not
// turn this queue into a durable/persistent one.
func TestSendWithRetryDropsAfterExhaustingWindow(t *testing.T) {
	shrinkRetryTiming(t, 10*time.Millisecond, 100*time.Millisecond)

	bAddr := freeUDPPort(t) // reserved, then released — nothing ever listens on it
	dirA := t.TempDir()

	cfgA := transport.Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dirA, "node.key"),
		KnownNodesPath: filepath.Join(dirA, "known-nodes"),
		Listen:         "127.0.0.1:0",
		Peers:          []transport.PeerConfig{{Host: bAddr}},
		PairingSecret:  "98f66fdc837ab228bba89291a1c255d32969b97d5df46b8ffd5e7042b0fc091d",
	}
	trA, err := transport.New(cfgA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	ctxA, cancelA := context.WithCancel(context.Background())
	runDoneA := make(chan struct{})
	go func() { _ = trA.Run(ctxA); close(runDoneA) }()
	t.Cleanup(func() { cancelA(); <-runDoneA })

	q, err := NewTransportQueue("retry-q-exhaust", bAddr, "send", trA, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue: %v", err)
	}
	defer q.Close()

	if err := q.Push(context.Background(), []byte("nobody home")); err != nil {
		t.Fatalf("Push: %v", err)
	}

	waitFor(t, 2*time.Second, func() bool { return q.dropped.Load() > 0 })
}

// TestSendWithRetryDeliversAllQueuedPayloads proves the retry loop's
// head-of-line blocking does not lose or duplicate payloads when several
// are queued while the peer is unavailable: sendLoop does not move on to
// payload N+1 until payload N's retry loop (sendWithRetry) returns, so
// nothing is skipped or sent twice once the peer comes up.
//
// This does NOT assert receive-side ORDER, on purpose: each EventForward
// is dispatched on its own independent QUIC uni-stream
// (peer.go's DispatchConn spawns a fresh goroutine per accepted
// uni-stream — `go DispatchStream(...)`), so the receiving side's
// delivery order across SEPARATE payloads was never guaranteed by this
// transport's design, retry or no retry — only within a single payload's
// own stream is order guaranteed. sendLoop's dispatch order (the actual
// property Decision 6's "head-of-line, preserving FIFO order" language
// refers to) is send-side only; verifying it would require internal
// instrumentation this test intentionally does not add. What IS
// verified here — no loss, no duplication — is the property that
// actually matters for this queue's contract.
func TestSendWithRetryDeliversAllQueuedPayloads(t *testing.T) {
	shrinkRetryTiming(t, 20*time.Millisecond, 5*time.Second)

	bAddr := freeUDPPort(t)
	dirA := t.TempDir()
	dirB := t.TempDir()
	const pairingSecret = "acd54509c7682a34bffe939973f13455fcee26f719f30cd9ea30ebe14000ac5b"

	cfgA := transport.Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dirA, "node.key"),
		KnownNodesPath: filepath.Join(dirA, "known-nodes"),
		Listen:         "127.0.0.1:0",
		Peers:          []transport.PeerConfig{{Host: bAddr}},
		PairingSecret:  pairingSecret,
	}
	trA, err := transport.New(cfgA)
	if err != nil {
		t.Fatalf("New(A): %v", err)
	}
	ctxA, cancelA := context.WithCancel(context.Background())
	runDoneA := make(chan struct{})
	go func() { _ = trA.Run(ctxA); close(runDoneA) }()
	t.Cleanup(func() { cancelA(); <-runDoneA })

	q, err := NewTransportQueue("retry-q-fifo", bAddr, "send", trA, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue: %v", err)
	}
	defer q.Close()

	// See TestSendWithRetryDeliversAfterPeerComesUp's comment on the
	// same wait — avoids the first Push hitting ErrTransportNotRunning
	// instead of the ErrPeerUnavailable this test wants to exercise.
	time.Sleep(100 * time.Millisecond)

	want := []string{"one", "two", "three"}
	for _, p := range want {
		if err := q.Push(context.Background(), []byte(p)); err != nil {
			t.Fatalf("Push(%q): %v", p, err)
		}
	}
	time.Sleep(60 * time.Millisecond) // let sendLoop start retrying payload 1

	cfgB := transport.Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dirB, "node.key"),
		KnownNodesPath: filepath.Join(dirB, "known-nodes"),
		Listen:         bAddr,
		PairingSecret:  pairingSecret,
	}
	trB, err := transport.New(cfgB)
	if err != nil {
		t.Fatalf("New(B): %v", err)
	}
	ctxB, cancelB := context.WithCancel(context.Background())
	runDoneB := make(chan struct{})
	go func() { _ = trB.Run(ctxB); close(runDoneB) }()
	t.Cleanup(func() { cancelB(); <-runDoneB })

	recvQ, err := NewTransportQueue("retry-q-fifo", "", "recv", trB, nil)
	if err != nil {
		t.Fatalf("NewTransportQueue(recv): %v", err)
	}
	defer recvQ.Close()

	seen := make(map[string]int, len(want))
	for i := range want {
		popCtx, popCancel := context.WithTimeout(context.Background(), 5*time.Second)
		got, err := recvQ.Pop(popCtx)
		popCancel()
		if err != nil {
			t.Fatalf("Pop #%d: %v", i, err)
		}
		seen[string(got)]++
	}
	for _, wantPayload := range want {
		if seen[wantPayload] != 1 {
			t.Errorf("payload %q was received %d times, want exactly 1", wantPayload, seen[wantPayload])
		}
	}
}
