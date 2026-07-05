// ========================== Module: queue/transport ==============================
//   Network-backed queue over arx-core/pkg/transport — the "Distributed NCS" queue
//   backend (Flow 004 D-6). A drop-in for memory/bbolt/redis: same Queue interface,
//   but Push forwards the payload to a configured peer over QUIC, and Pop reads
//   payloads the transport's receive-side router delivered from a peer.
//
//   WHAT IS HERE:
//     TransportQueue — implements Queue by wrapping *transport.Transport
//     NewTransportQueue — constructor; wires send/recv per Mode
//
//   WHAT IS NOT HERE:
//     Transport construction (arx-core/pkg/transport) — TransportQueue only
//     consumes an already-running *transport.Transport, obtained by the caller
//     (typically pkg/ncs.RegisterSinkFromConfig) via pkg/transportbridge.
//
//   MODE:
//     "send": Push only (this queue's name has no corresponding registered
//       InboundHandler; Pop returns ErrNotSupported).
//     "recv": Pop only (registers as an InboundHandler for name; Push returns
//       ErrNotSupported — there is no configured Peer to send to).
//     "both" (default, empty string): send AND recv on the same queue name —
//       the same shape as memory/bbolt/redis, useful when a sink and a
//       source/executor on the SAME node happen to share a transport-backend
//       queue name (unusual, but not forbidden).
//
//   Distributed NCS shape: a sink on node A configures this queue with
//   mode=send, peer=<node B host>, name="edge-raw". A source/executor on node
//   B configures the SAME name with mode=recv. Node A's Push encodes an
//   EventForward frame (queue_name="edge-raw") and sends it over the wire;
//   node B's transport router (arx-core Flow 004 Group C) delivers it to this
//   queue's HandleInbound, which is what node B's Pop reads.
//
//   Phase 2.2 invariant preserved: payload is opaque []byte end to end. This
//   queue never inspects the bytes — EventForward.Payload carries them
//   verbatim (arx-core/pkg/transport treats them as opaque too, per D30 Flow
//   003 / D-1 Flow 004).
// ================================================================================

package queue

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/mr-addams/arx-core/pkg/logger"
	"github.com/mr-addams/arx-core/pkg/transport"
	pb "github.com/mr-addams/arx-core/pkg/transport/proto"
)

// ErrTransportNotConfigured is returned by NewTransportQueue when tr is nil —
// the caller (pkg/ncs.RegisterSinkFromConfig) is expected to have already
// obtained a non-nil *transport.Transport from pkg/transportbridge.GetDefault
// before calling this constructor; a nil tr here is a wire-up bug, not a
// normal operating condition.
var ErrTransportNotConfigured = fmt.Errorf("queue: transport queue: transport is not configured")

// ErrNotSupported is returned by Push on a recv-only queue, or Pop on a
// send-only queue (Flow 004 D-6 mode gate).
var ErrNotSupported = fmt.Errorf("queue: transport queue: operation not supported in this mode")

// TransportQueue implements Queue by wrapping a *transport.Transport. Safe for
// concurrent use (Push/Pop use channels internally; the only mutable field
// outside a channel, closed, is an atomic.Bool).
type TransportQueue struct {
	name     string
	peerHost string
	mode     string
	tr       *transport.Transport
	log      logger.Logger

	sendCh chan []byte // nil unless mode is "send" or "both"
	recvCh chan []byte // nil unless mode is "recv" or "both"

	dropped atomic.Int64
	closed  atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc
}

// transportQueueBufferSize is the send/recv channel capacity — parity with
// queue.MemoryQueue's DefaultBufferSize (see ncs.DefaultBufferSize), so an
// operator switching a queue's type from memory to transport (or back) sees
// the same backpressure behaviour.
const transportQueueBufferSize = 1000

// Flow 006 Decision 6: bounded retry-before-drop on transport.ErrPeerUnavailable.
//
// transportQueueRetryInterval is the fixed delay between retry attempts —
// a simple fixed interval, not exponential backoff, matching this queue's
// existing "simplicity over configurability" style (transportQueueBufferSize
// is itself a hardcoded constant, not a Config field).
//
// transportQueueRetryMaxWait bounds the total time a single head-of-line
// payload can hold up the lane before falling through to the existing
// drop+counter+log fallback. Chosen to comfortably exceed peer.go's own
// redial backoff ceiling (backoffMax = 30s) — the retry's whole purpose is
// to survive the peer's own reconnect window, so the bound must be at
// least that long to have any chance of helping the common case.
//
// var, not const: tests in this package shrink both to millisecond scale
// so the retry-lifecycle tests run in well under a second instead of
// tens of seconds. Production code never overrides these — there is no
// Config field for them (deliberately, matching transportQueueBufferSize's
// own "simplicity over configurability" precedent).
var (
	transportQueueRetryInterval = 500 * time.Millisecond
	transportQueueRetryMaxWait  = 40 * time.Second
)

// NewTransportQueue constructs a TransportQueue for name, wired per mode
// (Flow 004 D-6):
//
//   - name is the Distributed NCS queue's logical name. On the send side it
//     becomes EventForward.queue_name; on the recv side it is the key
//     RegisterInboundQueue is called with. name must be non-empty.
//   - peerHost is the remote node's transport.Config.Peers[].Host to send to.
//     Required unless mode is "recv" (validated via QueueConfig.EffectivePeer
//     by the caller, but re-checked here defensively — this constructor has
//     production callers beyond just RegisterSinkFromConfig's exact
//     validation order).
//   - mode is "send" | "recv" | "both" | "" (empty defaults to "both", same
//     as QueueConfig.EffectiveMode). An unrecognised value is an error.
//   - tr must be non-nil — ErrTransportNotConfigured otherwise. The caller
//     obtains it from pkg/transportbridge.GetDefault().
//   - log may be nil; nil is replaced with logger.Nop (bbolt.go's
//     established convention in this package).
func NewTransportQueue(name, peerHost, mode string, tr *transport.Transport, log logger.Logger) (*TransportQueue, error) {
	if name == "" {
		return nil, fmt.Errorf("queue: transport queue: name is required")
	}
	if tr == nil {
		return nil, ErrTransportNotConfigured
	}
	switch mode {
	case "":
		mode = "both"
	case "send", "recv", "both":
	default:
		return nil, fmt.Errorf("queue: transport queue %q: invalid mode %q (want \"\", \"send\", \"recv\", or \"both\")", name, mode)
	}
	if peerHost == "" && mode != "recv" {
		return nil, fmt.Errorf("queue: transport queue %q: peerHost is required for mode %q", name, mode)
	}
	if log == nil {
		log = logger.Nop
	}

	ctx, cancel := context.WithCancel(context.Background())
	q := &TransportQueue{
		name:     name,
		peerHost: peerHost,
		mode:     mode,
		tr:       tr,
		log:      log,
		ctx:      ctx,
		cancel:   cancel,
	}

	if mode == "send" || mode == "both" {
		q.sendCh = make(chan []byte, transportQueueBufferSize)
		go q.sendLoop()
	}
	if mode == "recv" || mode == "both" {
		q.recvCh = make(chan []byte, transportQueueBufferSize)
		if err := tr.RegisterInboundQueue(name, q); err != nil {
			cancel()
			return nil, fmt.Errorf("queue: transport queue %q: RegisterInboundQueue: %w", name, err)
		}
	}

	return q, nil
}

// sendLoop drains sendCh, wraps each payload in an EventForward frame, and
// forwards it via Transport.SendToPeer. Runs for the queue's lifetime
// (started by NewTransportQueue when mode allows sending); Close cancels
// q.ctx and closes sendCh, which drains this loop and lets it return.
//
// D-3=(a) / Flow 006 Decision 6: fire-and-forget, bounded drop+counter —
// but no longer an INSTANT drop for the transient case. A SendToPeer
// failure of transport.ErrPeerUnavailable — the normal, expected state
// while peer.go's own redial-with-backoff (1s→30s) is in progress —
// is retried (see sendWithRetry) before falling through to the drop+
// counter+log fallback. Every OTHER error (ErrUnknownPeer, ctx
// cancellation, encode failure) is NOT transient and is dropped
// immediately, same as before. This queue's own sendCh is still the
// shock absorber (transportQueueBufferSize=1000) for payloads still
// queued while a head-of-line item is being retried; once the retry
// bound is exhausted, the payload is gone — the same "silent, bounded"
// tier as memory/bbolt's own ErrQueueFull path, not a stronger guarantee
// (see arx-core Flow 004 D-3 for the persistent-composition alternative
// operators can layer on top, documented in pkg/transport/OPERATIONS.md).
func (q *TransportQueue) sendLoop() {
	for payload := range q.sendCh {
		frame := &pb.Frame{
			ProtocolVersion: transport.CurrentProtocolVersion,
			Body: &pb.Frame_EventForward{
				EventForward: &pb.EventForward{
					SenderNodeId: q.tr.Identity().Fingerprint(),
					QueueName:    q.name,
					Payload:      payload,
				},
			},
		}
		q.sendWithRetry(frame)
	}
}

// sendWithRetry calls Transport.SendToPeer, retrying on
// transport.ErrPeerUnavailable with a fixed interval up to
// transportQueueRetryMaxWait total, before falling through to the
// existing drop+counter+log fallback. Head-of-line: the caller (sendLoop)
// does not move on to the next queued payload until this call returns —
// no payload is skipped or sent out of SEND order — the existing sendCh
// buffer (capacity transportQueueBufferSize) absorbs new Push calls while
// a retry is in progress, exactly as it already absorbs any other
// momentary backpressure. This does NOT guarantee receive-side delivery
// order across separate payloads: each EventForward frame travels on its
// own independent QUIC uni-stream (peer.go's DispatchConn spawns a fresh
// goroutine per accepted uni-stream), so the far side may observe two
// payloads in a different order than they were sent — that was already
// true before this retry logic existed and is unrelated to it.
//
// Any error OTHER than ErrPeerUnavailable (ErrUnknownPeer, ctx
// cancellation, an EncodeFrame failure surfaced through SendToPeer, etc.)
// is not a transient-reconnect condition and is dropped immediately, same
// as the pre-Flow-006 behaviour.
func (q *TransportQueue) sendWithRetry(frame *pb.Frame) {
	deadline := time.Now().Add(transportQueueRetryMaxWait)
	for {
		err := q.tr.SendToPeer(q.ctx, q.peerHost, frame)
		if err == nil {
			return
		}
		if !errors.Is(err, transport.ErrPeerUnavailable) {
			q.dropped.Add(1)
			q.log.Log("TRANSPORT_QUEUE", fmt.Sprintf("queue %q: SendToPeer to %q failed (non-retryable), dropping payload: %v", q.name, q.peerHost, err), logger.LevelWarning)
			return
		}
		if time.Now().After(deadline) {
			q.dropped.Add(1)
			q.log.Log("TRANSPORT_QUEUE", fmt.Sprintf("queue %q: SendToPeer to %q: retry window (%v) exhausted, dropping payload: %v", q.name, q.peerHost, transportQueueRetryMaxWait, err), logger.LevelWarning)
			return
		}
		select {
		case <-time.After(transportQueueRetryInterval):
			// Retry.
		case <-q.ctx.Done():
			// Queue closing — same drop+counter fallback, not a
			// separate code path, so Close's shutdown behaviour
			// stays exactly what it was before this retry loop
			// existed (a payload mid-retry when Close cancels
			// q.ctx is dropped, not silently lost with no signal).
			q.dropped.Add(1)
			q.log.Log("TRANSPORT_QUEUE", fmt.Sprintf("queue %q: SendToPeer to %q: queue closing during retry, dropping payload", q.name, q.peerHost), logger.LevelWarning)
			return
		}
	}
}

// HandleInbound implements transport.InboundHandler (Flow 004 E6). The
// transport's receive-side router (arx-core Flow 004 Group C) calls this for
// every incoming EventForward frame whose queue_name equals q.name — this is
// the recv-mode delivery path Pop reads from.
//
// A non-EventForward frame reaching here would mean the router matched this
// queue's name to a frame type it should never route (routerTelemetryHandler
// only calls InboundHandler.HandleInbound for the *pb.Frame_EventForward
// case) — defensive, not expected to trigger in production; logged at WARN
// and dropped rather than panicking, since one malformed dispatch must not
// take down the whole receive path.
func (q *TransportQueue) HandleInbound(frame *pb.Frame) error {
	ef, ok := frame.GetBody().(*pb.Frame_EventForward)
	if !ok {
		q.log.Log("TRANSPORT_QUEUE", fmt.Sprintf("queue %q: ignoring non-EventForward frame on inbound queue", q.name), logger.LevelWarning)
		return nil
	}
	select {
	case q.recvCh <- ef.EventForward.GetPayload():
	default:
		// recvCh saturated — Pop is not draining fast enough. Silent
		// drop + counter, parity with the memory backend's own
		// ErrQueueFull-on-Push behaviour (the memory backend's
		// equivalent overflow signal reaches the SINK's Write call;
		// here there is no sink-side caller to return an error to —
		// the frame arrived asynchronously off the wire — so the
		// counter is the only observable signal, same as
		// SentinelThreatSink's own dropped counter for its analogous
		// "nobody is listening fast enough" case).
		q.dropped.Add(1)
	}
	return nil
}

// Push implements Queue (Flow 004 E4). Valid only in mode "send" or
// "both" — a recv-only queue has no sendCh (q.mode == "recv" never
// allocates one), so ErrNotSupported is returned before the nil-channel
// send would otherwise block forever.
//
// Non-blocking: a full sendCh returns ErrQueueFull immediately (parity
// with SentinelThreatSink.Write's ErrQueueFull handling) rather than
// applying backpressure to the caller — Push is called from pipeline
// sink goroutines that must not stall the pipeline waiting on network
// I/O.
func (q *TransportQueue) Push(ctx context.Context, payload []byte) error {
	if q.mode == "recv" {
		return ErrNotSupported
	}
	if q.closed.Load() {
		return ErrQueueClosed
	}
	select {
	case q.sendCh <- payload:
		return nil
	default:
		q.dropped.Add(1)
		return ErrQueueFull
	}
}

// Pop implements Queue (Flow 004 E5). Valid only in mode "recv" or
// "both" — ErrNotSupported for a send-only queue, mirroring Push's
// mode gate.
//
// Blocks until a payload arrives (delivered by HandleInbound), ctx is
// cancelled, or the queue is closed and drained.
func (q *TransportQueue) Pop(ctx context.Context) ([]byte, error) {
	if q.mode == "send" {
		return nil, ErrNotSupported
	}
	select {
	case payload, ok := <-q.recvCh:
		if !ok {
			return nil, ErrQueueClosed
		}
		return payload, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Len implements Queue (Flow 004 E7): the sum of pending sendCh and
// recvCh items. A nil channel (the mode-gated-off direction) has
// len(nil chan) == 0 in Go, so no mode branching is needed here.
func (q *TransportQueue) Len() int {
	return len(q.sendCh) + len(q.recvCh)
}

// Close implements Queue (Flow 004 E7). Idempotent (closed.CompareAndSwap
// guards against a double-close panic on the channels): cancels q.ctx
// (stopping sendLoop's SendToPeer calls that are mid-flight), closes
// sendCh (draining sendLoop and letting it return), closes recvCh (so a
// blocked Pop returns ErrQueueClosed), and deregisters from the
// transport's inbound router if this queue was ever registered
// (mode "recv" or "both").
func (q *TransportQueue) Close() error {
	if !q.closed.CompareAndSwap(false, true) {
		return nil
	}
	q.cancel()
	if q.sendCh != nil {
		close(q.sendCh)
	}
	if q.recvCh != nil {
		close(q.recvCh)
		q.tr.DeregisterInboundQueue(q.name)
	}
	return nil
}

// Compile-time assertions: TransportQueue implements both Queue (the
// contract every backend in this package satisfies) and
// transport.InboundHandler (the recv-mode registration target). A
// future signature drift in either interface fails the build here
// with a clear message rather than surfacing as a confusing error at
// a distant call site.
var (
	_ Queue                    = (*TransportQueue)(nil)
	_ transport.InboundHandler = (*TransportQueue)(nil)
)
