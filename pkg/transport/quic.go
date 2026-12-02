// Package transport (quic.go): QUIC listener/dialer surface + Transport
// constructor wiring identity, known-nodes, and (later) TLS/TOFU verification.
//
// Q1 shipped the SKELETON:
//
//   - Config + PeerConfig structs (preliminary; K1 extends with defaults
//     and validation helpers).
//   - Transport struct that holds *Identity, *KnownNodes, listen address,
//     peer roster (config-level; R1 converts to *Peer), and a nil
//     *quic.Listener placeholder.
//   - New(cfg Config) (*Transport, error): validates config, loads or
//     generates the Ed25519 identity (D23), loads the known-nodes store.
//   - The QUIC *quic.Listener field is declared but Q1 does NOT call
//     quic.ListenAddr — Listen() lands in Q3 with the TLS/TOFU wiring.
//
// Q2 (this file, additions) ships the TLS/QUIC configuration builders:
//
//   - buildQUICConfig() returns the *quic.Config used by Listen/Dial.
//     Defaults are picked to be defensive (no 0-RTT, sane idle timeouts)
//     and each choice is documented in the method comment.
//   - buildTLSConfig(host) returns a *tls.Config whose self-signed
//     Ed25519 cert is derived from the node's identity (D22: no PKI,
//     no expiry, no chain). The non-naive verification contract is
//     enforced via a custom VerifyPeerCertificate callback that runs
//     the D24 TOFU check (Check / Pin) and returns a hard-reject error
//     on fingerprint mismatch.
//   - verifyPeerCertificate(host) is the verification core: it extracts
//     the Ed25519 public key from the presented cert, computes the
//     "sha256:<hex>" fingerprint, and routes through KnownNodes.Check
//     for the three D24 cases (first-contact / match / mismatch).
//   - buildSelfSignedCert() lazily constructs the x509 cert + TLS cert
//     pair from the node's Ed25519 identity. The cert is cached in
//     t.tlsCert (sync.Once) because the identity is immutable and the
//     cert is byte-identical for every call — no point in re-deriving
//     it on every per-connection buildTLSConfig.
//
// What Q2 does NOT do (later group Q tasks):
//   - Listen / Dial + signed-challenge: Q3.
//   - TOFU hard-reject integration test: Q4.
//
// Architectural note: VerifyPeerCertificate (the standard tls.Config
// callback) does NOT receive the peer host directly. Q2's resolution
// is to make host an explicit parameter of buildTLSConfig — callers
// (Q3's Listen for the server side, Q3's Dial for the client side)
// construct one *tls.Config per connection with the appropriate host
// string baked into a closure passed to VerifyPeerCertificate. This is
// the simplest pattern that scales: no hidden per-Transport state to
// race against, no SNI reliance (our cert is self-signed, SNI is not
// meaningful for trust), and no need to thread a "current peer host"
// through TLS internals. The choice is documented for PROTOCOL.md.
//
// K1 (2026-06-30) ships the Config-with-defaults story and moves
// Config + PeerConfig + validate to config.go (the file-split Q1's
// header deferred to K1). quic.go keeps the Transport runtime
// surface: Transport struct, New, Listen, Dial, Run (K2), and the
// TLS / QUIC config builders. The split keeps the runtime file
// focused on QUIC mechanics; the config file owns defaults,
// env-var resolution, and validation.
//
// K2 (this file) ships the enabled-gate on Transport. Run is the
// public entrypoint the bootstrap calls when transport is enabled;
// when Enabled=false, Run returns immediately without spawning a
// goroutine, opening a listener, or dialing. A fake-listener
// injection point (listenFunc, an unexported field) lets K2's
// regression tests assert the listener construction was skipped
// without standing up a real QUIC socket.
package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	pb "github.com/mr-addams/arx-core/pkg/transport/proto"
)

// ========================== Q3 — protocol-level constants ==========================
//
// alpnArxCoreV2 is the ALPN token used by the QUIC handshake (Task P3,
// Decision S1 of Flow 004).
//
// quic-go requires tls.Config.NextProtos to be non-empty (see
// buildTLSConfig); we advertise a single sentinel value. The
// version-suffixed shape ("arx-core/2") tracks the handshake
// generation: v2 computes the signature and the pairing tag over the
// transcript T (Decision S1), so a v1 peer and a v2 peer cannot agree
// on the same bytes. Because ALPN is negotiated before any challenge
// runs, a v1/v2 mismatch fails at the TLS layer — the mesh cannot be
// upgraded half at a time; every node moves to v2 in the same window.
//
// The value is not operator-tunable in v0.1.0: the protocol
// surface is closed (D29), and exposing this knob now would be
// the kind of "almost meaningful" config that operators edit
// to no effect. K1 may add a Config.ALPN field if a real
// interop need surfaces; until then, the constant is the truth.
const alpnArxCoreV2 = "arx-core/2"

// challengeNonceSize is the byte length of the nonce exchanged
// in the signed-challenge handshake. 32 bytes is the same size
// as a SHA-256 digest and is a comfortable upper bound for a
// per-connection fresh random: collision probability is
// negligible at this width (the birthday bound is 2^128, far
// beyond any plausible replay-attack budget).
const challengeNonceSize = 32

// challengeSignatureSize is the byte length of an Ed25519
// signature (per RFC 8032). The handshake reads exactly this
// many bytes; a short read is a protocol violation and the
// connection is dropped. Using a constant instead of the
// ed25519.SignatureSize alias keeps the value local to the
// transport and self-documenting at call sites.
const challengeSignatureSize = 64

// challengeHMACSize is the byte length of the Flow 006 Decision 2/3 pairing
// HMAC tag (HMAC-SHA256 output). Sent immediately after the Ed25519
// signature in the same challenge-response write, so the reader always
// consumes exactly challengeSignatureSize+challengeHMACSize bytes.
const challengeHMACSize = 32

// handshakeTimeout bounds the entire mutual-challenge exchange
// (runMutualChallenge). Without a deadline an unauthenticated
// connection can stay open indefinitely: our own KeepAlivePeriod
// (10s) keeps acking the peer's keepalive traffic, which prevents
// quic-go's MaxIdleTimeout from ever firing on a peer that completed
// TLS but never speaks the challenge protocol. A package-level var
// (not a const) so a test can shrink it (H3 of Flow 004).
var handshakeTimeout = 10 * time.Second

// maxPendingHandshakes caps how many QUIC connections may be
// simultaneously undergoing runMutualChallenge at once. A connection
// over this cap is closed immediately on accept, before it costs a
// goroutine or a challenge round trip — bounds the resource an
// unauthenticated flood of connections (each individually bounded by
// handshakeTimeout, H3) can hold at once. A var (not const) so a test
// can shrink it.
var maxPendingHandshakes = 64

// ========================== Transport ==========================

// Transport is the public sentinel-transport handle: the single object
// the bootstrap holds when transport is enabled. It owns the
// long-lived collaborators (identity, known-nodes) and the runtime
// state (the QUIC listener, the peer roster).
//
// Concurrency: Q1 does not start any goroutine. The struct is
// plain-data plus a single *quic.Listener; later Q-task methods
// (Listen, Dial) will take the listener lock when they need to. Q1
// itself is safe to construct and then hand to multiple readers
// provided they do not mutate the listener field.
type Transport struct {
	// enabled is the cached value of cfg.Enabled from New. Stored
	// separately (rather than re-reading cfg each time) because
	// Transport does not keep the *Config after construction —
	// New copies the fields it needs into the struct, and the
	// Enabled flag is one of those fields. The K2 Run method
	// reads this field on every call to decide whether to early-
	// return; the K2 regression test asserts the field is the
	// one and only signal that gates the runtime start.
	enabled bool

	// listenFunc is the unexported listener-construction injection
	// point used by K2's regression tests to assert the disabled
	// path does NOT construct a listener. Production code never
	// overrides it: New() sets it to the package-level
	// defaultListenFunc, which is the real quic.ListenAddr call
	// the same way the Q3 Listen path uses it.
	//
	// Signature: func(ctx, *Transport) (*quic.Listener, error).
	// The *Transport is the first arg (not a method receiver)
	// because the field type is a plain func value, not a method
	// value. A method value "t.defaultListenFunc" would be the
	// Go-idiomatic alternative, but a method on *Transport would
	// need to be exported or have a non-standard name, both of
	// which leak the test injection point into the public API.
	// The plain-func shape is the additive surface that keeps
	// the test override one-liner-friendly:
	//
	//	tr.listenFunc = func(_ context.Context, _ *Transport) (*quic.Listener, error) {
	//	    called = true
	//	    return nil, errors.New("not bound")
	//	}
	//
	// Why a function field rather than a *quic.Listener field:
	// the K2 gate is "no listener construction when disabled" —
	// to assert that, the test needs to observe the CONSTRUCT call
	// (the moment quic.ListenAddr is invoked, the OS socket is
	// bound), not just the eventual Listener struct. A function
	// field is the minimum surface that lets a test install a
	// spy that records the call without standing up a real UDP
	// socket.
	//
	// Concurrency: listenFunc is set once in New and never mutated
	// afterwards. Run reads it without a lock; tests that override
	// it must do so before calling Run.
	listenFunc func(ctx context.Context, t *Transport) (*quic.Listener, error)

	// identity is this node's Ed25519 self-signed identity (D23).
	// Never nil after a successful New.
	identity *Identity

	// known is the TOFU known-nodes store (D24). Never nil after
	// a successful New.
	known *KnownNodes

	// pairingSecret is the Flow 006 Decision 2 mesh-wide admission
	// secret, copied from Config.PairingSecret at New. Read-only after
	// construction; used by runMutualChallenge to compute/verify the
	// pairing HMAC tag on first contact with a peer.
	pairingSecret string

	// securityCallbacks is the Flow 006 Decision 5 nil-safe hook set.
	// nil until WithSecurityCallbacks is called; every invocation site
	// nil-checks both this field and its func member before calling.
	securityCallbacks *SecurityCallbacks

	// rateLimiter is the Flow 006 Decision 4 two-tier connection-rate
	// limiter, built from Config.RateLimit at New. Never nil after a
	// successful New (an empty RateLimitConfig still produces a
	// rateLimiter whose methods are no-ops — see rate_limit.go), so
	// call sites never need a nil check on this field itself.
	rateLimiter *rateLimiter

	// connWG tracks every in-flight handleAcceptedConn goroutine spawned
	// by the accept loop (both Listen's own loop and acceptLoop). Before
	// this field existed, "the accept loop returned" and "every accepted
	// connection has finished its handshake/dispatch and closed" were
	// two DIFFERENT events — the accept loop's own return only proved
	// the former, since each accepted conn is handled by a fire-and-
	// forget goroutine with no lifecycle tracking. That gap was
	// harmless in production (nothing waited on it) but surfaced as an
	// intermittent test flake: a test's t.TempDir() cleanup could race
	// a still-in-flight per-connection goroutine writing to known-nodes
	// in that same directory. connWG closes the gap: Listen/acceptLoop
	// now call Wait() after the loop exits, so a caller who waits for
	// Listen/Run to return gets a genuine "everything this listener
	// spawned has finished" guarantee, not just "stopped accepting new
	// connections."
	connWG sync.WaitGroup

	// pendingHS is the pending-handshake slot pool: a buffered channel used
	// as a semaphore (one send per claimed slot, one receive per release),
	// sized to maxPendingHandshakes. It bounds how many connections can be
	// inside runMutualChallenge at the same time — see maxPendingHandshakes
	// for why that bound is needed.
	//
	// Contract: a non-blocking send claims a slot, a receive releases it.
	// The claim lives in the accept loop (select with a default branch, so an
	// over-cap connection is rejected rather than queued behind the pool),
	// the release lives in handleAcceptedConn immediately after
	// runMutualChallenge returns, so no slot is held across the dispatch loop.
	//
	// nil-safe: the channel is created by ensurePendingHandshakePool at the
	// start of every accept path (acceptLoop and Listen's own loop) before any
	// handleAcceptedConn goroutine is spawned, so a claim or a release can
	// never see a nil channel (which would block forever). The field itself is
	// not locked: it is written once, before the first goroutine that can read
	// it, and never rewritten after that.
	pendingHS chan struct{}

	// listen is the resolved QUIC bind address (D22). K1's
	// applyDefaults step fills in env-var / built-in defaults
	// before this field is set, so by the time the Transport is
	// constructed, t.listen is the final, validated value. Q3's
	// Listen calls quic.ListenAddr(t.listen, ...).
	listen string

	// peers is the config-level peer roster (D25, R1). Q1 holds
	// the config slice; R1 converts it into a []Peer with state
	// and a separate field. Keeping the config slice here (rather
	// than throwing it away) makes "re-read config and rebuild"
	// a future option without re-asking the operator for the
	// peer list.
	peers []PeerConfig

	// strictPeerAllowlist mirrors Config.StrictPeerAllowlist (Decision S9
	// of Flow 004), copied from cfg in New. Not read yet — AL3 (a later
	// task) uses it to gate the inbound fingerprint check in
	// runMutualChallenge before the challenge handshake runs.
	strictPeerAllowlist bool

	// roster is the RUNTIME peer roster, keyed by host (Flow 004
	// F3 finding): RosterFromConfig(t.peers) builds a []*Peer, but
	// Run previously discarded it as a local variable once the
	// per-peer goroutines started — leaving no way for SendToPeer
	// to look up a live *Peer (and its send-channel) by host. Run
	// populates this map right after building the roster slice,
	// under rosterMu; SendToPeer reads it the same way. nil until
	// Run is called (or after Run returns), which SendToPeer
	// reports as ErrTransportNotRunning rather than a nil-map
	// lookup silently returning "not found".
	roster map[string]*Peer

	// rosterMu guards roster. Run is the sole writer (populate on
	// start, clear on exit); SendToPeer is the reader. RWMutex
	// because SendToPeer calls are expected to be far more
	// frequent than the two Run-side writes per Transport
	// lifetime.
	//
	// AddPeer/RemovePeer (HP-B1) will also write through this lock, and the
	// roster fields declared below are guarded by it — one lock for the
	// roster and its lifecycle state, so a caller never has to order two
	// locks against each other.
	rosterMu sync.RWMutex

	// rosterCancel holds each running peer's context.CancelFunc, keyed by
	// Host — the mechanism RemovePeer uses to stop one peer's run loop
	// without affecting any other (Decision 1 of Flow 004). Written under
	// rosterMu in lockstep with roster: every Host present in roster during
	// runStateRunning has a matching entry here.
	rosterCancel map[string]context.CancelFunc

	// runCtx is the ctx Run was called with, captured once under rosterMu
	// right after the enabled-gate check. AddPeer derives a hot-added
	// peer's own per-peer ctx from this (context.WithCancel(t.runCtx)) so
	// it is cancelled automatically when Run's own ctx is (Decision 1/2 of
	// Flow 004).
	runCtx context.Context

	// peerWG tracks every peer.run goroutine — both the ones Run spawns at
	// startup and any AddPeer spawns later — so Run's shutdown path can
	// wait for all of them to actually exit before returning (Decision 2
	// of Flow 004). Replaces the old fixed-capacity peerDone channel, which
	// could not represent a peer added after Run started.
	peerWG sync.WaitGroup

	// state tracks runState (above). Written under rosterMu by Run only
	// (runStateRunning at start, runStateStopped at shutdown); read under
	// rosterMu by AddPeer/RemovePeer to decide which of the three
	// lifecycle branches applies (Decision 10 of Flow 004).
	state runState

	// inbound is the Flow 004 C1 receive-side router table: queue_name
	// -> InboundHandler. Populated by RegisterInboundQueue (a
	// TransportQueue, Group E, registers itself here for its
	// configured name), read by routerTelemetryHandler on every
	// incoming EventForward frame to find where to deliver it. nil
	// until the first RegisterInboundQueue call — unlike roster,
	// this map is NOT tied to Run's lifecycle: registration can
	// happen before or after Run starts (a TransportQueue may be
	// constructed by the product's bootstrap in either order), so
	// lazy-init on first use is the correct contract, not a Run-time
	// populate/clear pair.
	inbound map[string]InboundHandler

	// inboundMu guards inbound, unknownQueueDrops, and
	// unknownQueueWarnAt — the three maps together form the receive-
	// side router's state. One mutex for all three (rather than a
	// separate lock per map) because C1a's recordUnknownQueueDrop
	// always touches the drop-counter maps in the same critical
	// section as a lookupInbound miss, and giving them independent
	// locks would buy no real concurrency (the router already
	// serialises per-frame dispatch through DispatchStream's
	// per-stream goroutine) at the cost of a second lock to reason
	// about.
	inboundMu sync.RWMutex

	// unknownQueueDrops counts frames dropped because their
	// EventForward.queue_name matched no registered InboundHandler
	// (Flow 004 C1a, per Konstantin's OQ2 decision: this drop is an
	// operator misconfiguration, not a silent/expected condition
	// like a v1-legacy frame, so it MUST be observable — D-3's
	// "threat events cannot be lost silently" principle). Keyed by
	// queue_name so a specific mismatch (e.g. a typo'd name) is
	// diagnosable rather than folded into one opaque total. Pointer
	// values so UnknownQueueDrops() can hand back a snapshot without
	// copying an atomic.Int64 by value (which would race the copy
	// itself).
	unknownQueueDrops map[string]*atomic.Int64

	// unknownQueueWarnAt is the per-queue_name rate-limit clock for
	// the WARN log recordUnknownQueueDrop emits. Without rate-
	// limiting, a misconfigured sender retrying at wire speed would
	// flood the log; capping at one WARN per name per 30s keeps the
	// signal actionable (see recordUnknownQueueDrop) while the
	// counter (unknownQueueDrops) still tracks every single drop for
	// operators who scrape metrics instead of tailing logs.
	unknownQueueWarnAt map[string]time.Time

	// listener is the QUIC listener returned by quic.ListenAddr.
	// nil until Listen (Q3) is called. Declared here as a typed
	// field — not as a `any` or as a function-local — so future
	// Q-tasks can take its address under a mutex and so Q1 can
	// prove the "nil until Listen" property with a test.
	listener *quic.Listener

	// listenerMu guards the listener field. Q3's Listen writes
	// it once; a future Close would need to coordinate with
	// in-flight accept loops. For Q3 the lock is taken briefly
	// during Listen (and is uncontented in normal use), but
	// declaring it now is cheaper than retrofitting the struct
	// later when a real teardown path lands.
	listenerMu sync.Mutex

	// tlsCert is the cached self-signed Ed25519 TLS certificate
	// (Q2). Built lazily on the first call to buildTLSConfig
	// (initiated by Q3's Listen / Dial). The certificate is a
	// pure function of the immutable *Identity, so caching once
	// is correct: subsequent calls get a byte-identical cert
	// without paying the x509 marshalling cost on every per-
	// connection TLS config build.
	tlsCert *tls.Certificate

	// tlsCertOnce guards the lazy build of tlsCert. We use
	// sync.Once (not a mutex with a bool flag) because the
	// construction is a one-shot "first caller wins, others
	// observe the populated field" — exactly the primitive
	// sync.Once is designed for. Q1's Transport construction
	// does not initialise this field; it stays at the zero
	// value and Do() triggers the build on first use.
	tlsCertOnce sync.Once

	// logger is the structured logger used by the transport for
	// security-relevant events (TOFU mismatch, signed-challenge
	// failure). Defaults to DiscardLogger() in New so production
	// code with no injected logger emits zero log output. Tests
	// inject a capture logger via WithLogger to assert the
	// contract (D24 §2 "operator alert" — both fingerprints
	// emitted; D23 §4 "signed challenge rejects forged key" —
	// error log emitted on verification failure).
	//
	// The interface lives in protocol.go so protocol.go and
	// quic.go can share a single Logger surface; protocol.go
	// uses Warnf (version-mismatch drops), quic.go uses Errorf
	// (security events). The capture logger in the test files
	// implements both.
	logger Logger

	// challengeSigner is a TEST INJECTION POINT for the signed-
	// challenge engine. When non-nil, runMutualChallenge uses this
	// identity to sign its OWN challenge responses instead of
	// t.identity. Production code never sets this field — it
	// always remains nil, and the engine falls back to t.identity.
	//
	// The Q4 forged-key integration test sets it to a different
	// *Identity so the server presents one cert (built from
	// t.identity) but signs challenges with a different key,
	// exercising the runChallengeOutbound → VerifyChallenge
	// failure path through a real Dial → Listen loop. Without
	// this injection point there is no way to construct the
	// "honest cert + wrong priv key" attacker scenario without
	// reaching into the package's unexported identity field.
	//
	// NOT a production knob. Do NOT expose via Config; do NOT
	// document in README / PROTOCOL / OPERATIONS. The only
	// caller is newTestTransportWithChallengeSigner in quic_test.go.
	challengeSigner *Identity
}

// Sentinel errors for the Flow 004 send-half (SendToPeer / sendLoop).
// Declared as package-level vars (not ad hoc fmt.Errorf strings) so a
// caller can errors.Is-match the specific failure mode — e.g. a
// TransportQueue distinguishing "peer offline, keep counting drops"
// (ErrPeerUnavailable / ErrPeerBufferFull) from "wire-up bug, this
// should never happen in production" (ErrUnknownPeer / ErrTransportNotRunning).
//
// The block also carries the hot-peer-reload roster error (ErrPeerAlreadyExists,
// Decision 3 of Flow 004): it belongs to the same family because a caller that
// distinguishes wire-up bugs from normal conditions needs to match it with
// errors.Is in exactly the same way.
var (
	// ErrTransportNotRunning is returned by SendToPeer when called
	// before Run has populated the roster, or after Run has
	// returned (roster cleared). Distinct from ErrUnknownPeer: this
	// is a caller-side lifecycle bug (calling SendToPeer on a
	// Transport that was never started, or one that already shut
	// down), not a missing peer entry.
	ErrTransportNotRunning = errors.New("transport: SendToPeer: transport is not running")

	// ErrUnknownPeer is returned by SendToPeer when peerHost does
	// not match any entry in the configured peer roster (Config.Peers).
	ErrUnknownPeer = errors.New("transport: SendToPeer: unknown peer host")

	// ErrPeerAlreadyExists is returned by AddPeer when the given Host is
	// already present in the roster (Decision 3 of Flow 004).
	ErrPeerAlreadyExists = errors.New("transport: AddPeer: peer already exists")

	// ErrPeerUnavailable is returned by SendToPeer when the peer is
	// known but not currently connected (idle or in backoff — no
	// live lanes). Also returned to any sendJob still queued when
	// its peer's connection drops mid-flight (peer.run closes every
	// lane on redial). This is the normal "peer is down right now"
	// condition, not a wire-up bug.
	ErrPeerUnavailable = errors.New("transport: SendToPeer: peer is not connected")

	// ErrPeerBufferFull is returned by SendToPeer when the peer is
	// connected but its per-peer send buffer (sendBufferSize) is
	// saturated — the sendLoop goroutine is not draining fast
	// enough (or the QUIC connection itself is backpressured).
	// Parity with queue.ErrQueueFull: the caller (typically
	// TransportQueue) counts this as a drop rather than blocking.
	ErrPeerBufferFull = errors.New("transport: SendToPeer: peer send buffer is full")

	// ErrAlreadyRegistered is returned by RegisterInboundQueue when
	// name is already registered (Flow 004 C1). Distributed NCS v0
	// is one queue_name -> one InboundHandler; a second registration
	// under the same name is a wire-up bug (e.g. two TransportQueue
	// instances configured with the same name), not something the
	// router should silently overwrite — an overwrite would make
	// frames intended for the first registrant vanish into the
	// second one instead.
	ErrAlreadyRegistered = errors.New("transport: RegisterInboundQueue: name already registered")
)

// runState tracks Transport's lifecycle relative to Run (Decision 10 of
// Flow 004). Needed because AddPeer/RemovePeer must distinguish "never
// started" (append to t.peers, Run will pick it up) from "already
// stopped" (ErrTransportNotRunning) — a plain nil check on t.roster
// cannot tell these two apart.
type runState int

const (
	// runStateNotStarted is the zero value: Run has never been called.
	runStateNotStarted runState = iota
	// runStateRunning is set by Run right after the enabled-gate check,
	// under rosterMu, before the peer roster is built.
	runStateRunning
	// runStateStopped is set by Run's shutdown path, under rosterMu,
	// before peerWG.Wait() is called.
	runStateStopped
)

// sendJob is one outbound frame queued on one of a Peer's lanes, plus
// the channel sendLaneLoop uses to report the outcome back to the
// caller of SendToPeer. ackCh is always buffered (capacity 1) so
// sendLaneLoop's send never blocks even if SendToPeer's caller has
// already given up on ctx
// cancellation and stopped reading.
type sendJob struct {
	frame *pb.Frame
	ackCh chan error
}

// sendBufferSize is the per-peer outbound send buffer depth (D-2). It
// is deliberately smaller than a TransportQueue's DefaultBufferSize
// (1000) — the queue-side buffer is the primary shock absorber for a
// burst of Push calls; sendBufferSize is a second, tighter buffer
// specifically for frames already accepted by a Peer's sendLoop but not
// yet written to the wire. Not configurable in v0 (Karpathy #2:
// simplicity first, no premature per-deployment tuning knob).
const sendBufferSize = 100

// processMonotonicEpoch is a fixed reference point captured once at
// package init, used to derive a monotonic_clock_ms value for
// outbound frames (Heartbeat's D-5 sender is the first real producer,
// Ping/Pong's sender is a future flow). time.Since(processMonotonicEpoch)
// reads Go's internal monotonic clock reading (attached to every
// time.Time by runtime.nanotime, per the time package's docs) rather
// than wall-clock time — exactly the "does not jump backwards, delta-
// measurement only" contract every monotonic_clock_ms field in
// PROTOCOL.md documents. A plain time.Now().UnixMilli() would be
// wrong here: UnixMilli strips the monotonic reading and returns
// wall-clock milliseconds, which CAN jump (NTP step, manual clock
// change) — precisely what these fields promise the receiver they
// will not do.
var processMonotonicEpoch = time.Now()

// New constructs a Transport from cfg.
//
// Steps (Q1 + K1):
//
//  1. Resolve defaults and env-var overrides via applyDefaults
//     (K1). The result is a Config whose Listen field has been
//     filled in from the env or the built-in loopback default
//     when the operator did not set it explicitly.
//  2. Validate the resolved config via Validate (K1). The
//     Enabled=false short-circuit means a zero-value Config is
//     valid; the Enabled=true branch enforces IdentityPath /
//     KnownNodesPath / Listen / Peers[].Host non-empty.
//  3. If Enabled is true, load the Ed25519 identity from
//     cfg.IdentityPath. If the file does not exist, generate
//     a new identity and Save it to the same path. If the file
//     exists but is unreadable / wrong-sized, return the error
//     from Load (D23 §2 — "fails loudly"). If Enabled is false,
//     SKIP the identity load entirely — the disabled Transport
//     is a no-op and must not write to disk (the K2 D21 gate
//     is "no side effects when disabled", and writing node.key
//     is a side effect).
//  4. If Enabled is true, construct the TOFU known-nodes store
//     via NewKnownNodes (which loads from disk if the file
//     exists, returns empty otherwise — first-start is a normal
//     state, not an error, per tofu.go T1). If Enabled is false,
//     skip the store construction.
//
// Q1 does NOT:
//   - Open any network socket (D21 disabled-by-default: a
//     successfully-constructed Transport has zero goroutines,
//     zero sockets, zero listeners).
//   - Call quic.ListenAddr. The listener field stays nil until
//     Q3's Listen.
//   - Start Run. New is the "construct the runtime" step; Run
//     is the "start the runtime" step (K2). When Enabled=false,
//     the caller (bootstrap) is expected to either skip Run
//     entirely or call Run and have it return immediately — the
//     K2 regression tests cover both shapes.
//
// Error contract: a non-nil return is a hard failure; the
// caller (bootstrap) MUST NOT use a partially-constructed
// Transport. To enforce that, New is the only constructor and
// there is no public struct literal — the field types include
// unexported ones, so a caller cannot build a Transport
// without going through New anyway.
func New(cfg Config) (*Transport, error) {
	// K1: apply defaults (env > built-in) BEFORE validation.
	// The order matters: Validate checks Listen is non-empty
	// when Enabled is true, and applyDefaults is what fills in
	// the Listen value when the operator did not. Validating
	// the un-defaulted config would produce a spurious
	// "Listen is required" error on a config that would have
	// been valid after env-var resolution.
	resolved := applyDefaults(cfg)
	if err := resolved.Validate(); err != nil {
		return nil, err
	}

	// Disabled short-circuit: a zero-value Config (Enabled=false)
	// skips both the identity load and the known-nodes
	// construction. This is the D21 promise: a disabled Transport
	// has no side effects, no on-disk artefacts, no goroutines.
	// Skipping the load here is what makes the K2 regression
	// test's "no node.key file was written" assertion possible
	// (the test runs from a temp dir with no node.key, and
	// after New the temp dir still has no node.key).
	if !resolved.Enabled {
		return &Transport{
			enabled:    false,
			listenFunc: defaultListenFunc,
			// identity left nil — a disabled Transport is
			// never asked for its identity.
			// known left nil — a disabled Transport is
			// never asked for its known-nodes.
			// listen left empty — a disabled Transport
			// never binds a listener.
			// peers left nil — a disabled Transport
			// never iterates the peer roster.
			logger: DiscardLogger(),
			// rateLimiter is still constructed (cheap, no I/O)
			// so the "never nil" field contract holds even for
			// a disabled Transport — a disabled Transport never
			// calls its methods, but a nil field would be a
			// footgun for any future code path that forgets to
			// check t.enabled first.
			rateLimiter: newRateLimiter(RateLimitConfig{}),
		}, nil
	}

	// Load or generate the identity. Load returns an error for
	// "exists but unreadable / wrong size"; we propagate that
	// directly. os.IsNotExist is the only error we treat as
	// "first start, generate".
	identity, err := loadOrGenerateIdentity(resolved.IdentityPath)
	if err != nil {
		return nil, fmt.Errorf("transport: load identity: %w", err)
	}

	// TOFU store. NewKnownNodes itself swallows a parse error
	// (see its godoc); New() immediately calls Load() to surface
	// it here instead, so a malformed file fails fast at
	// construction rather than silently running with an empty
	// trust store (Decision H1 of Flow 004).
	known := NewKnownNodes(resolved.KnownNodesPath)
	if err := known.Load(); err != nil {
		return nil, fmt.Errorf("transport: load known-nodes: %w", err)
	}

	return &Transport{
		enabled:    resolved.Enabled,
		listenFunc: defaultListenFunc,
		identity:   identity,
		known:      known,
		listen:     resolved.Listen,
		peers:      slices.Clone(resolved.Peers), // HP-C2: clone so a caller
		// mutating cfg.Peers after New cannot alias t.peers (mirror of
		// Peers() snapshot on the way out).
		strictPeerAllowlist: resolved.StrictPeerAllowlist, // Decision S9 of Flow 004 — not read yet (AL3)
		pairingSecret:       resolved.PairingSecret,
		rateLimiter:         newRateLimiter(resolved.RateLimit),
		// listener left nil — Q3's Listen fills it in.
		// logger defaults to DiscardLogger() so a production
		// caller that never injects a logger has zero log
		// output. The Q4 hard-reject / forged-key tests
		// override via WithLogger to capture and assert the
		// operator alert.
		logger: DiscardLogger(),
	}, nil
}

// defaultListenFunc is the production listener-construction
// function stored on Transport.listenFunc by New. It is the
// real quic.ListenAddr call (using the Transport's resolved
// listen address and TLS / QUIC configs) extracted into a
// function so K2's regression tests can override
// Transport.listenFunc with a recording stub.
//
// The function takes the *Transport by value rather than as a
// method receiver because the function-field type is a plain
// "func(ctx) (*quic.Listener, error)" — a method on *Transport
// would not satisfy that signature (it would be
// "(*Transport).Listen(ctx) (...)", an extra receiver).
// Passing the receiver as the first argument keeps the
// signature uniform with the test-override shape, so a test
// can install a stub like
//
//	listenFunc: func(ctx context.Context) (*quic.Listener, error) {
//	    // record the call and return
//	}
//
// without an adapter.
func defaultListenFunc(ctx context.Context, t *Transport) (*quic.Listener, error) {
	// Builds the per-listener *tls.Config the same way Q3's Listen does
	// (with the per-connection GetConfigForClient hook that installs
	// the host-baked VerifyPeerCertificate closure).
	tlsConf := t.buildTLSConfig("")
	tlsConf.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		host := ""
		if info.Conn != nil {
			host = info.Conn.RemoteAddr().String()
		}
		return t.buildTLSConfig(host), nil
	}

	// Flow 006 Decision 4: bind the UDP socket ourselves and hand it to
	// quic.Transport (rather than the quic.ListenAddr convenience
	// wrapper, which binds internally and does not expose
	// VerifySourceAddress at all). This is the pre-handshake Tier 1 rate-
	// limit gate — see rate_limit.go for the full two-tier design.
	udpAddr, err := net.ResolveUDPAddr("udp", t.listen)
	if err != nil {
		return nil, fmt.Errorf("transport: Listen: resolve %q: %w", t.listen, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("transport: Listen: net.ListenUDP(%q): %w", t.listen, err)
	}

	qt := &quic.Transport{
		Conn:                conn,
		VerifySourceAddress: t.rateLimiter.verifySourceAddress,
	}
	listener, err := qt.Listen(tlsConf, t.buildQUICConfig())
	if err != nil {
		return nil, fmt.Errorf("transport: Listen: quic.Transport.Listen(%q): %w", t.listen, err)
	}

	// We do NOT store listener on t here. Storing happens in
	// Run after a successful return, so the K2 "did Run
	// construct a listener" assertion can use the
	// listenFunc-call observation as its primary signal and
	// the t.listener field check as a secondary one.
	_ = ctx
	return listener, nil
}

// loadOrGenerateIdentity returns the identity stored at path, or — if
// the file does not exist — generates a new identity, writes it to
// path, and returns it.
//
// The function is the single point where the D23 "generate on first
// start" policy is implemented. It is split out of New so the policy
// is testable in isolation and so the error-wrapping is consistent
// (every path returns a *Transport-shaped error with a clear prefix).
//
// Failure modes:
//
//   - path's parent dir does not exist: os.CreateTemp will fail at
//     Save() with a clear message. validate() already rejected this
//     case, so the only way to reach here is a TOCTOU race between
//     validate and Save — extremely unlikely, surfaces a confusing
//     error. Acceptable: validate catches the common case.
//   - existing file is unreadable: Load returns the error, we wrap.
//   - existing file is wrong size: Load returns the error, we wrap.
//   - Save (after a fresh generation) fails: we wrap, no half-state
//     is left behind because Generate is in-memory until Save
//     succeeds.
func loadOrGenerateIdentity(path string) (*Identity, error) {
	if _, err := os.Stat(path); err == nil {
		// File exists — load it. Load() does the 64-byte-size
		// check and the public-key recomputation; any failure
		// here is operator-actionable (file permissions,
		// corruption, wrong format).
		id, err := Load(path)
		if err != nil {
			return nil, fmt.Errorf("load existing identity: %w", err)
		}
		return id, nil
	} else if !os.IsNotExist(err) {
		// Stat error other than "not exist" (perm denied, IO
		// error, etc.). Treat as fatal: the operator needs to
		// know the path is unusable, not "generate a new key
		// in a different location".
		return nil, fmt.Errorf("stat identity file: %w", err)
	}

	// First-start: generate, save, return. If Save fails, return
	// the error and leave no identity file behind — Generate is
	// pure in-memory, so there is nothing to roll back, and the
	// next call to New will retry the generation (the path is
	// still absent).
	id, err := Generate()
	if err != nil {
		return nil, fmt.Errorf("generate new identity: %w", err)
	}
	if err := id.Save(path); err != nil {
		return nil, fmt.Errorf("save new identity: %w", err)
	}
	return id, nil
}

// Identity returns the node's Ed25519 identity. Useful for tests
// (asserting the loaded/generated fingerprint) and for the Q2/Q3
// TLS config builder (which needs the public key to build a
// self-signed cert).
//
// Returning the *Identity (rather than e.g. the fingerprint alone)
// is intentional: the TLS builder needs the public key, the
// handshake needs the private key for the signed challenge, and
// giving each caller a typed accessor would scatter the
// indirection. The returned *Identity is still read-only by
// convention — no public method mutates it.
func (t *Transport) Identity() *Identity {
	return t.identity
}

// KnownNodes returns the TOFU known-nodes store. The Q2 TLS
// callback will call Check on this; the Q3 handshake may call
// Pin on first contact.
func (t *Transport) KnownNodes() *KnownNodes {
	return t.known
}

// ListenAddr returns the configured QUIC bind address. Stored
// verbatim; Q3's Listen method calls quic.ListenAddr with this.
// Empty string means "not configured" — Q3 will treat that as
// a configuration error at Listen time, not here, so a New
// that only wants to inspect identity/tofu can succeed with
// an empty Listen.
func (t *Transport) ListenAddr() string {
	return t.listen
}

// Peers returns a snapshot copy of the config-level peer roster
// (Decision 13 of Flow 004). The result is independent of
// Transport's internal state — mutating the returned slice has no
// effect on t.peers, and t.peers may already differ by the time
// the caller inspects the result (AddPeer/RemovePeer run
// concurrently). This is a config-level view (PeerConfig), not the
// runtime roster (*Peer) — see Run for that.
func (t *Transport) Peers() []PeerConfig {
	t.rosterMu.RLock()
	defer t.rosterMu.RUnlock()
	return slices.Clone(t.peers)
}

// ========================== K2 — Run (enabled-gate) ==========================
//
// K2 ships the public entrypoint that connects the K1 Config layer
// to the Q3 Listen / R2 peer-run runtime: Transport.Run(ctx) error.
//
// The D21 promise: when transport is disabled, the bootstrap can
// call Run on a zero-value Config and get a no-op. The promise is
// PROVABLE — a regression test (TestRunDisabledCreatesNoGoroutine
// and friends) observes the runtime via runtime.NumGoroutine and
// the listenFunc spy, and asserts both are quiet.
//
// Enabled=false contract:
//
//   - Run returns nil immediately, before any goroutine, before
//     any listener construction, before any dial.
//   - The Transport constructed by New is still usable for
//     inspection: Identity(), KnownNodes(), ListenAddr(), Peers()
//     are all live (they return the data New loaded). The only
//     thing Run does when disabled is "do not start the runtime".
//
// Enabled=true contract:
//
//   - Run validates the resolved state is still usable (defence-
//     in-depth: New already validated, but a future caller might
//     mutate t.listen or t.peers between New and Run — the
//     re-check makes those mutations loud failures).
//   - Run calls listenFunc to bind the UDP socket, stores the
//     resulting *quic.Listener on t.listener, and starts the
//     Q3 accept loop in a goroutine.
//   - Run builds the peer roster via RosterFromConfig, wires
//     t.Dial as the dialer on each *Peer, and starts a
//     peer.run goroutine per peer.
//   - Run blocks until ctx is cancelled, then returns nil.
//     The listener is closed by the Q3 accept loop on ctx cancel;
//     the peer goroutines exit when their dial/dispatch
//     operations observe ctx.Done().
//
// Architectural notes:
//
//   - listenFunc is the K2 injection point. Production wires it
//     to defaultListenFunc in New; tests override it with a
//     recording stub. Run calls listenFunc only on the Enabled=true
//     path; the disabled path never invokes it (the K2 regression
//     test asserts the spy was not called).
//
//   - D25 forbids live peer reconfiguration. Run builds the
//     roster once at startup; adding or removing peers requires
//     process restart. A future flow task that wants live peer-
//     add wires a separate signal — the dialer field and the
//     roster are not exposed to the operator at runtime in
//     v0.1.0.
//
//     D25 conclusion superseded by Flow 004 Decisions 1–3: live peer add
//     and remove ARE supported at runtime through AddPeer / RemovePeer
//     (HP-D1 / HP-D2). What survives from D25 is only the snapshot rule —
//     Run takes one snapshot of t.peers and builds its roster from it, so
//     a hot add does not retroactively change the roster Run started with.
//     Same note in the peer.go header.

// Run is the K2 enabled-gate entrypoint.
//
// When the Transport was constructed from a Config with
// Enabled=false, Run returns nil immediately without
// spawning any goroutine, constructing any listener, or
// dialing any peer. The disabled path is provably side-
// effect-free; the regression test in config_test.go
// (TestRunDisabledCreatesNoGoroutine) is the security gate
// that proves it.
//
// When Enabled=true, Run starts the QUIC listener
// (via t.listenFunc, overridable in tests) and one
// peer.run goroutine per configured peer. Run blocks
// until ctx is cancelled; on cancel it returns nil
// after the accept loop and peer goroutines have
// torn down via the standard ctx-cancel paths.
//
// "After the peer goroutines have torn down" is HP-B1 (Decision 2 of Flow
// 004): Run joins t.peerWG before returning, so a caller that sees Run return
// knows no peer goroutine is still in-flight — it is not "Run returned while a
// peer is still dialing". The join happens after the per-peer cancel loop, and
// the latency is bounded by whatever step a peer is currently in
// (handshakeTimeout / sleepBackoff), not instant.
//
// D25 conclusion superseded by Flow 004 Decisions 1–3: live peer add and
// remove are supported through AddPeer / RemovePeer. Run's own roster stays a
// single snapshot of t.peers taken at start, so a hot add does not change the
// roster Run itself started with.
//
// Error contract: a non-nil return means the runtime
// failed to start (the listener-construction step
// errored, or the post-construction validation
// rejected an inconsistent state). The disabled
// path ALWAYS returns nil.
func (t *Transport) Run(ctx context.Context) error {
	// D21 enabled-gate. This is the security-critical
	// early return. NOTHING in the runtime starts
	// before this check — no goroutine, no listener,
	// no dial. The K2 regression test asserts this
	// boundary by snapshotting runtime.NumGoroutine
	// before and after the call.
	if !t.enabled {
		return nil
	}

	// HP-B1 (Decision 2 of Flow 004): capture the lifecycle state and the
	// peer roster as one snapshot, under rosterMu, before anything is built.
	//
	// t.runCtx and t.state exist for AddPeer/RemovePeer (HP-D1 / HP-E1, not
	// wired yet): they branch on the run state and derive a hot-added peer's
	// own context from t.runCtx. Both fields must therefore be published at
	// the moment Run starts, not at the moment the first peer dial happens —
	// a caller is allowed to call AddPeer before any peer has connected.
	//
	// peers is the snapshot, not t.peers: Decision 5 puts t.peers under
	// rosterMu and AddPeer/RemovePeer replace the slice while Run is still
	// running, so Run needs one immutable view to validate and build from.
	// Everything below Run's enabled-gate works on `peers` instead of t.peers
	// for that reason.
	// t.roster/t.rosterCancel are made (non-nil, empty) in this SAME
	// critical section as t.state=runStateRunning — not left for the
	// later critical section below that populates them with the startup
	// roster. Before this fix, AddPeer's runStateRunning branch could
	// observe state==runStateRunning with t.roster still nil in the
	// window between these two Lock sections, and its unconditional
	// `t.roster[cfg.Host] = p` would panic on assignment into a nil map
	// (found by TestAddPeerConcurrentSameHostExactlyOneWins, HP-D1).
	// Making them here closes that window: by the time any caller can
	// observe runStateRunning, both maps already exist.
	t.rosterMu.Lock()
	t.runCtx = ctx
	t.state = runStateRunning
	t.roster = make(map[string]*Peer)
	t.rosterCancel = make(map[string]context.CancelFunc)
	peers := slices.Clone(t.peers)
	t.rosterMu.Unlock()

	// Re-validate the runtime state. New already
	// validated the resolved Config, but t.listen and
	// t.peers are exported-ish via the unexported
	// fields — a future caller could mutate them
	// between New and Run. A cheap re-check makes
	// those mutations loud failures rather than
	// "Listen returns a confusing error at line 200".
	//
	// The re-check does NOT re-validate IdentityPath or
	// KnownNodesPath: those are on-disk artefacts that
	// New already resolved, and a missing or moved
	// file is detected at the next operation that
	// touches it (e.g. Pin / Check), not at Run
	// startup. Re-validating the file-system state
	// would also require a disk hit, which is the
	// wrong side-effect profile for a "start the
	// runtime" call. The runtime-relevant checks
	// are: Listen non-empty (we are about to bind it)
	// and Peers[].Host non-empty (we are about to
	// start peer goroutines that would deref an
	// empty host on the first dial).
	//
	// HP-B1: the loop runs over the snapshot `peers`
	// rather than t.peers — the snapshot is what the
	// roster is built from, so validating the live
	// field would validate a slice that could change
	// under the roster build a few lines below.
	if t.listen == "" {
		return fmt.Errorf("transport: Run: Transport.listen is empty; " +
			"this is a wire-up bug (New resolved a non-empty listen)")
	}
	for i, p := range peers {
		if p.Host == "" {
			return fmt.Errorf("transport: Run: Peers[%d].Host is empty; "+
				"this is a wire-up bug (New validated a non-empty host)", i)
		}
	}

	// Build the listener via the injection point.
	// Production calls defaultListenFunc (the real
	// quic.ListenAddr path). The K2 test overrides
	// listenFunc with a recording stub; the disabled
	// path never reaches this call, so the test can
	// assert the stub was not invoked.
	listener, err := t.listenFunc(ctx, t)
	if err != nil {
		return fmt.Errorf("transport: Run: listen: %w", err)
	}

	// Store the listener. listenerMu is the same lock
	// Q3's Listen uses; we are the only writer at this
	// point in the lifecycle (Run is the first thing
	// that fills the field).
	t.listenerMu.Lock()
	t.listener = listener
	t.listenerMu.Unlock()

	// Build the peer roster (R1 helper) and wire the
	// dialer. The dialer is a thin wrapper around
	// t.Dial — Go's method-value-to-interface assignment
	// does not work directly (the func value lacks a
	// named method), so we wrap t in a struct that has
	// a Dial method whose body is `t.Dial(ctx, peer)`.
	// R2's dialer interface signature is
	// Dial(ctx, PeerConfig) (*quic.Conn, error), which
	// matches t.Dial's signature exactly.
	//
	// HP-B1: builds from the snapshot `peers`, not t.peers —
	// the snapshot is what the re-validation above checked,
	// and AddPeer/RemovePeer can replace t.peers at any time
	// after Run starts (Decision 5).
	roster := RosterFromConfig(peers)
	dialWrapper := &transportDialer{t: t}
	for _, p := range roster {
		p.dialer = dialWrapper
	}

	// Populate the RUNTIME roster map (Flow 004 B1 / F3 finding)
	// so SendToPeer has something to look up. This must happen
	// BEFORE the peer.run goroutines start below: SendToPeer could
	// otherwise race a lookup against a peer that has already
	// begun dialing but is not yet in the map. Cleared on Run exit
	// (deferred) so a SendToPeer call after shutdown gets
	// ErrTransportNotRunning instead of stale *Peer entries whose
	// goroutines have already returned.
	//
	// HP-B1 (Decision 1 / 2 of Flow 004): the same critical section also
	// publishes rosterCancel and the per-peer contexts. Every entry must be
	// created exactly once here — RemovePeer looks up a peer's CancelFunc by
	// Host, so a cancel created outside this lock could be lost or doubled.
	// Each peerCtx is a child of Run's own ctx argument (not t.runCtx): they
	// are the same context at this point, but the child relationship is what
	// makes cancelling Run's ctx cascade to every peer.
	//
	// peerCtxs is a local map only: the goroutine loop below needs the
	// per-host context after this critical section ends, and re-reading
	// t.rosterCancel under the lock per goroutine would re-enter the lock
	// on the hot path.
	//
	// peerCancels is the shutdown snapshot of the same CancelFuncs. It is
	// captured inside the critical section so the deferred block can run the
	// cancel loop before it clears t.rosterCancel — reading the field after the
	// assignments would dereference a nil map.
	// t.roster/t.rosterCancel are NOT re-made here (fix for the nil-map
	// race above): they already exist, made empty in the earlier critical
	// section that set t.state=runStateRunning. Re-making them here would
	// silently drop any entry AddPeer managed to insert in the window
	// between that section and this one.
	t.rosterMu.Lock()
	peerCtxs := make(map[string]context.Context, len(roster))
	peerCancels := make([]context.CancelFunc, 0, len(roster))
	for _, p := range roster {
		peerCtx, cancel := context.WithCancel(ctx)
		t.roster[p.Host()] = p
		t.rosterCancel[p.Host()] = cancel
		peerCtxs[p.Host()] = peerCtx
		peerCancels = append(peerCancels, cancel)
	}
	t.rosterMu.Unlock()

	// Shutdown (Decision 10 of Flow 004), strict order: cancel → Lock → the
	// three assignments → Unlock → Wait. Wait is deliberately OUTSIDE the critical
	// section: peerWG.Wait() blocks until every peer goroutine returns, and a
	// peer goroutine can be blocked on a rosterMu read — holding the lock
	// across Wait would deadlock. The assignments happen before Wait so that
	// any caller observing the roster during the wait sees a closed roster,
	// not a half-deconstructed one.
	//
	// The cancel loop is ahead of the critical section and is the only way this
	// path makes a peer exit: a peer parked inside a long Dial (default
	// handshakeTimeout = 10s) only observes cancellation, so Run would block in
	// Wait until the dial timeout otherwise. It runs on the local snapshot,
	// outside rosterMu, for the same reason the comment above gives.
	defer func() {
		for _, cancel := range peerCancels {
			cancel()
		}
		t.rosterMu.Lock()
		t.roster = nil
		t.rosterCancel = nil
		t.state = runStateStopped
		t.rosterMu.Unlock()
		t.peerWG.Wait()
	}()

	// Start the Q3 accept loop in a goroutine. The
	// accept loop blocks until the listener is closed
	// or ctx is cancelled; on either signal it returns.
	// ctx is the Run argument, so the bootstrap's
	// cancellation propagates.
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		_ = t.acceptLoop(ctx, listener)
	}()

	// Start one peer.run goroutine per configured
	// peer. Each goroutine owns its *Peer's lifecycle
	// (dial / dispatch / backoff) and exits on
	// ctx cancellation. The no-op handlers are the
	// v0.1.0 default; the arxsentinel product wires
	// real handlers later.
	// HP-B1 (Decision 2 of Flow 004): the fixed-capacity peerDone channel is
	// gone — Run now joins the peer goroutines through t.peerWG in the deferred
	// shutdown block. The channel was the old "return as soon as ctx is
	// cancelled" pattern: a peer still dialing could write into the buffered
	// channel after Run returned, so Run's caller saw "Run finished" while a
	// peer was still running. peerWG is the shape that lets hot add/remove
	// count peers added after Run started, which a capacity fixed at roster
	// length could not.
	for _, p := range roster {
		p := p
		peerCtx := peerCtxs[p.Host()]
		t.peerWG.Add(1)
		go func() {
			// The blocked-dial test depends on this: a peer parked in a 20s
			// dial exits only when its own context is cancelled by the shutdown
			// block, so Run cannot return before that goroutine has.
			defer t.peerWG.Done()
			_ = p.run(peerCtx, nil, nil, nil)
		}()
	}

	// Start the Flow 004 D-5 heartbeat sender. One goroutine covers
	// every configured peer (a single shared ticker, not one per
	// peer) — the per-peer fan-out happens inside heartbeatLoop on
	// each tick. Started after the peer.run goroutines above so a
	// heartbeat is never sent before a peer has had a chance to
	// begin dialing (not a correctness requirement — SendToPeer
	// would just return ErrPeerUnavailable either way — but it keeps
	// the startup log ordering sensible for an operator reading it
	// top to bottom).
	//
	// HP-B2 (Decision 4 of Flow 004): no roster argument is passed — the
	// fan-out reads t.roster live on every tick, so a peer hot-added
	// after Run started (HP-D1) is reached on the next tick instead of
	// waiting for a process restart. The change tracking note for this
	// line lives in the heartbeatLoop doc comment.
	//
	// HP-B2b: joined through t.peerWG, same as the peer goroutines
	// above — Run must not return while heartbeatLoop could still be
	// reading the package-level heartbeatInterval var a concurrently
	// running test (or a future caller) might mutate; see the
	// goroutine-leak race this closes in CHANGELOG.md.
	t.peerWG.Add(1)
	go func() {
		defer t.peerWG.Done()
		t.heartbeatLoop(ctx)
	}()

	// Block until ctx is cancelled. On cancel, return
	// nil: the accept loop and peer goroutines will
	// observe ctx.Done() on their next iteration and
	// exit cleanly. We do not Wait() for the accept-
	// loop goroutine because the listener's own
	// ctx-cancel path closes the underlying socket
	// and the loop returns; joining would just be
	// ceremony.
	//
	// HP-B1 (Decision 2 of Flow 004): the deferred shutdown block does join the
	// peer goroutines, so this return is not "Run finished" but "every peer has
	// returned". The join happens after the cancel loop, which is what a peer
	// parked in a long dial needs to exit: peer.run checks ctx at its
	// send/read/accept branches, so the blocked-dial test must observe this
	// return within the peer's own dial timeout — shutdown latency here is
	// bounded by handshakeTimeout / sleepBackoff, NOT by an empty return.
	<-ctx.Done()
	return nil
}

// heartbeatInterval is the tick period for the Flow 004 D-5 heartbeat
// sender. Not exposed via Config — this is a package-level var (not a
// const) purely so a same-package test can shrink it before calling
// Run/heartbeatLoop (the standard test-injection pattern this package
// already uses for peer.go's backoff fields); production code never
// touches it. Karpathy #2: the actual v0.1.0 policy is this one fixed
// value, not a per-deployment tuning knob.
var heartbeatInterval = 10 * time.Second

// heartbeatLoop is the Flow 004 D-5 heartbeat sender: one goroutine,
// started by Run, that periodically sends a Heartbeat frame to every
// configured peer. Flow 003 shipped Heartbeat as a wire message type
// (D27 §2, "the smallest possible telemetry primitive") and the
// RECEIVE side (routerTelemetryHandler silently accepting it), but no
// sender — v0.1.0's TASKS explicitly deferred "arxsentinel wires real
// handlers later", which in hindsight covered the send side too. This
// closes that gap using the send-half B built.
//
// HP-B2 (Decision 4 of Flow 004): the roster is read live on every tick
// rather than from the snapshot Run took at startup — a peer hot-added
// after Run started (HP-D1) must be reached by the next tick, not
// missed until the process restarts. The parameter is gone for that
// reason: there is no longer a fixed snapshot to pass in.
//
// ctx cancellation stops the ticker and returns; a peer that is
// currently unreachable (ErrPeerUnavailable) is skipped silently on
// that tick — the transport already logs a peer's dial failures via
// peer.run's debug trace, so a heartbeat's own failure to reach a
// known-down peer would be pure noise, not new information. Other
// SendToPeer errors (ErrPeerBufferFull, ctx cancellation racing the
// send) are equally expected transient conditions and are also
// swallowed — a heartbeat is a best-effort liveness beacon, not a
// delivery-guaranteed message.
//
// Decision 11 of Flow 004 (blocking): the roster lock is released BEFORE
// the send. Only the value copy is guarded. Holding RLock across
// SendToPeer would wedge the loop: SendToPeer takes rosterMu.RLock
// itself, and Go's RWMutex refuses new RLocks as soon as a writer is
// waiting, so once AddPeer/RemovePeer (HP-D1 / HP-E1) queue a Lock() the
// inner RLock can never be granted — and the outer one is never released
// either, because the loop is parked inside the send.
func (t *Transport) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()

	senderID := t.identity.Fingerprint()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			frame := &pb.Frame{
				ProtocolVersion: CurrentProtocolVersion,
				Body: &pb.Frame_Heartbeat{
					Heartbeat: &pb.Heartbeat{
						SenderNodeId:     senderID,
						MonotonicClockMs: uint64(time.Since(processMonotonicEpoch).Milliseconds()),
					},
				},
			}

			// Copy the live roster values under RLock, then release it
			// before sending — see the function doc for the deadlock this
			// ordering prevents. The snapshot only has to be valid at the
			// moment of the send: a peer removed concurrently is skipped on
			// this tick, which is the same best-effort semantics as an
			// unreachable peer, and a peer added concurrently is picked up
			// by the next tick.
			t.rosterMu.RLock()
			peers := make([]*Peer, 0, len(t.roster))
			for _, p := range t.roster {
				peers = append(peers, p)
			}
			t.rosterMu.RUnlock()

			for _, p := range peers {
				// Best-effort: see the function doc for why every
				// error path here is intentionally silent.
				_ = t.SendToPeer(ctx, p.Host(), frame)
			}
		}
	}
}

// SendToPeer sends frame to the peer identified by peerHost over that
// peer's established connection (Flow 004 D-2, B5). It is the public
// entry point for the send-half: the only way an application-level
// caller (e.g. a TransportQueue, Group E) gets a frame onto the wire.
//
// peerHost must match a Host entry in Config.Peers exactly — SendToPeer
// does not dial on demand; it only sends over a connection peer.run
// already established (or is currently trying to (re)establish). This
// mirrors D25: v0 does not support ad hoc unconfigured sends.
//
// Failure modes, in the order they are checked:
//
//   - Transport never started (Run not called yet, or already
//     returned): ErrTransportNotRunning.
//   - peerHost is not in the configured roster: ErrUnknownPeer.
//   - The peer is known but not currently connected (idle or backing
//     off — peer.run has not published any lanes yet, or cleared them
//     after a disconnect): ErrPeerUnavailable.
//   - The peer is connected but the frame's lane (see laneKeyForFrame)
//     is saturated (sendBufferSize per lane): ErrPeerBufferFull.
//   - ctx is cancelled while waiting for sendLoop's outcome:
//     ctx.Err().
//
// A nil error means sendLoop successfully wrote the frame to the wire
// (not that the peer processed it — EventForward, like the rest of
// the telemetry surface, is fire-and-forget at the transport level;
// D27 §2).
//
// HP-B2: the lookup happens under rosterMu. This keeps the send path
// safe while heartbeatLoop iterates a snapshot released before the
// call; holding RLock across tryEnqueue would reopen the deadlock
// prevented by Decision 11.
func (t *Transport) SendToPeer(ctx context.Context, peerHost string, frame *pb.Frame) error {
	t.rosterMu.RLock()
	if t.roster == nil {
		t.rosterMu.RUnlock()
		return ErrTransportNotRunning
	}
	p, ok := t.roster[peerHost]
	t.rosterMu.RUnlock()
	if !ok {
		return ErrUnknownPeer
	}

	// Look up (or lazily create) the lane for this frame's isolation
	// key and enqueue the job on it in one go — an EventForward's
	// queue_name, or the shared "" lane for everything else (Heartbeat,
	// etc). Per-lane channels are the isolation fix: two TransportQueue
	// instances targeting the same peer under different queue_names no
	// longer share one buffer or one drain goroutine (see the lanes
	// field doc on Peer and laneFor/sendLaneLoop in peer.go for the
	// full rationale).
	//
	// HP-B3 (Decision 9 of Flow 004): the lookup and the send must
	// happen inside the same sendMu critical section, which is why this
	// goes through tryEnqueue instead of laneFor-then-send. Calling
	// laneFor here would hand back a channel that peer.run's teardown
	// could close before this function's send, panicking on
	// send-on-closed-channel (the select's default branch does not
	// protect against that — it only avoids blocking on a full lane).
	job := sendJob{frame: frame, ackCh: make(chan error, 1)}
	if err := p.tryEnqueue(laneKeyForFrame(frame), job); err != nil {
		return err
	}

	select {
	case err := <-job.ackCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// AddPeer adds cfg to the transport's peer roster at runtime (Decisions 3, 7,
// 10, 13, S9 of Flow 004). Its effect depends on which of the three
// lifecycle states t.state is in when called:
//
//   - runStateStopped: Run has already returned. Returns
//     ErrTransportNotRunning — there is no roster left to add to, and a
//     caller trying to add a peer here almost certainly raced Run's
//     shutdown rather than meaning to.
//   - runStateNotStarted: Run has not been called yet. cfg is appended to
//     t.peers (copy-on-write) and Run will pick it up when it builds its
//     roster snapshot — no goroutine is started here.
//   - runStateRunning: cfg is appended to t.peers, wired into t.roster /
//     t.rosterCancel under the same lock, and a new peer.run goroutine is
//     started immediately, dialing on its own ctx derived from t.runCtx.
//
// In all three states, a duplicate Host (exact string match — Decision 13;
// AddPeer does not normalize or resolve hosts) returns ErrPeerAlreadyExists
// without mutating anything. validatePeerConfig(-1, cfg, ...) runs first, so
// a malformed cfg (empty Host, or empty Fingerprint under
// StrictPeerAllowlist) is rejected before either check — the -1 index means
// "not part of Config.Peers", matching the comment on validatePeerConfig's
// own index parameter.
//
// Decision 12 — the brief window where both the old and new *Peer could be
// read by a concurrent SendToPeer: there is no old *Peer here (AddPeer only
// grows the roster, see RemovePeer for the analogous shrink case), so no
// such window exists for AddPeer specifically. It is called out here because
// AddPeer and RemovePeer share the same Decision 12 reasoning in the flow's
// DECISIONS.md — a reader following that reference from RemovePeer should
// find the symmetric (empty) case documented here too.
func (t *Transport) AddPeer(cfg PeerConfig) error {
	if err := validatePeerConfig(-1, cfg, t.strictPeerAllowlist); err != nil {
		return err
	}

	t.rosterMu.Lock()
	switch t.state {
	case runStateStopped:
		t.rosterMu.Unlock()
		return ErrTransportNotRunning

	case runStateNotStarted:
		for _, p := range t.peers {
			if p.Host == cfg.Host {
				t.rosterMu.Unlock()
				return ErrPeerAlreadyExists
			}
		}
		t.peers = append(slices.Clone(t.peers), cfg)
		t.rosterMu.Unlock()
		return nil

	default: // runStateRunning
		// Checked against t.peers, not t.roster: t.peers is the
		// authoritative configured-host list in every state (Peers()
		// reads it too), while t.roster only reflects hosts Run's
		// startup snapshot or a prior AddPeer actually wired a *Peer
		// for. A host can land in t.peers via the runStateNotStarted
		// branch an instant before Run flips state to Running without
		// yet appearing in t.roster — checking t.roster here would miss
		// that duplicate (found by
		// TestAddPeerConcurrentSameHostExactlyOneWins racing AddPeer
		// against Run's own startup).
		for _, existing := range t.peers {
			if existing.Host == cfg.Host {
				t.rosterMu.Unlock()
				return ErrPeerAlreadyExists
			}
		}
		p := NewPeer(cfg)
		p.dialer = &transportDialer{t: t}
		peerCtx, cancel := context.WithCancel(t.runCtx)
		t.peers = append(slices.Clone(t.peers), cfg)
		t.roster[cfg.Host] = p
		t.rosterCancel[cfg.Host] = cancel
		t.peerWG.Add(1)
		t.rosterMu.Unlock()

		go func() {
			defer t.peerWG.Done()
			_ = p.run(peerCtx, nil, nil, nil)
		}()
		return nil
	}
}

// RemovePeer removes host from the transport's peer roster at runtime
// (Decisions 3, 8, 12, 13 of Flow 004). Its effect depends on t.state, the
// same three-way split as AddPeer:
//
//   - runStateStopped: ErrTransportNotRunning.
//   - runStateNotStarted: host is removed from t.peers (copy-on-write) if
//     present; ErrUnknownPeer if not.
//   - runStateRunning: host must be in t.rosterCancel (and therefore
//     t.roster) or this returns ErrUnknownPeer. Otherwise both maps' entries
//     for host are deleted and t.peers is rebuilt without it, all under
//     rosterMu, and only THEN — after Unlock — is the peer's CancelFunc
//     invoked.
//
// RemovePeer deliberately does not wait on t.peerWG for the removed peer's
// goroutine to actually exit: a peer parked in Dial (default
// handshakeTimeout = 10s) only notices cancellation on its next select, and
// Run's own shutdown already owns joining peerWG — RemovePeer waiting here
// too would block the caller for up to that long for no benefit. This works
// in any of the peer's own states, including mid-dial — the ctx cancellation
// unblocks a blocked Dial the same way Run's shutdown does.
//
// Decision 8: RemovePeer only stops the OUTBOUND dial loop for host. It does
// NOT close an existing inbound connection from that same fingerprint (there
// is no inbound/outbound link to walk — TOFU pins by fingerprint, not by the
// configured dial host), does not unpin the fingerprint from known-nodes, and
// does not prevent host from reconnecting as a NEW outbound peer via a later
// AddPeer. If Config.StrictPeerAllowlist is true and host's fingerprint was
// only ever listed via this PeerConfig entry, a NEW inbound connection
// presenting that fingerprint is rejected by AL3's gate once the entry is
// gone from t.peers — but an inbound connection already past that gate at
// the moment of removal is unaffected; RemovePeer does not retroactively
// tear down connections it was never asked to manage.
//
// Decision 12 — the brief window this shares with AddPeer's doc comment:
// between this function's Unlock and its cancel() call, a concurrent
// SendToPeer(host, ...) reading t.roster under RLock will already get
// ErrUnknownPeer (the entry is gone), so there is no window where a caller
// can enqueue onto a *Peer that is about to be cancelled — the roster
// mutation, not the cancellation, is what SendToPeer actually observes.
//
// After RemovePeer returns nil, SendToPeer(ctx, host, ...) returns
// ErrUnknownPeer until a later AddPeer re-adds host.
func (t *Transport) RemovePeer(host string) error {
	t.rosterMu.Lock()
	switch t.state {
	case runStateStopped:
		t.rosterMu.Unlock()
		return ErrTransportNotRunning

	case runStateNotStarted:
		idx := -1
		for i, p := range t.peers {
			if p.Host == host {
				idx = i
				break
			}
		}
		if idx == -1 {
			t.rosterMu.Unlock()
			return ErrUnknownPeer
		}
		next := make([]PeerConfig, 0, len(t.peers)-1)
		next = append(next, t.peers[:idx]...)
		next = append(next, t.peers[idx+1:]...)
		t.peers = next
		t.rosterMu.Unlock()
		return nil

	default: // runStateRunning
		cancel, exists := t.rosterCancel[host]
		if !exists {
			t.rosterMu.Unlock()
			return ErrUnknownPeer
		}
		delete(t.roster, host)
		delete(t.rosterCancel, host)
		next := make([]PeerConfig, 0, len(t.peers))
		for _, p := range t.peers {
			if p.Host != host {
				next = append(next, p)
			}
		}
		t.peers = next
		t.rosterMu.Unlock()

		cancel()
		return nil
	}
}

// InboundHandler is the Flow 004 C1 receive-side router's delivery
// interface. A caller (typically a TransportQueue, Group E) registers
// one InboundHandler per queue_name via RegisterInboundQueue;
// routerTelemetryHandler dispatches each incoming EventForward frame
// to the matching handler by looking up its queue_name.
//
// HandleInbound receives the fully-decoded *pb.Frame (not just the
// payload bytes) so a handler that needs metadata (sender_node_id,
// event_kind) has it without re-threading extra parameters through
// the router. A non-nil error is logged by the caller (matching
// TelemetryHandler's contract in peer.go) but does not tear down the
// connection — one bad frame must not take down the whole stream.
type InboundHandler interface {
	HandleInbound(frame *pb.Frame) error
}

// RegisterInboundQueue registers h to receive every incoming
// EventForward frame whose queue_name equals name (Flow 004 C1). It is
// the receive-side counterpart to SendToPeer: a sender addresses
// frames by queue_name, and RegisterInboundQueue is how a receiver
// tells the transport which handler owns that name.
//
// Returns ErrAlreadyRegistered if name is already registered — v0
// Distributed NCS is one handler per name; a caller that wants to
// replace a registration must DeregisterInboundQueue first.
//
// Safe to call before or after Run — inbound is lazily initialised on
// first use, independent of the roster's Run-scoped lifecycle (see
// the inbound field comment).
func (t *Transport) RegisterInboundQueue(name string, h InboundHandler) error {
	t.inboundMu.Lock()
	defer t.inboundMu.Unlock()
	if t.inbound == nil {
		t.inbound = make(map[string]InboundHandler)
	}
	if _, exists := t.inbound[name]; exists {
		return ErrAlreadyRegistered
	}
	t.inbound[name] = h
	return nil
}

// DeregisterInboundQueue removes name's registration, if any. A no-op
// if name was never registered (idempotent — a caller tearing down a
// TransportQueue does not need to track whether registration
// succeeded earlier).
func (t *Transport) DeregisterInboundQueue(name string) {
	t.inboundMu.Lock()
	defer t.inboundMu.Unlock()
	delete(t.inbound, name)
}

// lookupInbound returns the InboundHandler registered for name, or
// nil if none is registered (including the case where inbound itself
// is still nil — no registration has ever happened). Unexported: the
// only caller is routerTelemetryHandler.HandleTelemetry (peer.go, C2).
func (t *Transport) lookupInbound(name string) InboundHandler {
	t.inboundMu.RLock()
	defer t.inboundMu.RUnlock()
	if t.inbound == nil {
		return nil
	}
	return t.inbound[name]
}

// unknownQueueWarnInterval is the rate-limit window for
// recordUnknownQueueDrop's WARN log, per queue_name (Flow 004 C1a).
const unknownQueueWarnInterval = 30 * time.Second

// recordUnknownQueueDrop registers one dropped EventForward frame
// whose queue_name matched no registered InboundHandler (Flow 004 C1a,
// per Konstantin's OQ2 decision). Unlike the v1-legacy silent-drop
// path in routerTelemetryHandler, this drop is ALWAYS counted, and is
// logged at WARN at most once per queue_name per
// unknownQueueWarnInterval — frequent enough that an operator
// debugging a fresh misconfiguration sees it quickly, rate-limited
// enough that a sender retrying at wire speed against a typo'd
// queue_name cannot flood the log.
//
// Unexported: the only caller is routerTelemetryHandler.HandleTelemetry.
func (t *Transport) recordUnknownQueueDrop(name string) {
	t.inboundMu.Lock()
	defer t.inboundMu.Unlock()

	if t.unknownQueueDrops == nil {
		t.unknownQueueDrops = make(map[string]*atomic.Int64)
	}
	counter, ok := t.unknownQueueDrops[name]
	if !ok {
		counter = &atomic.Int64{}
		t.unknownQueueDrops[name] = counter
	}
	total := counter.Add(1)

	if t.unknownQueueWarnAt == nil {
		t.unknownQueueWarnAt = make(map[string]time.Time)
	}
	last := t.unknownQueueWarnAt[name]
	if t.logger != nil && time.Since(last) >= unknownQueueWarnInterval {
		t.logger.Warnf("inbound frame for unregistered queue %q dropped (total %d); "+
			"check queue_name match between sender and receiver", name, total)
		t.unknownQueueWarnAt[name] = time.Now()
	}
}

// UnknownQueueDrops returns a snapshot of the per-queue_name drop
// counters recorded by recordUnknownQueueDrop (Flow 004 C1a). Intended
// for diagnostics and metrics export — an operator or a health-check
// endpoint can poll this to detect a queue_name mismatch without
// tailing logs. The returned map is a copy (plain int64 values, not
// shared *atomic.Int64 pointers), so the caller can read or mutate it
// freely without racing the transport's internal state.
func (t *Transport) UnknownQueueDrops() map[string]int64 {
	t.inboundMu.RLock()
	defer t.inboundMu.RUnlock()
	out := make(map[string]int64, len(t.unknownQueueDrops))
	for name, counter := range t.unknownQueueDrops {
		out[name] = counter.Load()
	}
	return out
}

// acceptLoop is the per-Run accept-loop wrapper. It is
// unexported because the only caller is Run; the loop
// body is the Q3 Listen accept pattern (block on
// Accept, dispatch each conn in its own goroutine)
// adapted to take a pre-bound *quic.Listener rather
// than binding internally. The split is K2's — Run
// owns the bind step (so the listenFunc injection
// point is the K2 boundary, not buried inside the
// accept loop), and acceptLoop owns the accept step.
func (t *Transport) acceptLoop(ctx context.Context, listener *quic.Listener) error {
	// Wait for every spawned handleAcceptedConn goroutine to finish
	// before this function returns, on every exit path (deferred so it
	// runs regardless of which return statement below fires) — see the
	// connWG field doc comment on Transport for why this matters.
	defer t.connWG.Wait()

	// Flow 004 H5: build the pending-handshake slot pool at the start of the
	// accept path, not in New, so the capacity follows maxPendingHandshakes as
	// it is set at the moment the loop begins — a test that shrinks the var
	// gets a pool sized to its own cap.
	pool := t.ensurePendingHandshakePool()

	for {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			return nil
		default:
		}

		conn, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, quic.ErrServerClosed) || isClosedListenerErr(err) {
				return nil
			}
			return fmt.Errorf("transport: acceptLoop: accept: %w", err)
		}

		// Flow 006 Decision 4 Tier 2: the connection just completed a
		// full QUIC/TLS handshake (Accept only returns established
		// conns) — Tier 1 (VerifySourceAddress) already forced a Retry
		// round trip on this source if it was over the Tier 1
		// threshold, but a determined source that keeps completing
		// Retry still reaches here. Tier 2 caps how many FULL
		// handshakes one source can force within a window; a source
		// over that cap is in cooldown and gets closed immediately,
		// before handleAcceptedConn spends a challenge round trip or a
		// goroutine on it.
		// EV4 (Decision S8): fingerprint is extracted before the Tier 2
		// check (not just for the event, as EV3 left it) so a pinned peer's
		// reconnect can skip the cooldown counter entirely — Tier 2 exists
		// to blunt a source with no trusted identity, not to throttle a
		// peer TOFU already trusts. Best-effort: a conn with no peer
		// certificate (should not happen post-handshake, but defensive)
		// gets an empty fp, which t.known.Check reports as unknown, so it
		// still goes through the ordinary Tier 2 path.
		var fp string
		if state := conn.ConnectionState(); len(state.TLS.PeerCertificates) > 0 {
			if pub, ok := state.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey); ok {
				fp = fingerprintOf(pub)
			}
		}

		// EV3 (Decision S8): the emission point still runs with whatever
		// fingerprint is available — the only change is that fp now comes
		// from the extraction above instead of a duplicate copy inside this
		// branch.
		if !t.known.Check(fp) && t.rateLimiter.checkCooldown(conn.RemoteAddr()) {
			t.emitSecurityEvent(SecurityEvent{
				SourceAddr:  conn.RemoteAddr().String(),
				Fingerprint: fp,
				Reason:      SecurityEventRateLimited,
			})
			_ = conn.CloseWithError(0, "transport: rate limit: source in cooldown")
			continue
		}

		// Flow 004 H5: claim a pending-handshake slot before spending a
		// goroutine on this conn. Non-blocking on purpose: when the pool is
		// already full the default branch fires and the conn is closed here, so
		// an over-cap connection never waits for a slot — waiting would let a
		// flood queue behind the pool and still hold its resources until its own
		// handshakeTimeout (H3) expires.
		//
		// The claim is released in handleAcceptedConn as soon as
		// runMutualChallenge returns, so a slot is held for the challenge window
		// only, not for the life of the dispatch loop.
		select {
		case pool <- struct{}{}:
			// Slot claimed: handleAcceptedConn releases it.
		default:
			_ = conn.CloseWithError(0, "transport: too many pending handshakes")
			continue
		}

		t.connWG.Add(1)
		go func() {
			defer t.connWG.Done()
			t.handleAcceptedConn(ctx, conn)
		}()
	}
}

// ensurePendingHandshakePool creates the pending-handshake slot channel with
// capacity maxPendingHandshakes if it is not already present, and returns it.
//
// Why a helper rather than a plain make at each accept loop: the two accept
// paths (acceptLoop and Listen's own loop) can both run against one Transport,
// and the pool must be a single channel — a second make would replace the
// channel that already-spawned handleAcceptedConn goroutines are releasing
// into, orphaning those releases. Idempotent: calling it twice returns the same
// channel.
func (t *Transport) ensurePendingHandshakePool() chan struct{} {
	if t.pendingHS == nil {
		t.pendingHS = make(chan struct{}, maxPendingHandshakes)
	}
	return t.pendingHS
}

// transportDialer is the K2 dialer wrapper. R2's dialer
// interface requires a struct with a Dial method; Go
// does not let you assign a bare method value
// (t.Dial as a func) to an interface variable. The
// wrapper struct exists to make the assignment work
// without polluting *Transport with a second Dial
// method (which would create a name collision) or
// exporting an extra constructor.
//
// The struct holds *Transport by pointer; the Dial
// method delegates to t.Dial. Allocation is one
// per Run call, which is negligible.
type transportDialer struct {
	t *Transport
}

// Dial delegates to the wrapped Transport's Dial. The
// signature matches R2's dialer interface exactly, so
// *transportDialer satisfies the interface and can be
// assigned to peer.dialer.
func (d *transportDialer) Dial(ctx context.Context, peer PeerConfig) (*quic.Conn, error) {
	return d.t.Dial(ctx, peer)
}

// ========================== Q4 — test injection points ==========================
//
// These three small helpers exist for ONE reason: Q4's integration
// tests need to drive the production code path
// Dial → quic.DialAddr → runMutualChallenge → runChallengeInbound
// with a server whose signing key differs from its cert key, and
// to capture the operator-alert log records the hard-reject path
// emits. Production code never calls any of them.

// WithLogger sets the structured logger this Transport uses for
// security-relevant events (TOFU mismatch, signed-challenge
// failure). Returns the receiver for chaining. The default logger
// is DiscardLogger() (set in New), so a production caller that
// never invokes WithLogger emits no log output.
//
// Q4's integration tests use this to inject a capture logger and
// assert the contract (D24 §2: log must contain both fingerprints;
// D23 §4: log must be emitted on signed-challenge failure).
// Concurrency: WithLogger is not safe to call concurrently with
// Listen / Dial — the test layer sets the logger once at Transport
// construction time, before any handshake goroutine starts. This
// matches the per-test setup pattern in quic_test.go.
//
// NOT a production knob. The real production wiring (when Group K
// adds the bootstrap / config chain) will set the logger once at
// process start via a constructor option, not via a mutator.
func (t *Transport) WithLogger(log Logger) *Transport {
	t.logger = log
	return t
}

// WithSecurityCallbacks sets the Flow 006 Decision 5 nil-safe hook set this
// Transport fires on security-relevant conditions (challenge failure,
// pinned cross-check mismatch, ratchet desync, informational peer-address
// change). Returns the receiver for chaining. A production caller that
// never invokes this sees no behavioural change — every invocation site
// nil-checks the field before calling.
//
// Not safe to call concurrently with Listen / Dial, matching WithLogger's
// contract: set once at construction time, before any handshake goroutine
// starts.
func (t *Transport) WithSecurityCallbacks(cb *SecurityCallbacks) *Transport {
	t.securityCallbacks = cb
	return t
}

// effectiveSigner returns the *Identity the signed-challenge
// engine should use to sign its OWN challenge responses. Production
// always returns t.identity; the Q4 forged-key test overrides
// t.challengeSigner via newTestTransportWithChallengeSigner so the
// "honest cert + wrong priv key" scenario can be exercised end-to-
// end through Dial → Listen.
//
// The fallback is the literal "use t.identity" branch, not a
// nil-coalesce to a package default — the test injection must
// behave identically to production in every way except the one
// field it overrides.
func (t *Transport) effectiveSigner() *Identity {
	if t.challengeSigner != nil {
		return t.challengeSigner
	}
	return t.identity
}

// newTestTransportWithChallengeSigner is the Q4 test-only constructor
// that builds a Transport with a separate signing identity for the
// signed-challenge engine. The cert the Transport presents during
// TLS is always derived from t.identity (via buildSelfSignedCert);
// the key used to sign challenge responses is signer.
//
// Usage (Q4 forged-key test):
//
//	// Server: presents cert for A, signs challenges with C.
//	serverTr, err := newTestTransportWithChallengeSigner(cfg, C)
//	// Client: trusts A's fingerprint (pinned in known-nodes).
//	clientTr, err := New(clientCfg)
//
// The client side never sets the override; the attack scenario
// is "server holds a stolen cert but not its priv key", which is
// the canonical forged-key path (D23 §4).
//
// NOT a production constructor. Do NOT add to public API surface;
// do NOT document in README / PROTOCOL / OPERATIONS. The unexported
// name + the "newTest" prefix are the conventions future readers
// should look for to confirm "this is test-only".
func newTestTransportWithChallengeSigner(cfg Config, signer *Identity) (*Transport, error) {
	t, err := New(cfg)
	if err != nil {
		return nil, err
	}
	t.challengeSigner = signer
	return t, nil
}

// ========================== Q2 — QUIC + TLS config builders ==========================
//
// This block ships buildQUICConfig and buildTLSConfig. The two
// builders are the only new public-surface additions in Q2: every
// other helper below is unexported and only used by Q3's Listen
// and Dial (or, in this task, by the Q2 tests).
//
// Design notes:
//
//  1. The QUIC config builder takes no parameters because QUIC
//     behaviour is host-independent: stream limits, idle timeouts,
//     keepalive cadence do not vary by peer. The TLS config builder
//     DOES take a host parameter (see below).
//
//  2. The TLS config builder takes host as an explicit parameter
//     even though stdlib's tls.Config.VerifyPeerCertificate
//     signature does not include it. The host is captured in a
//     closure passed to the callback. Q3 will call buildTLSConfig
//     once per connection (server side: the remote peer address
//     learned from the QUIC accept; client side: the dial target).
//     The alternative — populating tls.Config.ServerName and
//     reading it back via tls.ConnectionState — does not work for
//     our self-signed model (ServerName is SNI, which has no trust
//     meaning for a self-signed cert; the cert does not contain a
//     matching SAN).
//
//  3. The self-signed cert is derived from t.identity (immutable
//     after New) and cached. Re-deriving on every buildTLSConfig
//     would be correct but wasteful: the cert is byte-identical
//     across calls, and a sentinel mesh handshakes often.
//
// Q3 (additions) ships the runtime surface:
//
//   - Listen(ctx) binds the configured UDP address, accepts
//     QUIC connections, and runs the mutual signed-challenge
//     handshake on every accepted conn. On success the conn
//     is registered with the (future) peer-lifecycle; in Q3
//     it is simply kept open until the context is cancelled
//     or the conn errors. R-group wires the protocol dispatch
//     loop on top of the established conn.
//
//   - Dial(ctx, peer) opens a QUIC connection to peer.Host and
//     runs the mirror half of the same challenge. Returns the
//     established conn; the caller (R-group) hands it to the
//     dispatch loop.
//
//   - runMutualChallenge is the shared handshake engine. It
//     runs both directions in parallel (each side challenges
//     and responds once), so each side proves possession of
//     the Ed25519 private key matching the cert it just
//     presented during TLS. This is defence-in-depth on top
//     of TLS: TLS proves the peer holds the cert at handshake
//     time; the signed challenge proves they hold the cert's
//     private key against a fresh, post-handshake nonce.
//
//   - ALPN: quic-go requires tls.Config.NextProtos to be
//     non-empty (the lib rejects an empty list with
//     "tls: invalid NextProtos value"). We use a fixed
//     sentinel ALPN "arx-core/2" — the version suffix marks the
//     handshake generation (Task P3, Decision S1). v1 and v2 are
//     not interchangeable: the transcript T they compute over
//     differs, so nodes do not negotiate — they drop mismatched
//     ALPN at handshake, matching the version-mismatch policy in
//     protocol.go. The whole mesh must be upgraded in lockstep.
// ========================== Q2 — QUIC + TLS config builders ==========================
//

// buildQUICConfig returns the *quic.Config used by both the listener
// (quic.ListenAddr) and the dialer (quic.DialAddr).
//
// Defaults and their rationale (D22 + safe-by-default posture):
//
//   - MaxIdleTimeout: 30s. quic-go's own default is 30s; we set it
//     explicitly so the value is visible in code review and in
//     future config-driven overrides (K1 may expose it). 30s is a
//     good balance for a low-frequency control/telemetry link:
//     long enough to bridge a brief network blip without forcing
//     needless redials, short enough that a dead connection is
//     noticed quickly. Tighter values trade redial cost for
//     failure-detection latency; 30s is the lib default and a
//     reasonable starting point.
//
//   - KeepAlivePeriod: 10s. quic-go's documentation says "the
//     keepalive is sent on that period (or at most every half of
//     MaxIdleTimeout, whichever is smaller)"; with 30s idle / 10s
//     keepalive the effective cadence is 10s. 10s is the order of
//     magnitude needed to detect a half-open UDP path (e.g. NAT
//     timeout) before the idle timer fires — a typical carrier
//     NAT timeout is 30–60s, so 10s keepalive refreshes the NAT
//     mapping well within that window. A value of 0 would disable
//     keepalive entirely; we do not want that for a control link
//     that may be otherwise silent for minutes between commands.
//
//   - Allow0RTT: false. Zero-RTT replay is a known footgun: a
//     captured 0-RTT packet can be replayed by an attacker. The
//     sentinel product's threat model (D22: indistinguishable
//     from HTTP/3 to passive observers) is fine with 1-RTT;
//     0-RTT buys us a single round-trip's worth of latency at the
//     cost of a replayable first-flight. For a control/telemetry
//     link, the latency saving is negligible (handshakes are rare)
//     and the security downside is real. Hard-coded to false: an
//     operator who later wants 0-RTT must explicitly flip this
//     AND audit the replay exposure (D24-style hard-reject is
//     already in place, but 0-RTT can also bypass TOFU on the
//     resumption path — recorded for future review).
//
// What Q2 does NOT set on *quic.Config: stream window sizes,
// MaxIncomingStreams, token store, etc. The lib defaults are
// documented and reasonable for a low-volume control link; K1
// can expose them later if a deployment profile needs tuning.
func (t *Transport) buildQUICConfig() *quic.Config {
	return &quic.Config{
		// 30s is quic-go's documented default; we set it
		// explicitly so the value is greppable and not
		// subject to a future lib default change.
		MaxIdleTimeout: 30 * time.Second,

		// 10s keepalive ensures half-open UDP paths are
		// detected before the idle timer fires, and keeps
		// carrier-grade NAT mappings warm.
		KeepAlivePeriod: 10 * time.Second,

		// Hard-coded false. 0-RTT replay is a real attack
		// surface and the latency saving is not worth it
		// for a control/telemetry link.
		Allow0RTT: false,
	}
}

// buildTLSConfig returns a *tls.Config to be passed to
// quic.ListenAddr / quic.DialAddr.
//
// The returned config:
//
//   - Presents the node's self-signed Ed25519 cert (D22: no PKI,
//     no chain, no expiry enforcement) as the only certificate.
//   - Sets MinVersion = MaxVersion = TLS 1.3 (D22: no downgrade
//     to TLS 1.2, which permits weaker ciphersuites and pre-1.3
//     behaviours we explicitly do not want to inherit).
//   - Sets InsecureSkipVerify = true on the stdlib verifier
//     path, AND wires a custom VerifyPeerCertificate that does
//     the real work — extract the peer's Ed25519 public key,
//     compute the "sha256:<hex>" fingerprint, and route through
//     KnownNodes.Check for the D24 three-case TOFU logic.
//
// Why InsecureSkipVerify=true is NOT "naive insecure": stdlib's
// default cert verification would (a) reject the self-signed
// cert outright (no chain to a trusted root), and (b) reject
// the cert on the NotAfter=far-future date (D22 deliberately
// no expiry, but the default verifier may still validate the
// "no" expiry as a config issue). Skipping the default path
// is therefore a REQUIREMENT for our model — what we do NOT
// do is "accept any cert". The custom VerifyPeerCertificate
// is the verification; "SkipVerify" is just the lever to
// disable the stdlib chain check that would otherwise reject
// our cert before our code runs. D24's hard-reject logic is
// the actual security gate.
//
// host parameter: see the file-level comment above. Q3 will
// call buildTLSConfig once per QUIC connection (server: remote
// address; client: dial target) and bake host into a closure
// passed to VerifyPeerCertificate. For Q2's unit tests the
// caller passes a literal host string.
//
// The returned *tls.Config is intended to be consumed by a
// single quic.ListenAddr / quic.DialAddr call; stdlib tls
// does not guarantee safety under concurrent use of a single
// *tls.Config across multiple connections.
func (t *Transport) buildTLSConfig(host string) *tls.Config {
	// Lazily build the self-signed cert. The first caller pays
	// the x509 construction cost; subsequent callers get the
	// cached *tls.Certificate. See Transport.tlsCert for the
	// rationale.
	t.tlsCertOnce.Do(func() {
		t.tlsCert = buildSelfSignedCert(t.identity)
	})

	// Capture host in the closure. The stdlib callback signature
	// does not include a host; passing it implicitly is the
	// only way to give VerifyPeerCertificate access to the peer
	// identity for TOFU keying. host is read-only inside the
	// closure and is fixed for the lifetime of this *tls.Config
	// — that is the entire point of building one *tls.Config
	// per connection.
	hostForCallback := host

	return &tls.Config{
		// Present the self-signed cert. We do not set
		// NameToCertificate — quic-go ignores it for
		// QUIC connections (SNI is not used for trust
		// in QUIC the way it is in TLS-over-TCP).
		Certificates: []tls.Certificate{*t.tlsCert},

		// ALPN is required by quic-go: an empty NextProtos
		// slice causes the lib to reject the config with
		// "tls: invalid NextProtos value" before the
		// handshake even starts. We use a fixed sentinel
		// ALPN — see the Q3 section above for why a
		// version-suffixed token is the right shape.
		NextProtos: []string{alpnArxCoreV2},

		// TLS 1.3 only. D22: no downgrade. MinVersion and
		// MaxVersion are both set so a future lib change
		// or a misconfiguration cannot widen the range.
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,

		// Required to bypass the stdlib's chain
		// verification (which would reject the self-
		// signed cert). The actual security gate is
		// VerifyPeerCertificate below — see the method
		// comment for the full rationale.
		InsecureSkipVerify: true,

		// ClientAuth governs whether the SERVER
		// (this field is server-side semantics)
		// requests a cert from the connecting
		// client. The stdlib default
		// (NoClientCert) means the client does
		// not even present a cert, so
		// state.TLS.PeerCertificates is empty on
		// the server side and the signed-challenge
		// engine has no peer pub key to verify
		// against. RequireAnyClientCert asks the
		// client to send a cert but does not
		// require stdlib-side chain verification
		// (D22: chain verification is replaced by
		// TOFU; the actual security gate is
		// VerifyPeerCertificate above). On the
		// client side this field is ignored.
		ClientAuth: tls.RequireAnyClientCert,

		// Structural cert validation only (Flow 006 Decision 1): parse
		// the cert, confirm it is Ed25519. The TOFU trust decision no
		// longer happens here — verifyPeerCertificateImpl's doc
		// comment explains why: an unrecognised fingerprint must pass
		// the Decision 2 pairing-secret gate, which needs the
		// post-TLS mutual-challenge round trip (the HMAC tag rides
		// that exchange), not this pre-challenge callback. This
		// callback runs before we even know whether the pairing
		// check will pass, so pinning here would let an attacker's
		// fingerprint into the store before the real gate ever runs.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyPeerCertificateImpl(rawCerts, hostForCallback)
		},
	}
}

// verifyPeerCertificateImpl is the actual TOFU verification,
// factored out of the closure so it can be unit-tested directly
// without standing up a *tls.Config.
//
// Parameters:
//
//   - rawCerts: the peer certificate chain presented by the
//     remote (tls.Config.VerifyPeerCertificate callback arg #1).
//   - host: the peer host this verification is for. Captured
//     from buildTLSConfig's host parameter; for server-side
//     handshakes this is the remote UDP address's host part
//     (Q3 will set it from the accepted connection), for
//     client-side it is the dial target.
//   - known: the *KnownNodes store; checked and (on first
//     contact) pinned.
//   - self: this node's *Identity. Not strictly needed for the
//     TOFU check itself (fingerprint comes from rawCerts), but
//     kept in the signature for symmetry with buildTLSConfig
//     and to make the "self vs peer" split explicit at call
//     sites.
//   - log: the structured logger used to surface the D24 §2
//     operator alert on fingerprint mismatch. May be nil — the
//     helper guards against nil and is a no-op in that case so
//     callers that never inject a logger have zero log output.
//     The Q4 hard-reject integration test injects a capture
//     logger and asserts the formatted string contains BOTH the
//     expected and the presented fingerprint.
//
// Behaviour (D24 three-case contract):
//
//   - rawCerts is empty OR the first cert is malformed OR the
//     embedded public key is not Ed25519 → return an error.
//     The TLS handshake will fail. Defensive: a TLS library
//     that hands us a nil/garbage cert is a bug worth failing
//     loudly, not silently accepting.
//   - rawCerts is non-empty and the fingerprint is new
//     (Check returns (false, false)) → Pin the fingerprint,
//     return nil. The peer is now trusted for the lifetime
//     of the known-nodes file.
//   - rawCerts is non-empty and the fingerprint matches
//     (Check returns (true, false)) → return nil. Idempotent
//     success path on every reconnect from a known peer.
//   - rawCerts is non-empty and the fingerprint DIFFERS
//     (Check returns (false, true)) → return a hard-reject
//     error. The error message includes host, the pinned
//     (expected) fingerprint, and the presented (actual)
//     fingerprint, per D24 §2 ("operator alert" with both).
//     known-nodes is NOT updated — the pinned value is the
//     ground truth, and the attacker's key MUST NOT silently
//     overwrite it.
//
// Concurrency: this function does not mutate Transport state
// directly; it delegates Pin/Check to the *KnownNodes store
// which is itself thread-safe.
//
// Flow 006 Decision 1: this function no longer makes any TOFU trust
// decision — it is structural cert validation ONLY (chain-free parse +
// Ed25519 type check). The real admission decision (unrecognised
// fingerprint needs the Decision 2 pairing secret; recognised fingerprint
// needs the Decision 3 ratchet check) happens in the post-TLS mutual
// challenge (runMutualChallenge), because the pairing HMAC tag rides that
// exchange, not the TLS handshake. Pinning here (the pre-Flow-006
// behaviour) would record an attacker's fingerprint into the store before
// the pairing gate ever runs — see tofu.go's file header for the full
// rationale behind the fingerprint-keyed migration this depends on.
func verifyPeerCertificateImpl(rawCerts [][]byte, host string) error {
	// Defensive: an empty chain is a protocol-level bug in
	// the remote. Failing the handshake is correct.
	if len(rawCerts) == 0 {
		return fmt.Errorf("transport: TLS verify: peer presented no certificates (host=%q)", host)
	}

	// Parse the leaf cert. x509.ParseCertificate is the
	// canonical entry point; it does signature verification
	// against the cert's own public key, which for a
	// self-signed cert is the identity check at the x509
	// layer (confirms the cert was not tampered with in
	// transit — a separate concern from admission control,
	// which is the post-TLS challenge's job now).
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("transport: TLS verify: parse peer cert (host=%q): %w", host, err)
	}

	// The transport speaks only Ed25519 (D22: a node's
	// identity IS its Ed25519 public key). A peer presenting
	// an RSA/ECDSA cert is either a misconfigured client or
	// an active attacker trying to slip a different key type
	// past us — reject before the challenge phase even starts.
	if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {
		return fmt.Errorf("transport: TLS verify: peer cert is not Ed25519 (host=%q, key type=%T)", host, leaf.PublicKey)
	}

	return nil
}

// buildSelfSignedCert constructs a *tls.Certificate from an
// Ed25519 identity.
//
// The cert has no chain (no parent), no expiry enforcement
// (NotAfter is a far-future date chosen to outlive any plausible
// operator timeline), and a Subject that is a placeholder
// ("arx-core transport") because the cert's identity is the
// Ed25519 public key, not the CN/SAN — D22 explicitly says
// "a node's identity IS its Ed25519 public key". Operators
// verify peers by fingerprint, not by subject name.
//
// Why NotAfter is 9999-12-31 (the maximum x509 allows) and
// NOT time.Time{} (the literal "no expiry" sentinal):
// crypto/x509.ParseCertificate (and quic-go's own cert parser)
// reject a zero NotAfter as malformed in practice — the spec
// (RFC 5280) requires either a valid date or the absence of
// the field, but Go's x509 implementation does not encode
// "absence" and silently zero-fills, which then fails
// downstream parsers. 9999-12-31 is the de-facto "no expiry"
// sentinel in Go's x509 ecosystem and avoids the parser
// ambiguity. The choice is documented for OPERATIONS.md
// (key rotation is an explicit operator action per D24, not
// a calendar accident).
//
// KeyUsage and ExtKeyUsage are set to the minimum that
// quic-go + Go's tls package accept for a server cert.
// BasicConstraintsValid is set; IsCA is false (a self-signed
// leaf, not a self-signed CA — the TOFU model does not need
// CA capability).
//
// SubjectKeyId is derived from the public key (SHA-256 first
// 8 bytes) so a future cert rotation can issue a "same key,
// new cert" replacement without changing the identifier.
// AuthorityKeyId is identical (self-signed).
func buildSelfSignedCert(id *Identity) *tls.Certificate {
	pub := id.PublicKey()
	if len(pub) != ed25519PublicKeySize {
		// Defensive: Identity.Generate / Load both
		// return ed25519.PublicKey of the canonical
		// 32-byte length, so this branch should be
		// unreachable. Guarding against a future
		// crypto/ed25519 API change that would
		// otherwise cause a panic deep in x509
		// template marshalling.
		panic(fmt.Sprintf("transport: identity public key has unexpected length %d", len(pub)))
	}

	// Serial number: arbitrary, but x509 requires it
	// non-negative and unique enough. Using the SHA-256
	// of the public key as a stable per-identity serial
	// means two certs built from the same identity have
	// the same serial — fine, because there is only one
	// cert per identity in practice.
	pubSHA := sha256.Sum256(pub)
	serial := new(big.Int).SetBytes(pubSHA[:8])

	// SubjectKeyId / AuthorityKeyId: same as Serial, a
	// stable derivation from the public key. RFC 5280
	// recommends SHA-1 of the public key bits, but
	// SHA-256 (truncated) is permitted and we already
	// have the digest.
	skid := pubSHA[:8]

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "arx-core transport"},
		// NotBefore is "now" — back-dated certs are a
		// different footgun; using time.Now() is the
		// simplest correct choice.
		NotBefore: time.Now(),
		// NotAfter is 9999-12-31 — see the function
		// comment for why this is the "no expiry"
		// sentinel in Go's x509 ecosystem and why
		// time.Time{} does not work.
		NotAfter: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),

		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          skid,
		AuthorityKeyId:        skid,
	}

	// Build the cert. x509.CreateCertificate takes the
	// template, the parent cert (self-signed: same as
	// template), the public key, and the private key
	// wrapped as a crypto.Signer. Ed25519 satisfies
	// crypto.Signer via ed25519.PrivateKey.Sign; the
	// adapter is in quic_helpers.go so the unexported
	// privKey field is not touched from outside Identity.
	derBytes, err := x509.CreateCertificate(
		randReader,
		template,
		template, // self-signed: parent == template
		pub,
		ed25519SignerFromIdentity(id),
	)
	if err != nil {
		// x509.CreateCertificate on a well-formed
		// template with a valid Ed25519 key should
		// not error. Surfacing it as a panic is
		// correct: the alternative is a nil
		// tls.Certificate that would crash the
		// handshake with a less-actionable error
		// later. A constructor failure of this kind
		// is a programmer / library error, not an
		// operational one.
		panic(fmt.Sprintf("transport: build self-signed cert: %v", err))
	}

	return &tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  ed25519SignerFromIdentity(id),
		// Leaf is implicit from Certificate[0] for a
		// single-certificate chain.
	}
}

// ========================== Q3 — Listen, Dial, signed-challenge ==========================
//
// This block ships the runtime surface that turns the Q1
// Transport + Q2 builders into an actually-speaking QUIC node.
//
// Components added:
//
//   - Listen(ctx): bind UDP, accept connections, run the mutual
//     signed-challenge on every accept. Successful connections
//     are kept open until the context is cancelled or the
//     connection errors. R-group will hand them to the protocol
//     dispatch loop in a later task; in Q3 the established
//     connection is the unit of "handshake done".
//
//   - Dial(ctx, peer): open a QUIC connection to peer.Host,
//     run the mirror half of the same challenge, return the
//     established conn. R-group wires it to the peer-lifecycle.
//
//   - runMutualChallenge(conn, selfID, peerPub): the shared
//     handshake engine. Both sides run the same function —
//     each side challenges the peer and responds to the
//     peer's challenge in parallel. The function is symmetric
//     by design: Listen and Dial are thin entry points that
//     set up the cert-state and call into the same code.
//
//   - crossCheckPinned: defensive cross-check between the
//     fingerprint the TLS callback just pinned/verified and
//     the operator-supplied peer.Fingerprint (D24 §5). Empty
//     peer.Fingerprint = TOFU-on-first-contact, skip the
//     cross-check. Mismatch = hard-reject with an error that
//     names both fingerprints.
//
// Why a mutual challenge (not a one-way "server challenges
// client"): the brief says "both sides prove ownership". TLS
// already provides per-cert validation through the TOFU
// callback; the signed challenge adds a fresh-nonce proof that
// the peer currently holds the cert's private key, which is
// what closes a future quic-go-bug-or-cert-theft failure mode
// (D23: "an attacker who has the presented cert still cannot
// forge the Ed25519 signature without the private key").
//
// Why bidirectional streams: a QUIC bi stream gives both
// sides a private, ordered, reliable channel that the QUIC
// layer has already flow-controlled. We open one bi stream
// per side per direction, which means four stream operations
// per handshake (open / accept on each side). That is
// cheaper than custom framing and benefits from QUIC's stream
// reset semantics on error: a signature failure on one
// direction can be signalled by closing just that stream,
// not the whole connection.
//
// The protocol is described step-by-step in
// PROTOCOL.md (Q-group M2 task). The code below is the
// implementation; the doc is the protocol contract.
//
// What Q3 does NOT do (later group tasks):
//   - Hand the established conn to a protocol dispatch
//     loop: R-group.
//   - Maintain a peer roster with state + redial backoff:
//     R-group.
//   - Implement the K2 disabled-by-default gate: K-group.
//     Q3's Listen/Dial are unguarded; K2 is the layer that
//     decides whether to call them.
//
// ========================== Q4 — security-critical hard-reject wiring ==========================
//
// Q4 (this section's additions) is the security-critical push point
// for Group Q. It does NOT introduce a new public API; it adds the
// operator-alert emission the spec demands on the two hard-reject
// paths:
//
//   1. TOFU fingerprint mismatch (D24 §2 "operator alert"): the
//      TLS VerifyPeerCertificate callback now logs an ERROR with
//      BOTH the expected (pinned) and the presented (attacker)
//      fingerprints before returning the hard-reject error. The
//      test asserts the captured log contains both fingerprints.
//   2. Signed-challenge failure (D23 §4): runMutualChallenge now
//      logs an ERROR with the role label and the underlying error
//      when the verification step returns false or any stream
//      operation fails. The test asserts the log was emitted on
//      a real Dial → Listen loop where the server signs with the
//      wrong priv key.
//
// Two test-only injection points make the integration tests
// possible WITHOUT changing production behaviour:
//
//   - (*Transport).challengeSigner (unexported field): when
//     non-nil, the challenge engine uses this identity to sign
//     its OWN challenge responses instead of t.identity. The
//     forged-key test (Q4 Test 2) sets it on the SERVER to a
//     different key than the cert identity; the server presents
//     the honest cert (TLS succeeds because the client has the
//     honest fingerprint pinned) but signs the nonce with the
//     wrong key, and the client's runChallengeOutbound rejects
//     the signature. Production never sets this field; it is
//     only initialised by newTestTransportWithChallengeSigner
//     in quic_test.go. NOT a production knob — do not document
//     in README / PROTOCOL / OPERATIONS.
//   - (*Transport).logger (unexported field): a Logger interface
//     (defined in protocol.go) that the hard-reject and challenge
//     paths use to emit the operator alert. Defaults to
//     DiscardLogger() so production callers without an injected
//     logger have zero log output. The Q4 tests inject a capture
//     logger via WithLogger to assert the contract.
//
// Both injection points are documented at the call site AND in
// the field comment so a future reader cannot mistake them for
// production knobs.

// Listen binds the configured UDP address, accepts QUIC
// connections, and runs the signed-challenge handshake on
// every accepted conn. It blocks until ctx is cancelled or
// the underlying listener errors out.
//
// On a successful handshake the connection is kept open and
// the function logs at DEBUG that the peer is now
// established. R-group will replace the "keep open" stub with
// a hand-off to the protocol dispatch loop; the contract
// Listen provides today is "the conn is established and
// verified, do not tear it down on handshake failure".
//
// Error / lifecycle contract:
//
//   - ctx is cancelled at any point: the listener is closed
//     and Listen returns nil. Closing the listener causes
//     quic.Listener.Accept to return an error; the accept
//     loop treats that as the normal exit signal.
//   - quic.ListenAddr fails to bind (port in use, perm
//     denied, etc.): the error from quic-go is returned
//     wrapped with transport context; no goroutine was
//     started, the listener field stays nil.
//   - TLS handshake fails (TOFU hard-reject in the Q2
//     callback): quic-go's Accept returns an error, we
//     log at DEBUG and continue accepting. The TLS failure
//     already produced its own alert via the Q2 callback;
//     Listen is not the alert surface (D24 §2 places the
//     alert in the TLS callback path).
//   - Signed challenge fails: the connection is closed
//     with a quic application error (so the peer sees a
//     clean close rather than a half-open TCP-style
//     disconnect), the error is logged, and the accept
//     loop continues. This is what an attacker probing
//     for a stolen-cert / wrong-priv-key peer would hit.
//
// The function spawns one accept-loop goroutine and one
// per-connection goroutine. The per-connection goroutine
// exits when the connection is closed (handshake done or
// otherwise); the accept loop exits when the listener
// closes. ctx cancellation is the only intended exit
// during steady-state operation; in tests a context
// timeout is the standard teardown.
func (t *Transport) Listen(ctx context.Context) error {
	if t.listen == "" {
		// Q1 deliberately does not validate Listen;
		// K1 may add it. Catching the empty case here
		// is the kind of "fail loudly, not silently"
		// check that protects against a config that
		// forgot the field. The error message is
		// operator-actionable.
		return fmt.Errorf("transport: Listen: cfg.Listen is empty; configure transport.listen")
	}

	// Build a server-side *tls.Config. The host baked
	// into the VerifyPeerCertificate closure is "" —
	// a placeholder. quic-go calls tlsConf.GetConfigForClient
	// per accepted connection (see internal/handshake/
	// crypto_setup.go's setupConfigForServer wrapper
	// in quic-go), giving us a per-connection hook
	// where we install the *real* host closure.
	//
	// Why this indirection is necessary: quic-go's
	// ListenAddr takes a single *tls.Config and uses
	// it for every connection on the listener. The
	// stdlib tls.Config.GetConfigForClient hook is the
	// per-connection extension point — quic-go
	// honors it (it calls the hook during the
	// per-connection setupConfigForServer wrap) and
	// the returned *tls.Config is used for that
	// connection's TLS handshake. We use that hook
	// to install a fresh VerifyPeerCertificate with
	// the correct host (the remote address) baked in,
	// so the TOFU pin is keyed per-peer.
	tlsConf := t.buildTLSConfig("")
	// Install the per-connection override. The closure
	// receives *tls.ClientHelloInfo; quic-go's
	// setupConfigForServer wrapper sets info.Conn to
	// a net.Conn whose RemoteAddr() is the peer's
	// UDP address. We use that as the host for TOFU
	// keying.
	//
	// Concurrency: quic-go's docs state that
	// GetConfigForClient is called serially per
	// connection attempt (the lib holds a per-packet
	// lock during handshake setup). The closure
	// captures t by reference — Transport is alive
	// for the listener's lifetime, and t.identity +
	// t.known are immutable after New.
	tlsConf.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		host := ""
		if info.Conn != nil {
			host = info.Conn.RemoteAddr().String()
		}
		return t.buildTLSConfig(host), nil
	}

	// Bind the UDP socket. quic.ListenAddr takes a
	// string ("host:port"); we pass cfg.Listen verbatim
	// (Q1 stored it as-is). The "0" port (loopback test
	// mode) is handled by quic-go's listenUDP, which
	// resolves the *net.UDPAddr with port 0 and the OS
	// picks a free port; Listener.Addr() returns the
	// resolved address after the call returns.
	listener, err := quic.ListenAddr(t.listen, tlsConf, t.buildQUICConfig())
	if err != nil {
		return fmt.Errorf("transport: Listen: quic.ListenAddr(%q): %w", t.listen, err)
	}

	// Store the listener so a future Close (R-group) can
	// reach it, and so tests can assert the field is
	// populated after Listen. The lock is uncontended
	// in normal use (no one else writes the field).
	t.listenerMu.Lock()
	t.listener = listener
	t.listenerMu.Unlock()

	// Wait for every spawned handleAcceptedConn goroutine to finish
	// before Listen returns, on every exit path — see the connWG field
	// doc comment on Transport for why this matters (a caller who waits
	// for Listen to return gets a genuine "fully torn down" guarantee,
	// not just "stopped accepting new connections").
	defer t.connWG.Wait()

	// Flow 004 H5: the pending-handshake slot pool is per accept path. This is
	// the second accept path (Listen's own loop, alongside Run's acceptLoop),
	// so the pool must exist here too — handleAcceptedConn is reached through
	// BOTH loops, and a release against a pool that was never created here
	// would block forever on a nil channel.
	pool := t.ensurePendingHandshakePool()

	// Accept loop. We do NOT spawn a dedicated
	// goroutine here — the caller's expectation of
	// Listen is "block until ctx is done or a fatal
	// error". A dedicated goroutine would mean Listen
	// returns immediately, which is a different
	// contract (the K2 Run wrapper will be the layer
	// that spawns a goroutine and blocks on a done
	// channel).
	//
	// The loop exits on:
	//   - ctx cancellation: closes the listener, which
	//     causes Accept to return an error; we treat
	//     "listener closed" as the normal exit and
	//     return nil.
	//   - non-cancellation Accept error: log and
	//     return the error wrapped. This is a fatal
	//     condition (e.g. the UDP socket died); the
	//     caller decides whether to retry.
	for {
		// Check ctx first; closing the listener is
		// the explicit teardown signal. We use a
		// select with a short default-zero pattern
		// via a non-blocking check.
		select {
		case <-ctx.Done():
			// Best-effort close. listener.Close
			// may return an error if the socket
			// is already gone; we ignore it
			// because the goal here is
			// "guarantee Accept returns", not
			// "guarantee a clean shutdown".
			_ = listener.Close()
			return nil
		default:
		}

		// Accept blocks. quic-go's Accept takes a
		// ctx so we can interrupt it on
		// cancellation without closing the
		// listener first (the listener-close path
		// is the cleaner exit; the ctx-arg
		// path is the "ctx cancelled mid-block"
		// safety net).
		conn, err := listener.Accept(ctx)
		if err != nil {
			// "listener closed" is the expected
			// post-cancellation error. We
			// distinguish it by checking ctx:
			// if ctx is done, exit cleanly;
			// otherwise it's a real error.
			if ctx.Err() != nil {
				return nil
			}
			// Some quic-go versions return a
			// sentinel for "server closed" rather
			// than wrapping ctx.Err. Match by
			// string to stay version-portable.
			if errors.Is(err, quic.ErrServerClosed) || isClosedListenerErr(err) {
				return nil
			}
			return fmt.Errorf("transport: Listen: accept: %w", err)
		}

		// Per-connection handshake in a goroutine.
		// We do not block the accept loop on
		// handshake completion — a slow / stuck
		// peer must not stall acceptance of new
		// peers. The goroutine owns the conn's
		// lifecycle: when handleAcceptedConn
		// returns, the conn has been closed (or
		// is about to be). Tracked via connWG so
		// Listen's return is a genuine "fully torn
		// down" signal, not just "stopped accepting."
		//
		// Flow 004 H5: claim a pending-handshake slot first, mirroring
		// acceptLoop's claim — handleAcceptedConn releases it right after the
		// challenge returns, so the claim and the release must be paired on
		// every accept path.
		select {
		case pool <- struct{}{}:
			// Slot claimed: handleAcceptedConn releases it.
		default:
			_ = conn.CloseWithError(0, "transport: too many pending handshakes")
			continue
		}

		t.connWG.Add(1)
		go func() {
			defer t.connWG.Done()
			t.handleAcceptedConn(ctx, conn)
		}()
	}
}

// handleAcceptedConn runs the signed-challenge handshake on
// a single accepted conn and keeps the conn open on
// success.
//
// The function is the per-connection goroutine body
// spawned by Listen's accept loop. It is unexported because
// the only caller is Listen; the symmetry with Dial's
// challenge handling lives in runMutualChallenge, which
// both sides call.
//
// hostForTofu is the remote address string that the TLS
// callback already used to pin the fingerprint. After
// handshake completion we re-read the pinned value to
// perform the cross-check against the operator-supplied
// peer.Fingerprint (D24 §5): if a PeerConfig in t.peers
// matches this host and the config fingerprint is
// non-empty, it must equal the pinned value. The
// cross-check is defensive (the TLS callback already
// verified the cert) but catches operator typos in
// config: a typo in fingerprint would otherwise silently
// be accepted on the first contact and only fail on
// reconnect.
//
// On any failure the conn is closed with a quic
// application error so the peer sees a structured close
// rather than a half-open reset. The error is logged
// at DEBUG; Q4 will add a security-grade ERROR-level
// alert for the forged-key path specifically.
func (t *Transport) handleAcceptedConn(ctx context.Context, conn *quic.Conn) {
	// Resolve the operator-declared expectation (D24 §5), if any,
	// BEFORE running the mutual challenge — Flow 006 moved this check
	// inside runMutualChallenge itself so a mismatch is caught before
	// Pin is ever called (see that function's doc comment for why:
	// otherwise an unexpected-but-pairing-secret-valid fingerprint gets
	// pinned before the operator's own expectation has a chance to
	// reject it). R1 will replace this host-based PeerConfig match with
	// a proper peer state machine; for now it is correct and sufficient.
	// Decision S9 of Flow 004: the inbound side no longer cross-checks by
	// remote host (that match was unreliable — NAT/port churn, and it
	// duplicated what the strict allowlist check now does by fingerprint
	// instead). Passing "" here means "no host-based cross-check"; AL3 adds
	// a separate, fingerprint-based allowlist check inside
	// runMutualChallenge for the StrictPeerAllowlist=true case. The dial
	// side (not this function) is unaffected — it still has
	// peer.Fingerprint directly from the PeerConfig being dialed and does
	// not go through this lookup at all.
	expectedFingerprint := ""

	// Run the mutual challenge. The function is
	// symmetric: server and client run the same code
	// and the per-direction roles (challenger vs
	// responder) are encoded by stream-initiation
	// direction.
	peerPub, err := t.runMutualChallenge(ctx, conn, "server", expectedFingerprint)

	// Flow 004 H5: release the pending-handshake slot claimed by the accept
	// loop here, at the single point where both paths pass — immediately after
	// the challenge returns, on the failure path as well as the success path,
	// and before DispatchConn. This must NOT be a defer at the top of the
	// function: DispatchConn blocks for the whole life of an authenticated
	// conn, so a deferred release would keep one slot claimed by every healthy
	// peer and the cap would fill up with authenticated connections instead of
	// bounding the unauthenticated challenge window.
	<-t.pendingHS

	if err != nil {
		// Log + close. We do NOT return the
		// error to the caller of Listen: a
		// single peer failing the challenge
		// must not tear down the listener.
		_ = peerPub // peerPub may be nil on early failure
		closeWithChallengeErr(conn, err)
		return
	}

	// Handshake done. Hand off to the protocol dispatch loop with
	// the Flow 004 C2 router as the telemetry handler — this is the
	// F4 finding's fix: Q3/R3 left this a stub that just kept the
	// conn open (see the historical comment this replaces), so every
	// incoming EventForward frame on the listener side had nowhere
	// to go. DispatchConn blocks until the conn closes or ctx is
	// cancelled, same as peer.run's dialer-side call — R3's listener-
	// side follow-up is closed as of Flow 004.
	//
	// No control handler is wired (noopControlHandler): v0.1.0's
	// control-plane surface (Ping/Pong, RuleUpdate/RuleUpdateAck) is
	// out of Flow 004's scope — only the telemetry/EventForward path
	// was the F4 gap.
	_ = DispatchConn(ctx, conn, routerTelemetryHandler{t: t}, noopControlHandler{}, discardPeerDebugLogger{})
	// Defensive close, mirroring peer.run's own post-DispatchConn
	// cleanup: DispatchConn should already have closed the conn on
	// its exit path, but a double-close is a quic-go no-op, not an
	// error, so this is cheap insurance against a future DispatchConn
	// change that forgets.
	_ = conn.CloseWithError(0, "server: dispatch loop returned")
}

// Dial opens a QUIC connection to peer.Host, runs the
// signed-challenge handshake, and returns the established
// conn on success.
//
// The function is the client-side mirror of Listen: it
// builds a client-side *tls.Config (with the dial target
// as the host for TOFU keying) and runs the same
// runMutualChallenge engine against the accepted conn.
//
// After the TLS handshake completes, the TOFU callback
// has already pinned the server's fingerprint under
// peer.Host (first contact) or hard-rejected the
// handshake (subsequent mismatch). Dial then runs the
// application-level signed challenge. The cross-check
// against peer.Fingerprint is the same defensive guard
// as in handleAcceptedConn.
//
// Error contract:
//
//   - ctx cancellation: returns ctx.Err() wrapped.
//   - quic.DialAddr failure (network, addr resolution,
//     TOFU hard-reject via the TLS callback): returns
//     the lib error wrapped. The hard-reject path
//     already produced its alert via the TLS callback
//     (Q2).
//   - Signed challenge failure: the conn is closed,
//     the error is returned to the caller. Unlike
//     Listen, a Dial failure is the caller's problem
//     to handle (redial backoff is R-group's job), so
//     we propagate.
//
// On success the returned *quic.Conn is the
// established, verified conn. R-group hands it to the
// peer lifecycle; in Q3 the caller is the test loop,
// which closes the conn when done.
func (t *Transport) Dial(ctx context.Context, peer PeerConfig) (*quic.Conn, error) {
	if peer.Host == "" {
		return nil, fmt.Errorf("transport: Dial: peer.Host is empty")
	}

	// Client-side *tls.Config. Host is peer.Host so
	// the TOFU callback keys the pin by the dial
	// target — the same key the operator would
	// hand-edit in known-nodes.
	tlsConf := t.buildTLSConfig(peer.Host)

	// Open the QUIC connection. quic.DialAddr
	// returns after the TLS handshake completes,
	// which means by the time we have the conn
	// the TOFU pin/check has already run. A
	// hard-reject surfaces here as a DialAddr
	// error.
	conn, err := quic.DialAddr(ctx, peer.Host, tlsConf, t.buildQUICConfig())
	if err != nil {
		return nil, fmt.Errorf("transport: Dial: quic.DialAddr(%q): %w", peer.Host, err)
	}

	// Run the mutual challenge. We pass "client" as
	// the role label only for logging — the engine
	// itself is symmetric and the role does not
	// change its behaviour. peer.Fingerprint (if the
	// operator declared one) is the D24 §5 defensive
	// cross-check — runMutualChallenge rejects a
	// mismatch BEFORE Pin ever runs (see its doc
	// comment for why this ordering matters).
	_, err = t.runMutualChallenge(ctx, conn, "client", peer.Fingerprint)
	if err != nil {
		closeWithChallengeErr(conn, err)
		return nil, fmt.Errorf("transport: Dial: signed challenge to %q: %w", peer.Host, err)
	}

	return conn, nil
}

// runMutualChallenge is the shared handshake engine. Both
// Listen (per accepted conn) and Dial call it. The
// function runs the two directions in parallel — each
// side challenges the peer and responds to the peer's
// challenge — so each side proves possession of the
// Ed25519 private key matching the cert it just
// presented during TLS.
//
// The protocol on a single bidirectional stream:
//
//  1. Challenger opens a bi stream, writes 32-byte nonce.
//  2. Responder accepts the stream, reads 32-byte nonce,
//     signs with own privKey, writes 64-byte signature
//     back, closes the stream.
//  3. Challenger reads 64-byte signature, verifies with
//     peer's pub key from the TLS cert.
//
// Both sides of the connection run the same function;
// the challenger role is taken by whoever opens the
// bi stream first, the responder by whoever accepts.
// We use QUIC's bi-stream semantics: each side opens
// one bi stream (its "outgoing challenge" stream) and
// accepts one (its "incoming challenge" stream). The
// two streams are independent and the directions
// proceed in parallel, so the handshake is one
// round-trip's worth of latency on the wire, not two.
//
// Parameters:
//
//   - ctx: the caller's context. Used as the deadline
//     for the handshake's stream operations. Cancellation
//     tears down the in-flight streams via QUIC's
//     stream-context machinery.
//   - conn: the established QUIC connection. The
//     caller is responsible for closing it on failure;
//     runMutualChallenge does not own the conn's
//     lifecycle past "handshake done".
//   - role: a label ("server" / "client") used only
//     for error messages and future logging. Does not
//     affect behaviour.
//
// Returns the peer's public key on success (extracted
// from the TLS cert, so the caller has it for any
// follow-up protocol work) and an error on any
// failure. A nil error with a non-nil pub key is the
// only "handshake complete" signal.
//
// The function does not mutate Transport state. The
// only Transport-level collaborator it uses is
// t.identity, which is read-only.
//
// Pairing-secret check (Decision S3 of Flow 004, see DECISIONS.md):
// alongside the Ed25519 signature, each direction exchanges a pairing HMAC
// tag (see runChallengeOutbound / runChallengeInbound). The single secret we
// expect FROM the peer, and the single secret WE prove knowledge of, are
// resolved here before the two directions run:
//
//   - Unrecognised fingerprint (first contact): the peer's tag is checked
//     against Config.PairingSecret, and our own proof is Config.PairingSecret.
//   - Recognised fingerprint (already pinned): the peer's tag is NOT
//     re-checked on reconnect — TLS plus the per-session signature check
//     authenticate it. ourProof stays Config.PairingSecret (kept for symmetry
//     with runChallengeInbound; not used to verify a known peer).
//
// On full success only Pin runs (first contact or address-refresh). The
// ratchet commit that previously ran here is gone — Decision S3 removed the
// ratchet entirely; a pinned fingerprint no longer re-derives a per-pair
// secret after the session.
// Change (Task P3, Decision S1 of Flow 004): before the two halves run, this
// function resolves the inputs both transcripts need — the session TLS exporter,
// both fingerprints, and the two roles — so the verifier rebuilds byte-for-byte
// the transcript the prover signed without the two halves talking to each other.
// A failure to get the exporter aborts the session before any challenge is
// attempted, because without the exporter there is no transcript to sign over.
// expectedFingerprint is the D24 §5 defensive cross-check (Flow 006:
// adapted to fingerprint-keyed storage, and — critically — moved to run
// BEFORE Pin, not after). If non-empty, it is the operator-declared
// PeerConfig.Fingerprint for this peer (the dial side has it directly; the
// server side resolves it by matching the remote host against t.peers,
// see handleAcceptedConn). A mismatch here is rejected immediately,
// before the pairing-secret gate even runs and before Pin is ever called
// — this is what prevents an unexpected-but-pairing-secret-valid
// fingerprint (e.g. a rotated/attacker key at a host the operator
// declared a specific fingerprint for) from being silently pinned before
// the operator's own expectation gets a chance to reject it. An empty
// expectedFingerprint (the common case — TOFU on first contact, D24 §5)
// skips this check entirely.
func (t *Transport) runMutualChallenge(ctx context.Context, conn *quic.Conn, role, expectedFingerprint string) (ed25519.PublicKey, error) {
	// Bound the entire mutual-challenge exchange by a deadline (H3 of
	// Flow 004). Without this, a peer that completes TLS but never
	// speaks the challenge protocol can stay open indefinitely: our own
	// KeepAlivePeriod acks the peer's keepalive traffic, which prevents
	// quic-go's MaxIdleTimeout from ever firing. The wrapped ctx is the
	// SAME variable as the function parameter (Go reuses it via := in
	// this scope, no shadowing), so it is the ctx passed to both
	// runChallengeOutbound / runChallengeInbound below.
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()

	// The deadline must actually tear the connection DOWN, not just
	// cancel this ctx. runChallengeInbound's AcceptStream(ctx) is cut by
	// this ctx, but runChallengeOutbound's io.ReadFull is bound to the
	// connection's INTERNAL ctx (quic-go derives stream reads from the
	// conn ctx, not the ctx passed to OpenStreamSync) — so on a silent
	// peer the outbound goroutine keeps blocking and runMutualChallenge
	// (which waits for BOTH goroutines) hangs forever. Closing the conn
	// cancels that internal ctx and aborts the read, making the deadline
	// real. The done channel is closed when the handshake finishes
	// (success or failure); close(done) is registered AFTER cancel() in
	// defer order, so it fires FIRST on return and the inner select
	// double-checks done is closed before honoring ctx.Done() — a
	// handshake that completes right at the deadline is never torn down.
	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			select {
			case <-done:
				// Handshake finished — leave the conn to the caller.
			default:
				// Deadline fired before completion — drop the conn.
				closeWithChallengeErr(conn, errHandshakeTimeout)
			}
		case <-done:
		}
	}()

	// Extract the peer's public key from the TLS
	// cert. This is the key the peer's signed
	// challenge MUST be verifiable against. We
	// grab it once, at handshake-completion time,
	// and pass it to both verification calls.
	state := conn.ConnectionState()
	if len(state.TLS.PeerCertificates) == 0 {
		return nil, fmt.Errorf("transport: %s: signed challenge: peer presented no certificates", role)
	}
	leaf := state.TLS.PeerCertificates[0]
	peerPub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("transport: %s: signed challenge: peer cert public key is not Ed25519 (got %T)", role, leaf.PublicKey)
	}

	peerFingerprint := fingerprintOf(peerPub)

	// Strict allowlist gate (AL3, Decision S9 of Flow 004): on the accept
	// side only, with StrictPeerAllowlist=true, an unlisted fingerprint is
	// rejected here — before either half of the challenge runs, and before
	// the pairing-secret tag is ever checked. This is identity-only
	// admission: a peer that knows the pairing secret but is not in the
	// configured allowlist still does not get in. The dial side is
	// unaffected (role == "client" here means we are the one dialing OUT —
	// the allowlist is only meaningful for who is allowed to call IN).
	if role == "server" && t.strictPeerAllowlist {
		if _, ok := t.configuredPeerByFingerprint(peerFingerprint); !ok {
			if t.logger != nil {
				t.logger.Errorf("transport: %s: fingerprint %s not in StrictPeerAllowlist (Decision S9 hard-reject)", role, peerFingerprint)
			}
			t.emitSecurityEvent(SecurityEvent{
				SourceAddr:  conn.RemoteAddr().String(),
				Fingerprint: peerFingerprint,
				Reason:      SecurityEventNotInAllowlist,
			})
			return nil, fmt.Errorf("transport: %s: fingerprint %s not in StrictPeerAllowlist", role, peerFingerprint)
		}
	}

	// The v2 transcript (Decision S1 of Flow 004) is bound to this session's
	// TLS exporter value, so both halves can rebuild byte-for-byte the same T
	// without the peer telling them what T was. Getting it here (not inside
	// the goroutines) means a failure is one error path in one place, and it
	// fails the session BEFORE any challenge runs: without the exporter there
	// is no transcript to sign or verify, so the exchange cannot proceed at
	// all. An error here is not a peer's fault — it is this node's TLS state
	// being unusable (e.g. a handshake that did not complete cleanly), so it
	// is reported as a transport failure, not as a challenge failure.
	exporter, err := sessionExporter(conn)
	if err != nil {
		return nil, fmt.Errorf("transport: %s: session exporter: %w", role, err)
	}

	signer := t.effectiveSigner()
	// The override (Q4 test injection point) lets a Transport present a cert
	// built from t.identity but sign challenges with a different key — the
	// forged-key attacker scenario. In production effectiveSigner() returns
	// t.identity, so the fingerprint here is the same one the peer sees in the
	// cert, and the transcript built from it matches what the peer expects.
	selfFingerprint := fingerprintOf(signer.PublicKey())

	// The roles are resolved once here rather than inside each half. The
	// transcript binds the prover's role (Decision S1), so each half needs a
	// DIFFERENT role value: inbound signs as our own role, outbound verifies
	// against the peer's. Deriving both from `role` keeps the two halves from
	// disagreeing about who is the prover — the disagreement itself would be
	// the reflection attack.
	var selfRole, peerRole byte
	if role == "client" {
		selfRole, peerRole = roleClient, roleServer
	} else {
		selfRole, peerRole = roleServer, roleClient
	}

	if expectedFingerprint != "" && expectedFingerprint != peerFingerprint {
		cerr := errFingerprintCrossCheck{
			host:      conn.RemoteAddr().String(),
			expected:  expectedFingerprint,
			presented: peerFingerprint,
		}
		if t.logger != nil {
			t.logger.Errorf("transport: %s: fingerprint cross-check MISMATCH (D24 §5 hard-reject): %v", role, cerr)
		}
		// EV1 (Decision S8): the event is emitted through the single point,
		// which also guards against a panicking implementation. Fingerprint
		// here is the PRESENTED one — the operator-configured expected value
		// is only what the operator believed the peer should be, and a
		// mismatch is exactly the case where those two disagree.
		t.emitSecurityEvent(SecurityEvent{
			SourceAddr:  conn.RemoteAddr().String(),
			Fingerprint: peerFingerprint,
			Reason:      SecurityEventPinnedCrossCheckMismatch,
		})
		return nil, cerr
	}

	// Pairing-secret check (Decision S3): only a NEW fingerprint must
	// prove knowledge of the mesh secret. A fingerprint already pinned
	// in known-nodes is authenticated by TLS + the signature check
	// alone — the tag is not re-verified on reconnect.
	known := t.known.Check(peerFingerprint)
	expectedSecret := t.pairingSecret
	if known {
		expectedSecret = ""
	}
	ourProof := t.pairingSecret

	// Two concurrent goroutines: one opens a bi
	// stream and challenges the peer (we send a
	// nonce, expect a signature + pairing tag back), the other
	// accepts a bi stream and responds to the
	// peer's challenge (we read a nonce, send a
	// signature + our own pairing tag back). Each goroutine returns an
	// error; the join is a "first error wins,
	// second goroutine observed via the
	// cancellation it sees on conn close".
	errCh := make(chan error, 2)
	// Change (Task P3): both halves now also receive the transcript inputs —
	// the two fingerprints, the resolved roles and the session exporter. They
	// are computed once here so the two halves cannot disagree about what T
	// is (see the role resolution above).
	go func() {
		errCh <- runChallengeOutbound(ctx, conn, peerPub, expectedSecret, role, selfFingerprint, peerFingerprint, peerRole, exporter)
	}()
	go func() {
		errCh <- runChallengeInbound(ctx, conn, signer, ourProof, role, selfFingerprint, peerFingerprint, selfRole, exporter)
	}()
	// Wait for both directions. The first non-nil
	// error is the failure; the second is either
	// nil (the other side completed cleanly) or a
	// cancellation-from-conn-close (the quic-go
	// machinery aborts in-flight stream operations
	// when the conn is closed by the other side).
	var firstErr error
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		// D23 §4 operator alert: the signed-challenge
		// engine returned a failure. The "what" is the
		// underlying error (signature verification
		// failure, pairing-secret mismatch, stream
		// open/read/write failure, etc.);
		// the "where" is the role label so an operator
		// reading the log can tell which side of the
		// connection observed the failure. The "who" is
		// the remote address — already in the QUIC conn
		// context, but we surface it here too so a log
		// aggregator without QUIC awareness can still
		// attribute the alert to a peer.
		//
		// Logger is checked against nil (rather than
		// defaulted to DiscardLogger) because the
		// DiscardLogger default is set in New; if a
		// future caller mutates t.logger to nil we want
		// to be defensive — a nil call would panic.
		if t.logger != nil {
			t.logger.Errorf(
				"transport: signed challenge FAILED (role=%s, remote=%s): %v",
				role, conn.RemoteAddr().String(), firstErr,
			)
		}
		reason := SecurityEventChallengeFailure
		// EV1 (Decision S8): same single emission point. peerFingerprint is
		// the fingerprint the peer presented at handshake completion — on this
		// path the signature failed but the certificate is still what
		// identifies the connection, so the event carries it.
		t.emitSecurityEvent(SecurityEvent{
			SourceAddr:  conn.RemoteAddr().String(),
			Fingerprint: peerFingerprint,
			Reason:      reason,
		})
		return nil, firstErr
	}

	// Full session success: commit trust state.
	if err := t.known.Pin(conn.RemoteAddr().String(), peerFingerprint, t.securityCallbacks); err != nil {
		return nil, fmt.Errorf("transport: %s: signed challenge: pin fingerprint=%s: %w", role, peerFingerprint, err)
	}

	return peerPub, nil
}

// errPairingSecretMismatch is the sentinel error runChallengeOutbound
// returns when the peer's pairing HMAC tag does not match the single
// expected secret (Decision S3 of Flow 004). runMutualChallenge returns
// it verbatim on first contact with an unrecognised fingerprint whose tag
// is wrong — the fingerprint was never pinned, so the session is rejected
// with SecurityEventChallengeFailure.
var errPairingSecretMismatch = fmt.Errorf("transport: pairing secret verification FAILED")

// errHandshakeTimeout is the sentinel returned by runMutualChallenge when
// the entire mutual-challenge exchange exceeds handshakeTimeout (H3 of
// Flow 004). It is also the reason the deadline goroutine closes the
// connection: a peer that completes TLS but never speaks the challenge
// protocol must be dropped, not left open.
var errHandshakeTimeout = errors.New("transport: mutual-challenge handshake timed out")

// runChallengeOutbound is the "we challenge the peer"
// half of the mutual handshake. We open a bi stream,
// write a 32-byte nonce, read a 64-byte signature followed
// by a 32-byte pairing HMAC tag, verify both.
//
// Change (Task P3, Decision S1 of Flow 004): the signature and the tag are
// verified against the v2 transcript T, not against the raw nonce. The
// verifier rebuilds byte-for-byte the transcript the PROVER (the peer) signed,
// so it passes the peer's role — not its own — to challengeTranscript. The
// unused *Identity parameter is gone: this half only verifies a foreign
// signature, it never signs, so it has no signing identity to use.
//
// Stream lifecycle: we own the stream for the duration
// of this call. On any failure we close the stream
// with a ResetStream so the peer's reader returns an
// error rather than blocking; the caller's caller
// (runMutualChallenge) then closes the conn.
//
// expectedSecret is the single pairing secret the peer must prove knowledge
// of, or "" to skip the pairing-tag check entirely. Decision S3 of Flow 004
// (see DECISIONS.md): the pairing tag is a first-contact admission gate only,
// not a per-session proof. A "" expectedSecret means "known peer, already
// pinned — do not re-check the tag"; the peer is authenticated by TLS plus
// the per-session signature check alone. A non-empty expectedSecret means
// "first contact with an unrecognised fingerprint" — the peer's tag must
// equal pairingTagV2(expectedSecret, T), otherwise the session is rejected
// with errPairingSecretMismatch.
//
// On success returns nil. On any failure returns the underlying error.
func runChallengeOutbound(
	ctx context.Context,
	conn *quic.Conn,
	peerPub ed25519.PublicKey,
	expectedSecret string,
	role string,
	selfFP, peerFP string,
	peerRole byte,
	exporter []byte,
) error {
	// Open a bi stream. OpenStreamSync blocks until
	// the peer has flow-control credit to accept a
	// new stream; with the lib defaults (100
	// incoming streams) this never blocks in
	// practice for a 1:1 handshake.
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("transport: %s: challenge outbound: open stream: %w", role, err)
	}
	// Bound this stream with an absolute deadline (H4 of Flow 004). The
	// mutual-challenge ctx in runMutualChallenge is cut by handshakeTimeout,
	// but quic-go derives stream reads/writes from the connection's internal
	// ctx, not the ctx passed to OpenStreamSync — so on a silent peer the
	// deadline here is what actually tears the blocking Read down. The error
	// is ignored: SetDeadline on a QUIC stream almost never fails, and the
	// ctx deadline in runMutualChallenge is a backstop that fires anyway.
	_ = stream.SetDeadline(time.Now().Add(handshakeTimeout))
	// Best-effort cleanup on any error path. We
	// close the stream for write (CancelWrite) so
	// the peer's read returns an error promptly
	// rather than blocking on the rest of the
	// payload. The conn-level close is the caller's
	// responsibility (runMutualChallenge's caller
	// invokes closeWithChallengeErr on the conn).
	defer func() {
		if err != nil {
			stream.CancelWrite(0)
			stream.CancelRead(0)
		}
	}()

	// Generate a fresh 32-byte nonce. crypto/rand
	// is the canonical source; the birthday-bound
	// argument for nonce uniqueness is documented
	// on challengeNonceSize.
	nonce := make([]byte, challengeNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("transport: %s: challenge outbound: read nonce: %w", role, err)
	}

	// Write the nonce, exactly 32 bytes. We use
	// writeAll to handle short writes (the QUIC
	// stream Write may return a partial count under
	// back-pressure, and a literal io.WriteFull does
	// not exist in stdlib — io.CopyN is the closest
	// but a hand-rolled loop is clearer here).
	if _, err := writeAll(stream, nonce); err != nil {
		return fmt.Errorf("transport: %s: challenge outbound: write nonce: %w", role, err)
	}

	// Read exactly signature+HMAC bytes in one shot — the peer writes
	// both in a single response (runChallengeInbound below).
	resp := make([]byte, challengeSignatureSize+challengeHMACSize)
	if _, err := io.ReadFull(stream, resp); err != nil {
		return fmt.Errorf("transport: %s: challenge outbound: read signature+pairing-tag: %w", role, err)
	}
	sig := resp[:challengeSignatureSize]
	tag := resp[challengeSignatureSize:]

	// Rebuild the transcript the peer signed (Task P3, Decision S1 of Flow
	// 004). Both the signature check and the pairing-tag check below use the
	// SAME T: the peer signs/tags over T, so the verifier must reproduce T
	// exactly — including the peer's role (peerRole, not our own role: the
	// prover here is the peer).
	transcript := challengeTranscript(peerRole, peerFP, selfFP, nonce, exporter)

	// Verify the signature against the v2 transcript (Decision S1 of Flow
	// 004): T binds the peer's OWN role (peerRole — the prover here is the
	// peer, not us), both fingerprints, this challenge's nonce, and the
	// session's TLS exporter value. A forged signature still fails (same
	// guarantee as before, now also bound to this exchange specifically — not
	// just "any valid signature by this key over any 32 bytes").
	if !VerifyChallenge(peerPub, transcript, sig) {
		return fmt.Errorf("transport: %s: challenge outbound: signature verification FAILED (peer does not hold the private key for the presented cert)", role)
	}

	// Pairing-secret verification (Decision S3 of Flow 004): the signature
	// alone only proves "same private key as the presented cert" — it says
	// nothing about whether this cert was ever authorized to join this mesh.
	// The tag is checked against the single expected secret. A ""
	// expectedSecret means the peer is already pinned (known fingerprint) —
	// the tag is not re-checked on reconnect (first-contact admission gate
	// only). A non-empty expectedSecret means first contact: the tag must
	// equal pairingTagV2(expectedSecret, transcript), else reject.
	if expectedSecret == "" {
		// Known peer, already pinned — the pairing tag is not
		// re-checked on reconnect (Decision S3: the tag is a
		// first-contact admission gate, not a per-session proof).
		return nil
	}
	if !hmac.Equal(pairingTagV2(expectedSecret, transcript), tag) {
		return fmt.Errorf("%w (role=%s)", errPairingSecretMismatch, role)
	}
	return nil
}

// runChallengeInbound is the "we respond to the peer's
// challenge" half of the mutual handshake. We accept a
// bi stream, read a 32-byte nonce, sign with own
// privKey, and write the 64-byte signature followed by
// our own 32-byte pairing HMAC tag (Flow 006 Decisions
// 2/3) back in one response.
//
// Change (Task P3, Decision S1 of Flow 004): what we sign and what we tag is
// the v2 transcript T, not the raw nonce. We are the PROVER here, so T carries
// our own role (selfRole) with our fingerprint as the prover's — the mirror of
// runChallengeOutbound, which passes the peer's role when checking our proof.
//
// Errors here are the peer's fault: a nonce that does
// not arrive, a stream that never opens, etc. We do
// NOT classify a peer's signature or pairing-secret
// verification failure here — that happens in
// runChallengeOutbound when we read and verify the
// peer's response.
//
// ourProof is the single pairing secret we prove knowledge of — Decision
// 2's mesh-wide secret on first contact, or Decision 3's
// PairingSecretCurrent for a returning peer (see runMutualChallenge's doc
// comment for how the caller resolves this value).
func runChallengeInbound(
	ctx context.Context,
	conn *quic.Conn,
	self *Identity,
	ourProof string,
	role string,
	selfFP, peerFP string,
	selfRole byte,
	exporter []byte,
) error {
	// Accept a bi stream opened by the peer.
	// AcceptStream blocks until the peer opens one.
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return fmt.Errorf("transport: %s: challenge inbound: accept stream: %w", role, err)
	}
	// Bound this stream with an absolute deadline (H4 of Flow 004). The
	// mutual-challenge ctx in runMutualChallenge is cut by handshakeTimeout,
	// but quic-go derives stream reads/writes from the connection's internal
	// ctx, not the ctx passed to AcceptStream — so on a silent peer the
	// deadline here is what actually tears the blocking Read down. The error
	// is ignored: SetDeadline on a QUIC stream almost never fails, and the
	// ctx deadline in runMutualChallenge is a backstop that fires anyway.
	_ = stream.SetDeadline(time.Now().Add(handshakeTimeout))
	defer func() {
		if err != nil {
			stream.CancelWrite(0)
			stream.CancelRead(0)
		}
	}()

	// Read 32-byte nonce.
	nonce := make([]byte, challengeNonceSize)
	if _, err := io.ReadFull(stream, nonce); err != nil {
		return fmt.Errorf("transport: %s: challenge inbound: read nonce: %w", role, err)
	}

	// Sign the v2 transcript, not the raw nonce (Decision S1 of Flow
	// 004): T binds OUR role (selfRole — we are the prover here),
	// both fingerprints, this challenge's nonce, and the session's TLS exporter
	// value, closing the reflection/relay attacks (see pairing.go's
	// challengeTranscript doc comment for the full rationale).
	//
	// SignChallenge is the identity.go wrapper around ed25519.Sign; it returns
	// ([]byte, error) for symmetry with future hash-mode signing, but in
	// practice never errors for Ed25519.
	transcript := challengeTranscript(selfRole, selfFP, peerFP, nonce, exporter)
	sig, err := self.SignChallenge(transcript)
	if err != nil {
		return fmt.Errorf("transport: %s: challenge inbound: sign transcript: %w", role, err)
	}
	if len(sig) != challengeSignatureSize {
		// Defensive: a future crypto/ed25519
		// change that returns a different
		// signature length would break the
		// peer's reader. Catch it here.
		return fmt.Errorf("transport: %s: challenge inbound: signature length %d, want %d",
			role, len(sig), challengeSignatureSize)
	}

	// Compute our pairing tag over the same transcript we signed (Task P3)
	// and write signature+tag together in one response — matches the single
	// ReadFull on the challenger side.
	tag := pairingTagV2(ourProof, transcript)
	resp := make([]byte, 0, challengeSignatureSize+challengeHMACSize)
	resp = append(resp, sig...)
	resp = append(resp, tag...)
	if _, err := writeAll(stream, resp); err != nil {
		return fmt.Errorf("transport: %s: challenge inbound: write signature+pairing-tag: %w", role, err)
	}
	return nil
}

// configuredPeerByFingerprint looks up the operator-declared PeerConfig
// whose Fingerprint matches fp. Only entries with a non-empty Fingerprint
// are considered — an empty Fingerprint means TOFU-on-first-contact, not a
// match target. Returns the PeerConfig and true on a match, or a zero
// PeerConfig and false otherwise.
//
// Reads are protected by rosterMu (RLock): t.peers can be mutated
// concurrently by AddPeer/RemovePeer while a handshake is in flight.
func (t *Transport) configuredPeerByFingerprint(fp string) (PeerConfig, bool) {
	t.rosterMu.RLock()
	defer t.rosterMu.RUnlock()
	for _, p := range t.peers {
		if p.Fingerprint != "" && p.Fingerprint == fp {
			return p, true
		}
	}
	return PeerConfig{}, false
}

// errFingerprintCrossCheck is the typed error returned
// when the cross-check between the operator-supplied
// peer.Fingerprint and the known-nodes pin disagrees.
// The string form includes both fingerprints so
// operators can diagnose the typo / rotation drift
// without grepping logs.
type errFingerprintCrossCheck struct {
	host      string
	expected  string // operator-supplied (config)
	presented string // pinned in known-nodes by TLS callback
}

func (e errFingerprintCrossCheck) Error() string {
	return fmt.Sprintf("fingerprint cross-check mismatch for %q: config=%s, pinned=%s",
		e.host, e.expected, e.presented)
}

// closeWithChallengeErr closes conn with a quic
// application error carrying the challenge failure
// reason. Using CloseWithError (vs Close) lets the
// peer see the reason in its own error handling;
// quic-go's application-error path is structured
// (the peer reads the error code + reason string)
// rather than a half-open reset.
//
// The 0x01 error code is a local-sentinel "signed
// challenge failed" — it is not part of any
// standardised registry; PROTOCOL.md will document it
// alongside the rest of the v0.1.0 error codes.
func closeWithChallengeErr(conn *quic.Conn, err error) {
	if conn == nil {
		return
	}
	_ = conn.CloseWithError(0x01, err.Error())
}

// isClosedListenerErr is a portable detector for
// "listener was closed" errors from quic-go. quic-go
// has changed the exact return type across versions;
// a substring match is the most version-portable
// approach.
//
// The matched substrings are:
//
//   - "server closed" — quic-go's pre-0.50 wording
//   - "use of closed" — net package wording when
//     the underlying UDP conn is closed
//
// Anything else is a real error and should be
// surfaced to the caller.
func isClosedListenerErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "server closed") || strings.Contains(s, "use of closed")
}

// writeAll writes all of p to w, looping on short
// writes. Stdlib has no io.WriteFull helper (io.ReadFull
// exists, but not its write counterpart), and the
// handshake code writes fixed-size payloads (32-byte
// nonces, 64-byte signatures) where a short write is
// possible under QUIC stream-level back-pressure. A
// hand-rolled loop is the simplest correct fix; the
// alternative (io.CopyN) hides the intent at the call
// site.
//
// Returns the number of bytes written and the first
// non-nil error. The byte count equals len(p) on success.
func writeAll(w io.Writer, p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n, err := w.Write(p[written:])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}
