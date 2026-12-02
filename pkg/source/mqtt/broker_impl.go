// ========================== Module: Embedded MQTT Broker Implementation ==================
//   Build-tag-gated wrapper around the mochi-mqtt embedded broker library.
//
//   WHY BUILD TAG:
//     The embedded broker dependency is heavy (listeners, packets, hooks, stores).
//     Not every arx-core consumer wants an MQTT broker in its binary. The
//     `with_mqtt_broker` build tag keeps the dependency out of default builds
//     while preserving a stable public type for downstream code (Decision 5).
//
//   WHAT IS HERE:
//     Broker — a thin wrapper around *mqtt.Server that exposes the configured
//              capabilities, the ACL/auth/rate-limit/OnPublish hook wired in
//              NewBroker, and a Serve/Close lifecycle the Source uses to start
//              the TCP listener and shut it down gracefully.
//
//   WHAT IS NOT HERE:
//     LWT → device-offline event (T5.10). The OnPublish hook is wired
//     here, but the LWT-specific OnWillSent hook lives in acl_hook.go
//     alongside the rest of the mochi-mqtt hook surface.

//go:build with_mqtt_broker

package mqtt

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync"
	"time"

	mochimqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/listeners"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// Broker wraps an embedded mochi-mqtt broker instance.
//
// We expose a project-specific type rather than the raw *mochimqtt.Server so
// that the stub implementation (broker_impl_stub.go) can present an identical
// public API without importing the broker library. Downstream code (broker.go
// / BrokerSource) treats both variants interchangeably.
type Broker struct {
	server *mochimqtt.Server
	hook   *aclHook // retained so callers can observe hook state if needed

	// closeOnce guards server.Close: Serve is a single-shot lifecycle and
	// Close may be called by both the Source on shutdown and the engine on
	// pipeline teardown. server.Close is itself safe to call once but
	// panics on a nil receiver after the first call; the sync.Once
	// removes that footgun and keeps the test surface small.
	closeOnce sync.Once
	closeErr  error
}

// NewBroker creates an embedded MQTT broker instance with:
//
//   - TD-07 DoS limits (Decision 9) applied via mochimqtt.Options.Capabilities
//     (MaximumClients / MaximumPacketSize / MaximumInflight from cfg).
//   - Per-remote connection-rate limit (cfg.connRateLimit) enforced inside
//     the same custom hook (no separate knob exists in the library).
//   - ACL/Auth wire-up: when acl is nil, DefaultIngestOnlyACL{} is used
//     (Decision 3 — CheckSubscribe unconditionally false, CheckPublish
//     unconditionally true). When auth is nil, the broker accepts every
//     connection at the credential layer (Decision 4 — no product policy
//     in arx-core).
//   - OnPublish hook (T5.6) wired to the same hook instance, emitting a
//     *plugin.Event per PUBLISH with block-in-hook backpressure against
//     `out` (Decision 7 / D-7).
//
// The signature mirrors broker_impl_stub.go (which returns errBrokerDisabled)
// so that downstream code can call NewBroker uniformly across build
// configurations. `out` and `ctx` are forwarded to the hook so the per-
// publish backpressure can be observed against the pipeline run-context.
//
// Parameters:
//   - ctx:  pipeline run-context; the hook observes ctx.Done() inside its
//     blocking send and returns ctx.Err() to the broker on shutdown.
//   - out:  destination channel for emitted *plugin.Event. The hook performs
//     a blocking send on this channel (no `default:` arm). MUST be non-nil
//     in production; the hook defensively rejects nil with a clear error.
//   - cfg:  parsed broker-mode config. Only the TD-07 limit fields and the
//     default-mode validation outcome matter here; other broker-mode
//     fields (TLS, listenAddr) are consumed by Serve (not by construction).
//   - auth: optional Authenticator. nil → accept all credentials (Decision 4).
//   - acl:  optional ACLChecker. nil → DefaultIngestOnlyACL{} (Decision 3).
func NewBroker(ctx context.Context, out chan<- *plugin.Event, cfg *parsedConfig, auth Authenticator, acl ACLChecker) (*Broker, error) {
	// Start from the library's own defaults and override only the TD-07
	// knobs we actually configure. Found on review: building Capabilities
	// from a bare struct literal leaves every other field at Go's zero
	// value — in particular ReceiveMaximum (server's own inbound QoS
	// concurrency quota, default 1024 per NewDefaultServerCapabilities)
	// would be silently set to 0. mochi-mqtt's processPublish disconnects
	// a client the instant its per-connection receive quota is 0
	// (server.go:861-864, ErrReceiveMaximum) — with the zero-value
	// literal, EVERY publish on EVERY connection was rejected immediately
	// after CONNECT, regardless of QoS. Overriding only MaximumClients/
	// MaximumPacketSize/MaximumInflight on top of the real defaults fixes
	// this without touching any field we do not have an opinion on.
	caps := mochimqtt.NewDefaultServerCapabilities()
	caps.MaximumClients = int64(cfg.maxConnections)
	caps.MaximumPacketSize = uint32(cfg.maxPacketSize)
	caps.MaximumInflight = uint16(cfg.maxInflightPerClient)

	opts := &mochimqtt.Options{
		Capabilities: caps,
	}

	server := mochimqtt.New(opts)

	hook := newACLHook(auth, acl, cfg.connRateLimit, out, ctx)
	if err := server.AddHook(hook, nil); err != nil {
		// server.AddHook (server.go:265) delegates to Hooks.Add (hooks.go:152)
		// which can fail if hook.Init returns an error. Our aclHook.Init
		// inherits the no-op default from HookBase (hooks.go:705), so this
		// branch is defensive — kept explicit so a future hook change that
		// adds a real Init() failure surface is handled, not silently
		// swallowed.
		return nil, err
	}

	return &Broker{server: server, hook: hook}, nil
}

// Serve attaches a TCP listener on the configured listenAddr, runs the
// broker's accept loop in a goroutine, blocks until ctx is done, and then
// calls Close. Returns ctx.Err() on graceful shutdown, or the underlying
// listener / serve error if the broker fails to start.
//
// The block-in-hook backpressure inside OnPublish means the accept loop
// itself never backs up — backpressure is applied per-client, not at the
// listener level. Serve is single-shot: a second call returns
// errBrokerAlreadyServing without re-registering the listener.
//
// SHUTDOWN ORDER (Flow 008 / Decision 7 / T5.9 — TD-13 graceful drain):
//
//  1. ctx.Done() fires (the engine cancelled the pipeline).
//  2. WAIT up to defaultDrainTimeout for in-flight OnPublish calls to
//     complete their blocking send on `out`. Each per-client goroutine
//     is parked in `case h.out <- ev` — we cannot force them to finish
//     from here, only give them time. If they unblock because the
//     upstream consumer drains `out` cooperatively, the events make it
//     through. If the upstream is already gone, the OnPublish select
//     will also break on ctx.Done() and return ctx.Err() to the broker
//     (drop the packet) — the same path used in normal operation, no
//     new code path here.
//  3. Call b.Close() synchronously. server.Close (server.go:1496) does
//     Listeners.CloseAll → closeListenerClients → DisconnectClient →
//     sendLWT. sendLWT synchronously calls our OnWillSent hook, which
//     performs the SAME blocking send on `out` (T5.10) — so a slow
//     downstream still back-pressures the shutdown itself. This is
//     intentional: a drain that "succeeds" silently while dropping
//     would defeat Decision 7. The cap on LWT-driven hangup is the
//     fact that DisconnectClient is called for every previously-
//     accepted client, not unbounded time per packet.
//  4. Return ctx.Err(). b.Close() (step 3) is itself synchronous — once
//     it returns, no more events can be produced by this broker, so
//     there is nothing further to wait for. (An earlier version of
//     this function waited on the serveErr channel a second time here,
//     expecting a second signal from server.Serve() when the server
//     "finished" — server.Serve() sends to that channel exactly ONCE,
//     at construction time, so that second wait blocked forever. Fixed
//     alongside the Phase 1 misunderstanding below.)
//
// The drain timeout is BOUNDED — see the rationale in hooks.go
// (defaultDrainTimeout). We deliberately do not retry the drain loop;
// the bounded wait is a one-shot concession to in-flight events, not
// a queue with backpressure-resume semantics.
//
// TLS (cfg.tlsCert / cfg.tlsKey, Decision 12): when set, buildTLSConfig
// constructs a *tls.Config carrying the server's cert+key and installs it
// on listeners.Config.TLSConfig. mochi-mqtt's own listeners/tcp.go picks
// tls.Listen over net.Listen internally based on whether TLSConfig is nil
// — the same listeners.NewTCP constructor handles both cases, there is no
// separate TLS listener type to wire in. The broker only proves ITS OWN
// identity to connecting clients; it does not require a client
// certificate (no mTLS-in, no CA parameter here — see buildTLSConfig).
func (b *Broker) Serve(ctx context.Context, listenAddr string, tlsCert, tlsKey string) error {
	if b == nil || b.server == nil {
		// Defensive: stub-mode Broker{} has no server. This should not
		// happen because NewBroker in the stub returns an error before
		// a Broker is ever handed out, but the guard makes the
		// "called Serve on a nil/empty Broker" failure mode obvious
		// in the log rather than a nil-pointer panic.
		return errBrokerDisabled
	}

	cfg := listeners.Config{
		Type:    "tcp",
		ID:      "arx-core-broker-tcp",
		Address: listenAddr,
	}
	if tlsCert != "" || tlsKey != "" {
		tlsConfig, err := buildTLSConfig(tlsCert, tlsKey)
		if err != nil {
			return fmt.Errorf("mqtt: tls config: %w", err)
		}
		cfg.TLSConfig = tlsConfig
	}
	if err := b.server.AddListener(listeners.NewTCP(cfg)); err != nil {
		return fmt.Errorf("mqtt: failed to add TCP listener on %s: %w", listenAddr, err)
	}

	// server.Serve (server.go:334) is a NON-BLOCKING setup call, not a
	// long-running accept loop: it calls Listeners.ServeAll, which spawns
	// EACH listener's own Serve (listeners/tcp.go:72) in its own goroutine
	// and returns immediately (listeners/listeners.go:96) — confirmed by
	// reading mochi-mqtt v2.7.9's source directly, not assumed. server.Serve()
	// itself then returns nil right after (server.go:335-368), while the
	// real accept loop keeps running forever in that spawned goroutine,
	// decoupled from server.Serve()'s return. We run server.Serve() in our
	// own goroutine purely to make its result observable via a channel; a
	// NIL result must NOT be treated as "the broker stopped" (an earlier
	// version of this code did exactly that, causing Broker.Serve — and
	// hence BrokerSource.Run and the whole pipeline — to return within
	// microseconds of starting, while the listener kept accepting
	// connections in the background: a later publish would then panic
	// sending to the `out` channel Merge had already closed, believing the
	// source was done).
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- b.server.Serve()
	}()

	// Phase 1: wait for either the real shutdown signal (ctx.Done()) or a
	// genuine startup failure from Serve() itself (non-nil error — e.g. a
	// listener could not bind). A nil serveErr means setup succeeded and
	// listeners are now running in the background; that is NOT a signal to
	// return, so we fall through to keep waiting on ctx.Done().
	select {
	case <-ctx.Done():
		// Fall through to the drain phase below.
	case err := <-serveErr:
		if err != nil {
			return fmt.Errorf("mqtt: broker Serve returned: %w", err)
		}
		<-ctx.Done()
	}

	// Phase 2: TD-13 graceful drain. Bounded wait that gives in-flight
	// OnPublish calls parked in `out <- ev` a chance to deliver. The
	// drain is best-effort: the timer is the only thing that bounds
	// the wait. We do NOT count in-flight events; the goal is "let the
	// upstream consumer absorb what it can within the budget", not
	// "guarantee a specific delivery count".
	timer := time.NewTimer(defaultDrainTimeout)
	defer timer.Stop()
	select {
	case <-timer.C:
		// Drain window expired; proceed to forced close.
	case <-serveErr:
		// Server exited during the drain window on its own (e.g. the
		// listener died). Nothing more to drain — fall through to
		// the post-close return below.
		return ctx.Err()
	}

	// Phase 3: forced close. server.Close is synchronous (server.go:1496):
	// it closes s.done, calls Listeners.CloseAll (which calls our
	// closeListenerClients → DisconnectClient → sendLWT, where sendLWT
	// invokes our OnWillSent hook and we perform the same blocking
	// `out <- ev` send), then stops the hooks. After Close returns, no
	// more events can be produced by this broker.
	_ = b.Close()

	// Phase 4 removed (was: `<-serveErr` a second time): server.Serve()
	// sends to serveErr exactly ONCE, at Phase 1 — it is a one-shot setup
	// call, not a goroutine that reports again when the server later
	// stops (see the corrected comment above Phase 1). Waiting on
	// serveErr a second time here blocked forever, since nothing ever
	// sends to it again — this was the same misunderstanding that caused
	// the Phase 1 bug fixed above, just manifesting as a hang instead of
	// a premature return. b.Close() (just above) is itself synchronous
	// and IS the real completion signal: once it returns, no more events
	// can be produced by this broker.
	return ctx.Err()
}

// buildTLSConfig constructs a *tls.Config from a server certificate/key
// pair for the broker's listener. Unlike pkg/sink/loki and pkg/sink/mqtt's
// buildTLSConfig (Task 9.3 / 9.9), there is no caCert parameter here: the
// broker only needs to prove ITS OWN identity to connecting clients
// (server cert+key) — it does not require client certificates (no mTLS-in
// requirement). Adding a CA/mTLS-in requirement is explicitly out of scope
// (Decision 12).
func buildTLSConfig(tlsCert, tlsKey string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(tlsCert, tlsKey)
	if err != nil {
		return nil, fmt.Errorf("load server cert/key: %w", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
}

// Close stops the embedded broker, releases the listener, and is idempotent.
// It is safe to call from any goroutine, including concurrently with a
// shutdown initiated by ctx cancellation. Returns the first error observed
// (subsequent calls return nil).
// closeGraceDelay is a best-effort pause before delegating to the
// underlying server's Close. mochi-mqtt v2.7.9's listeners/tcp.go has a
// TOCTOU gap between Serve()'s atomic.LoadUint32(&l.end) check and the
// establish() goroutine it spawns: a connection accepted in that exact
// window is not yet registered in s.Clients when Close's closeClients
// callback runs, so its attachClient() call proceeds concurrently with
// Close's own hook teardown (s.hooks.OnStopped / Stop) — confirmed via
// go test -race and by reading listeners/tcp.go directly (Serve/Close
// share no lock or WaitGroup across that window). There is no public
// API to observe "accepted but not yet established" from outside the
// library, so we cannot close the window deterministically. A short
// sleep here does not fix the underlying library race, but it gives
// any connection that was already mid-accept a realistic chance to
// finish attachClient() before we start hook teardown, which is
// enough to make the collision effectively unreachable at the
// connection rates this broker is designed for (Decision 9 defaults
// cap at 256 connections). 75ms was chosen empirically: long enough
// to clear a TCP handshake + attachClient on a loaded CI runner, short
// enough not to be noticeable on an operator-triggered shutdown.
const closeGraceDelay = 75 * time.Millisecond

// Close shuts the embedded broker down once and returns the cached close error.
// Safe on a nil or never-built Broker.
func (b *Broker) Close() error {
	if b == nil || b.server == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		time.Sleep(closeGraceDelay)
		// server.Close (server.go:1496) closes s.done, calls
		// Listeners.CloseAll, and shuts down hooks. After Close the
		// server is unusable.
		b.closeErr = b.server.Close()
	})
	return b.closeErr
}

// received reports the number of PUBLISH/LWT packets the broker has
// processed — the source of truth for BrokerSource.Stats().LinesRead.
// Returns 0 if the hook was never built (should not happen in a
// functional with_mqtt_broker build, but keeps the read nil-safe).
func (b *Broker) received() int64 {
	if b == nil || b.hook == nil {
		return 0
	}
	return b.hook.received.Load()
}
