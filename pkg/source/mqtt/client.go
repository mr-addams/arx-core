// ========================== Module: MQTT Client Source (plugin.Source) ====================
//
//	Wires the external-broker client (autopaho wrapper around
//	eclipse/paho.golang) into the generic plugin.Source contract for mode="client".
//
//	WHAT IS HERE:
//	  ClientSource — implements plugin.Source for mode="client". Owns the
//	  parsed config, an atomic-initialised *Client wrapper, and atomic
//	  source-counters. Run connects to the external broker via autopaho,
//	  subscribes to the configured topics, and on every received PUBLISH
//	  emits a *plugin.Event on `out`. The reconnect / backoff machinery is
//	  delegated to autopaho (reconnects transparently on broker drop,
//	  re-subscribes via OnConnectionUp on every reconnect).
//
//	WHAT IS NOT HERE:
//	  Mode dispatch (broker vs client) — that lives in register.go. The
//	  factory there parses InputConfig and constructs *ClientSource only
//	  for mode=="client"; mode=="broker" returns *BrokerSource (Phase 5).
//
//	BUILD-TAG NOTE:
//	  This file is BUILD-TAG-FREE. autopaho (the eclipse/paho.golang
//	  auto-reconnect wrapper) is a lightweight client; it does not pull
//	  in an embedded broker, so there is no reason to gate it behind
//	  `with_mqtt_broker` (Decision 5 — client-side libraries compile
//	  unconditionally). The same `with_mqtt_broker` tag that gates the
//	  mochi-mqtt dependency in broker_impl.go is the one that decides
//	  whether the broker mode works, not the client mode.
//
//	LAZY CLIENT CONSTRUCTION (mirror of BrokerSource's lazy *Broker):
//	  The OnPublishReceived callback is wired into paho.ClientConfig at
//	  construction time. The autopaho ConnectionManager itself captures
//	  the OnConnectionUp callback at NewConnection time, and we use that
//	  hook to issue Subscribe calls on every (re)connection. We construct
//	  the *Client inside Run so the same engine-restart idempotency that
//	  broker.go relies on (sync.Once) is preserved here. Construction is
//	  the part that needs the run-context, so Run is the right place.
//
//	STATS COUNTERS:
//	  LinesRead counts PUBLISH packets received from the broker — the
//	  Client.received atomic, incremented once per non-nil packet in
//	  handleMessage. ParseErrors and Dropped stay 0 by design: the
//	  transport passes raw bytes and never parses them — decoding
//	  happens in a downstream decode-processor (Phase 8), not here.
//	  Dropped is absent because Decision 7 mandates block-on-full, not
//	  drop.
//
//	BACKPRESSURE — SCALE-WISE DIFFERENT FROM BROKER:
//	  Decision 7 / D-7 mandates block-in-hook backpressure (no `default:`
//	  arm on `out <- ev`) for the broker's per-client OnPublish hook.
//	  The mechanical select pattern is the same here, but the SEMANTIC is
//	  intentionally different and is documented at the call site:
//
//	    - Broker mode: one *mochimqtt.Server, N concurrent per-client
//	      publisher goroutines. A full `out` blocks only the specific
//	      publisher whose OnPublish is parked; other clients keep
//	      publishing. This is per-client backpressure on a shared
//	      resource.
//
//	    - Client mode: ONE autopaho ConnectionManager, ONE shared
//	      publish-receive goroutine (autopaho's internal delivery
//	      goroutine, which feeds our OnPublishReceived callback). A full
//	      `out` blocks that single goroutine; the broker keeps queuing
//	      incoming PUBLISH packets on its side (up to its own
//	      Receive-Maximum), and once the client catches up the queue
//	      drains. There are no "other clients" to isolate — we are one
//	      subscriber, period. The backpressure target is the upstream
//	      broker, not a fleet of local publishers.
//
//	  The two modes implement the same `select{out<- / ctx.Done()}` shape
//	  but solve different scale problems. Conflating them would mislead
//	  an operator reading the source code; the comment on emit() (below)
//	  makes the distinction explicit.
package mqtt

import (
	"context"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eclipse/paho.golang/autopaho"
	"github.com/eclipse/paho.golang/paho"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// clientSource is the plugin.Source adapter for mode="client". Mirrors the
// BrokerSource shape (parsed config, atomic-initialised *Client, lazy error)
// so dispatch in register.go reads symmetrically.
//
// The struct owns NO broker-library state directly — *Client wraps the
// autopaho ConnectionManager so unit tests can construct a *ClientSource
// with a stub *Client and exercise Close / Stats without ever touching
// the network.
//
// Operational counters (LinesRead) live on *Client, not here: the client
// is built lazily inside Run, so the source cannot own a counter the
// client did not create. The source reads it back via s.client.Load().
type clientSource struct {
	cfg *parsedConfig

	// clientOnce / client / clientErr mirror the broker.go lazy-build
	// pattern. The first Run builds the *Client with the real ctx and
	// out (so the OnPublishReceived callback observes the real
	// destination channel). Subsequent Runs return the cached outcome.
	//
	// client is an atomic.Pointer, not a bare *Client: sync.Once only
	// orders repeated Do calls against each other — it gives no
	// happens-before edge to Close() reading the field from a
	// different goroutine while Run's Once.Do is still executing.
	// go test -race caught this exact race (Close reading client vs
	// Run.func1 writing it); atomic.Pointer.Store/Load supplies the
	// missing cross-goroutine synchronization. See broker.go's
	// `broker` field for the identical fix on the broker side.
	clientOnce sync.Once
	client     atomic.Pointer[Client]
	clientErr  error
}

// newClientSource builds the source for a client-mode parsed config. The
// factory in register.go is the only production caller; tests may
// construct one directly and inject a stub *Client to exercise Close
// / Stats without spinning a real MQTT client.
func newClientSource(cfg *parsedConfig) *clientSource {
	return &clientSource{cfg: cfg}
}

// Name returns the source identifier for logs and metrics. The convention
// matches the brief: "mqtt:client:<brokerURL>". The address is taken from
// the parsed config (not InputConfig) so it reflects the post-validation
// brokerURL.
func (s *clientSource) Name() string {
	return "mqtt:client:" + s.cfg.brokerURL
}

// Manifest returns the static Manifest for this source. We delegate to the
// package-level Manifest() in manifest.go so the data contract stays in
// one place — manifest.go is the single source of truth for "what fields
// does the MQTT source promise to produce", broker and client modes
// share it.
func (s *clientSource) Manifest() plugin.Manifest {
	return Manifest()
}

// Stats returns a point-in-time snapshot of the operational counters.
// Safe to call concurrently with Run; the atomic loads give a race-free
// read.
//
// LinesRead is sourced from Client.received — the count of PUBLISH
// packets the client has received. The client is stored only after
// NewClient returns, so we read s.client.Load() (0 if nil). Messages
// counted before the client is stored are still counted in
// Client.received, so nothing is lost. ParseErrors and Dropped stay 0
// by design: the transport passes raw bytes and never parses them
// (decoding happens downstream), and Decision 7 mandates block-on-full
// rather than drop.
func (s *clientSource) Stats() plugin.SourceStats {
	c := s.client.Load()
	if c == nil {
		return plugin.SourceStats{}
	}
	return plugin.SourceStats{
		LinesRead:   c.received.Load(),
		ParseErrors: 0,
		Dropped:     0,
	}
}

// Close releases the external-broker client. It is idempotent and safe
// to call before Run (the client field is nil) or after Run returned
// (autopaho's Disconnect is itself idempotent). Returns the result of
// *Client.Close — typically nil on a clean shutdown, or a context error
// if the disconnect wait window expired.
func (s *clientSource) Close() error {
	c := s.client.Load()
	if c == nil {
		return nil
	}
	return c.Close()
}

// Run starts the external-broker client and blocks until ctx is done.
// The contract from plugin.Source: "must return when ctx is Done; must
// not close out — the Merge function owns it." The first invocation
// builds the *Client with this ctx and out (so the message handler
// observes the real run-context and the real destination channel);
// subsequent invocations short-circuit to the cached client (or the
// cached error if the first build failed).
//
// If the client fails to construct (bad brokerURL, autopaho.NewConnection
// rejects the config), Run returns the error. The engine treats a non-nil
// Run return as a pipeline abort.
//
// On ctx.Done(), Run waits for the client to shut down gracefully
// (Client.Serve blocks on ctx.Done() and calls Close internally).
func (s *clientSource) Run(ctx context.Context, out chan<- *plugin.Event) error {
	s.clientOnce.Do(func() {
		c, err := NewClient(ctx, out, s.cfg)
		s.client.Store(c)
		s.clientErr = err
	})
	if s.clientErr != nil {
		return fmt.Errorf("mqtt: client construction failed: %w", s.clientErr)
	}
	return s.client.Load().Serve(ctx)
}

// Client wraps an autopaho ConnectionManager plus a small piece of
// configuration. It exposes a project-specific type (rather than the
// raw *autopaho.ConnectionManager) so:
//   - The source-side struct (clientSource) can hold a *Client
//     field that is independent of the broker.go *Broker type — even
//     though they share the package, they have different lifecycles
//     and different build-tag disciplines.
//   - Tests can inject a stub *Client without pulling in autopaho at
//     all (the stub needs to satisfy the Serve / Close shape only).
//
// *Client is not a plugin.Source — it is the network layer the
// clientSource delegates to.
type Client struct {
	cm *autopaho.ConnectionManager

	// ctx is the pipeline run-context, captured at construction
	// time. We need it inside the OnPublishReceived callback
	// (which does not take a context parameter) to honour
	// Decision 7 / D-7 block-in-hook backpressure with a
	// shutdown escape hatch. Without this we would have to
	// either block forever (bad on shutdown) or fall back to
	// non-blocking send (violates Decision 7).
	ctx context.Context

	// out is the destination channel for emitted *plugin.Event.
	// Captured at construction because the paho OnPublishReceived
	// signature does not take user data (verified against
	// paho v0.23.0 client.go:82). The closure in NewClient
	// forwards to emitClientEvent.
	out chan<- *plugin.Event

	// cfg is the parsed client-mode config, kept so Close / Serve
	// can name the source for log output.
	cfg *parsedConfig

	// received counts PUBLISH packets received from the broker — the
	// single source of truth for Stats().LinesRead. Incremented once
	// per non-nil packet in handleMessage, before emitClientEvent, so
	// a message counts even if the downstream send is interrupted by
	// shutdown (the ctx.Done() arm of emitClientEvent). This is owned
	// by Client, not clientSource, because the client is constructed
	// inside Run and the source cannot see a counter it did not
	// create; the source reads it back via s.client.Load().received.
	received atomic.Int64

	// closeOnce guards cm.Disconnect. Disconnect itself is safe to
	// call multiple times (it cancels an internal context and waits
	// on the done channel), but a second call after a clean exit
	// would race the wait — keep the single-exit pattern.
	closeOnce sync.Once
	closeErr  error
}

// NewClient constructs an autopaho-backed client. Configuration mirrors
// the brief:
//
//   - ServerUrls           — parsed from cfg.brokerURL (one URL).
//
//   - OnConnectionUp       — issues Subscribe to every cfg.topics
//     with cfg.qos, on every (re)connection. This is the autopaho
//     recommended pattern (per its own basics example): subscribing
//     inside the connection-up callback guarantees the subscription
//     is reestablished on reconnect, no manual re-subscribe loop
//     needed on our side.
//
//   - OnPublishReceived    — the message handler. Builds a
//     *plugin.Event from the raw *paho.Publish and sends it on
//     `out`. block-in-hook backpressure is realised here — see
//     emitClientEvent.
//
//   - ReconnectBackoff     — autopaho.NewConstantBackoff with a
//     10-second default (matches the autopaho default). arx-core
//     does not expose a per-pipeline reconnect-backoff knob yet;
//     when Phase 10 or a future task adds one it should be plumbed
//     through parsedConfig.
//
// KeepAlive is set to 20 seconds (matches the autopaho basics
// example). SessionExpiryInterval is set to 60 seconds (1 minute) so
// any in-flight qos1/2 messages survive a short broker drop; a
// longer outage loses them — that is the trade-off documented in
// the autopaho example comment.
//
// `out` MUST be non-nil in production. `ctx` is the pipeline
// run-context — disconnect is driven by its cancellation, and the
// message handler observes ctx.Done() inside the blocking send to
// break a backpressure wait on shutdown.
func NewClient(ctx context.Context, out chan<- *plugin.Event, cfg *parsedConfig) (*Client, error) {
	if out == nil {
		// Defensive: a nil out would deadlock autopaho's first
		// message forever. Reject at construction with a clear
		// error rather than hanging the pipeline.
		return nil, fmt.Errorf("mqtt: client construction requires a non-nil out channel")
	}
	if ctx == nil {
		// Defensive: a nil ctx would panic on the first
		// Done() evaluation in emitClientEvent. Substitute
		// context.Background so a misconfigured caller does
		// not crash; the shutdown escape hatch is then lost
		// (autopaho still shuts down via its own internal
		// cancellation, but the blocking send cannot observe
		// it through this ctx).
		ctx = context.Background()
	}

	serverURL, err := url.Parse(cfg.brokerURL)
	if err != nil {
		return nil, fmt.Errorf("mqtt: invalid broker url %q: %w", cfg.brokerURL, err)
	}
	// Defence-in-depth: parseConfig already rejects a hostless brokerURL
	// (found on review), but NewClient must not trust that every caller
	// went through parseConfig. autopaho.NewConnection does NOT reject a
	// hostless URL synchronously — it starts a background reconnect loop
	// that retries indefinitely, which would leave Client.Serve blocked
	// forever instead of surfacing a configuration error.
	if serverURL.Host == "" {
		return nil, fmt.Errorf("mqtt: broker url %q has no host", cfg.brokerURL)
	}

	// Build the *Client shell up front so the OnPublishReceived
	// closure can capture it and reach c.ctx (Decision 7
	// block-in-hook escape hatch). cm is filled in by NewConnection
	// below; the shell is never observed by the caller.
	c := &Client{ctx: ctx, out: out, cfg: cfg}

	// Build Subscribe options from cfg.topics — the slice is
	// already defensive-copied in parseConfig, so we are free to
	// iterate and re-pack without mutating the caller's data.
	subs := make([]paho.SubscribeOptions, len(cfg.topics))
	qos := byte(cfg.qos)
	for i, t := range cfg.topics {
		subs[i] = paho.SubscribeOptions{Topic: t, QoS: qos}
	}

	cfgInner := autopaho.ClientConfig{
		ServerUrls:                    []*url.URL{serverURL},
		KeepAlive:                     20,
		CleanStartOnInitialConnection: true,
		// SessionExpiryInterval is irrelevant when
		// CleanStartOnInitialConnection is true (session is
		// dropped on first connect); keep it set so a future
		// change to false does not silently change semantics.
		SessionExpiryInterval: 60,
		ReconnectBackoff:      autopaho.NewConstantBackoff(10 * time.Second),
		ConnectTimeout:        10 * time.Second,

		// OnConnectionUp: subscribe to every configured topic
		// on every (re)connection. Errors are logged via the
		// autopaho error logger (a noop by default; the engine
		// can wire a real one later when needed). The return
		// value of cm.Subscribe is a *paho.Suback with
		// per-topic reason codes — we deliberately do not
		// inspect them here; a reason code >= 0x80 means the
		// broker denied that filter, but the autopaho
		// connection itself stays up and we will keep
		// receiving messages for the other filters. The
		// Suback.Reasons slice is available for a future
		// telemetry hook.
		OnConnectionUp: func(cm *autopaho.ConnectionManager, _ *paho.Connack) {
			// Use a fresh context for the Subscribe call —
			// the engine's ctx may already be cancelled by
			// the time we are called on a last-gasp
			// reconnect, and we want the SUBSCRIBE packet
			// to actually go out. The SUBSCRIBE itself is
			// best-effort: if the connection drops before
			// the SUBACK arrives, OnConnectionUp will fire
			// again on the next reconnect and re-issue the
			// Subscribe. 5 seconds is a deliberate
			// compromise (long enough for a healthy broker,
			// short enough that we do not block the autopaho
			// main loop on a sluggish broker).
			subCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := cm.Subscribe(subCtx, &paho.Subscribe{
				Subscriptions: subs,
			}); err != nil {
				// We cannot call into the engine's
				// logger from here without a
				// BuildOptions contract; use the
				// autopaho Errors logger (defaults to
				// noop) and continue. Future
				// improvement: surface via
				// BuildOptions.Errors (Decision 4
				// orthogonal: no product surface in
				// arx-core, the host supplies it).
				_ = err
			}
		},

		OnConnectError: func(err error) {
			// Same logging limitation as above; errors are
			// already surfaced to the autopaho Errors
			// logger. We do not have a way to bubble up
			// to the engine from here without a contract
			// change — accept the silent retry behaviour
			// and document the gap.
			_ = err
		},

		// ClientConfig is embedded inside autopaho.ClientConfig
		// (the autopaho README and the type definition at
		// autopaho/auto.go:113 confirm this). We use the
		// embedded paho.ClientConfig to wire the message
		// handler.
		ClientConfig: paho.ClientConfig{
			ClientID: cfg.clientID, // empty = broker-assigned per MQTT spec
			OnPublishReceived: []func(paho.PublishReceived) (bool, error){
				func(pr paho.PublishReceived) (bool, error) {
					c.handleMessage(pr)
					// Always claim "handled" so
					// subsequent handlers in the
					// slice (none in our case) are
					// not invoked. Returning false
					// here would still work but
					// signals "more processing
					// wanted", which is the wrong
					// intent for our single-handler
					// setup.
					return true, nil
				},
			},
		},
	}

	cm, err := autopaho.NewConnection(ctx, cfgInner)
	if err != nil {
		return nil, fmt.Errorf("mqtt: autopaho.NewConnection: %w", err)
	}
	c.cm = cm
	return c, nil
}

// handleMessage is the per-message entry point on *Client. It is a
// method (not a free function) so it can reach c.out / c.ctx / c.cfg
// without taking them as parameters — the autopaho / paho callback
// signatures do not allow extra arguments.
//
// The method delegates the actual Event-building and backpressure
// send to emitClientEvent so the same logic could be exercised
// directly from a test without going through the autopaho layer.
func (c *Client) handleMessage(pr paho.PublishReceived) {
	if c == nil {
		return
	}
	if pr.Packet == nil {
		// Defensive: a nil Packet would NPE on .Topic /
		// .Payload. Nothing to count — no packet arrived.
		return
	}
	// Count the received packet before emitting: a message counts
	// even if the downstream send is interrupted by shutdown (the
	// ctx.Done() arm of emitClientEvent), so the gauge reflects
	// "received from the broker", not "delivered downstream".
	c.received.Add(1)
	emitClientEvent(c.out, c.ctx, pr.Packet, c.cfg.clientID)
}

// Serve blocks until ctx is done and the underlying ConnectionManager
// has finished shutting down. It is the client-side analogue of
// broker.Serve — same contract shape, no listener registration (the
// client only connects, never listens).
//
// On ctx.Done() the method calls Close (which calls cm.Disconnect)
// and returns the cached close error. The return value is nil on a
// clean shutdown; it can be a ctx.Err() if the disconnect wait
// window expired.
func (c *Client) Serve(ctx context.Context) error {
	if c == nil || c.cm == nil {
		return fmt.Errorf("mqtt: client Serve called on a nil client")
	}
	<-ctx.Done()
	_ = c.Close()
	// After Close, the autopaho done channel is closed; we do not
	// need to wait on it here because cm.Disconnect already did
	// that synchronously.
	return c.closeErr
}

// Close disconnects from the broker and waits for the autopaho
// goroutine to exit. Idempotent.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		// cm.Disconnect cancels the internal context and waits
		// on c.done (with the supplied ctx as the upper bound
		// on the wait). Pass a fresh context with a short
		// timeout so a misbehaving broker cannot make the
		// pipeline hang on shutdown.
		dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c.closeErr = c.cm.Disconnect(dctx)
	})
	return c.closeErr
}

// emitClientEvent is the client-side equivalent of aclHook.emit
// (broker.go / acl_hook.go). It builds a *plugin.Event from a raw
// paho.Publish and sends it on `out`.
//
// SCALE-WISE NOTE (mirrors the package-level comment in client.go):
// The pattern is identical to the broker's emit (block-in-hook, no
// `default:` arm, ctx.Done() escape hatch), but the meaning differs:
//
//   - In broker mode, the calling goroutine is a per-client
//     publisher goroutine spawned by mochi-mqtt; backpressure on
//     this one stalls that single client only.
//
//   - In client mode, the calling goroutine is the single
//     paho.Client goroutine that feeds the OnPublishReceived
//     callbacks. Backpressure on this one stalls the entire
//     receive path for this client; the broker will queue
//     messages up to its own Receive-Maximum while we are
//     blocked, and we resume when `out` drains.
//
// Decision 7 / D-7 still applies (block, not drop) — the
// downstream decode-processor must NOT see silent data loss
// on the ingest path. The fact that the backpressure target
// is different (one local publisher vs. the entire
// receive-loop-and-remote-broker) is a property of the scale
// at which this source operates, not a relaxation of the
// contract.
//
// Metadata fields (matches the broker-mode buildPublishMetadata
// keys so downstream decode-processors see the same
// `mqtt.*` vocabulary regardless of mode):
//   - "mqtt.topic"     — pk.Topic
//   - "mqtt.qos"       — pk.QoS (decimal string)
//   - "mqtt.client-id" — clientID (this client's id, NOT the
//     publisher's — we are the subscriber, the publisher is
//     the upstream broker's clients and is not directly
//     observable here).
//   - "mqtt.retain"    — pk.Retain ("true"/"false")
//
// MQTT 5 user properties (pk.Properties.User) are merged in
// with the "mqtt.user." prefix, same convention as the broker
// hook (Decision 6).
func emitClientEvent(out chan<- *plugin.Event, ctx context.Context, pk *paho.Publish, clientID string) {
	if pk == nil {
		return
	}
	md := map[string]string{
		"mqtt.topic":     pk.Topic,
		"mqtt.client-id": clientID,
		"mqtt.retain":    fmt.Sprintf("%t", pk.Retain),
		"mqtt.qos":       fmt.Sprintf("%d", pk.QoS),
	}
	// MQTT 5 user properties. The type is paho.UserProperties
	// (a []UserProperty of {Key, Value}). An empty Key would
	// produce a leading-dot "mqtt.user." entry; skip empty
	// keys defensively, same as buildPublishMetadata.
	if pk.Properties != nil {
		for _, up := range pk.Properties.User {
			if up.Key == "" {
				continue
			}
			md["mqtt.user."+up.Key] = up.Value
		}
	}

	ev := &plugin.Event{
		Envelope: plugin.Envelope{
			Timestamp:  time.Now(),
			Source:     "mqtt",
			SourceType: "mqtt",
			// Stream is intentionally left empty: the
			// engine fills it from EventContext before
			// downstream consumers observe the Event
			// (matches http-source pattern in
			// pkg/source/http/source.go and the
			// broker-mode comment in acl_hook.go).
			Metadata: md,
		},
		// Payload is the raw bytes off the wire.
		// Downstream decode-processor (Phase 8) is
		// responsible for codec routing; arx-core does
		// NOT interpret the body at the transport layer
		// (Decision 1, Family A: transport is dumb,
		// codec layer is separate).
		Payload: pk.Payload,
	}

	// Block-in-hook backpressure (Decision 7 / D-7). Same
	// pattern as aclHook.emit, with the scale-wise
	// distinction documented at the package level. The
	// two key differences from a non-blocking drop:
	//   - No `default:` arm — a full `out` blocks the
	//     receive-loop goroutine until `out` drains OR
	//     the pipeline context is cancelled.
	//   - `ctx.Done()` is the shutdown escape hatch. On
	//     pipeline shutdown the autopaho connection
	//     manager cancels its own context (via
	//     cm.Disconnect), which propagates here as
	//     `c.ctx.Done()`. The blocked send returns
	//     without delivering the event, the goroutine
	//     unwinds, and the connection manager finishes
	//     tearing down.
	//
	// The broker's emit can drop a packet by returning
	// ctx.Err() to the protocol handler (server.go:913-930);
	// the paho client has no such packet-level signal —
	// returning from the callback without acking is the
	// standard paho behaviour for a callback that wants
	// to bail out early. QoS 0 packets have no ack to
	// send; QoS 1/2 acks are sent by the paho.Client
	// after the callback returns. Returning early here
	// means: the Event is not delivered downstream, but
	// the protocol still works. This is the correct
	// trade-off for the shutdown path — losing a tail
	// of in-flight events during a clean shutdown is
	// acceptable; data loss during normal operation is
	// not (Decision 7).
	select {
	case out <- ev:
		// delivered
	case <-ctx.Done():
		// shutdown escape hatch
	}
}
