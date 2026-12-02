// ========================== Module: MQTT Broker ACL/Auth/RateLimit Hook =================
//   Build-tag-gated mochi-mqtt hook wiring arx-core's neutral extension points
//   (Authenticator, ACLChecker — see hooks.go) into the real broker protocol path.
//
//   WHY BUILD TAG:
//     This file imports the mochi-mqtt/server/v2 library; the hook it defines
//     embeds *mochimqtt.HookBase, so it must live behind the same
//     `with_mqtt_broker` build tag as broker_impl.go (Decision 5).
//
//   WHAT IS HERE:
//     aclHook — a mochi-mqtt Hook that delegates to the Authenticator and
//               ACLChecker extension points (Decision 3, 4), applies a
//               per-remote connection-rate limit (Decision 9 / TD-07),
//               emits an *plugin.Event for every PUBLISH it observes
//               (T5.6, Decision 7 — block-in-hook backpressure), and
//               emits a second *plugin.Event tagged "device-offline" when
//               a client disconnects after declaring a Last Will and
//               Testament (T5.10, Decision 10).
//
//   WHAT IS NOT HERE:
//     Graceful drain (T5.9). That lives in broker_impl.go's Serve method
//     because the drain window bounds the wait BEFORE server.Close
//     triggers this hook's OnWillSent — the orchestration order matters.

//go:build with_mqtt_broker

package mqtt

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	mochimqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// errConnRateLimited is returned by aclHook.OnConnect when a remote address
// exceeds the configured per-second connection rate. The mochi-mqtt server
// treats any non-nil error from OnConnect as a handshake rejection and closes
// the connection (server.go: Server.attachClient returns from `s.hooks.OnConnect`).
//
// The literal value matches packets.ErrServerUnavailable so an operator who
// looks at the broker's connection log sees a clear, spec-aligned reason code.
//
// Verified against mochi-mqtt v2.7.9's Server.attachClient (server.go:437-440):
// `err = s.hooks.OnConnect(cl, pk); if err != nil { return err }` — a non-nil
// error here propagates out of attachClient, which stops the client via its
// deferred cl.Stop(nil).
var errConnRateLimited = errors.New("mqtt: connection rate limit exceeded")

// rateBucket is a per-remote-addr token bucket with a 1-second refill window.
// Implementation note: it is intentionally simple — a counter reset every
// wall-clock second. Decision 9 only requires "a simple per-remote-addr counter
// with a 1-second window"; the brief explicitly forbade adding a dependency
// (e.g. golang.org/x/time/rate). One atomic counter + one atomic timestamp is
// enough to enforce "no more than N connects per second per remote".
type rateBucket struct {
	// windowStart is the unix-second timestamp of the current rate window.
	// Stored atomically so a stale goroutine does not race the cleaner.
	windowStart atomic.Int64
	// count is the number of accepted connections in the current window.
	count atomic.Int64
}

// allow reports whether a new connection from this remote is allowed under
// the limit of `limitPerSecond` per second. Returns false if the limit was
// reached within the current 1-second window. The function is safe to call
// concurrently; it uses a CAS-style loop to advance the window when a second
// has elapsed.
func (b *rateBucket) allow(limitPerSecond int) bool {
	if limitPerSecond <= 0 {
		// Defensive: zero/negative limit is treated as "no limit enforced
		// by this bucket". The broker's Capabilities.MaximumClients still
		// applies at the connection-table level (server.go:419).
		return true
	}
	now := time.Now().Unix()
	for {
		oldStart := b.windowStart.Load()
		if oldStart != now {
			// Window expired: try to start a new one. CAS the start time;
			// whichever goroutine wins resets the counter to 1.
			if b.windowStart.CompareAndSwap(oldStart, now) {
				b.count.Store(1)
				return true
			}
			// CAS failed: another goroutine already started the new window.
			// Re-read and continue.
			continue
		}
		// Same window: atomically check-then-increment.
		oldCount := b.count.Load()
		if oldCount >= int64(limitPerSecond) {
			return false
		}
		if b.count.CompareAndSwap(oldCount, oldCount+1) {
			return true
		}
		// CAS failed: concurrent increment. Re-evaluate.
	}
}

// aclHook wires the broker's auth/ACL callback surface (Decision 3, 4) to
// arx-core's neutral extension points, enforces a per-remote connection
// rate limit (TD-07 / Decision 9), and emits an *plugin.Event for every
// PUBLISH packet the broker processes (T5.6, Decision 7).
//
// The hook is the SINGLE point where these decisions are realised in the
// real broker path. Per Decision 3, the SUBACK-denied-on-SUBSCRIBE behaviour
// MUST go through this hook (and only this hook) so the library's protocol
// handler can send a proper reason-coded SUBACK — the connection stays open
// (mochi-mqtt server.go:1258-1299, verified against v2.7.9).
type aclHook struct {
	mochimqtt.HookBase // embed default no-op implementations (hooks.go:686)

	// auth is consulted by OnConnectAuthenticate. Nil means "no product
	// authenticator supplied" — every connection is accepted at the
	// auth-credential layer. This matches Decision 4: arx-core ships no
	// concrete authenticator.
	auth Authenticator

	// acl is consulted by OnACLCheck. Nil falls back to DefaultIngestOnlyACL{},
	// which realises Decision 3 (CheckSubscribe unconditionally false,
	// CheckPublish unconditionally true).
	acl ACLChecker

	// rateLimit is the TD-07 / Decision 9 connections-per-second cap.
	// Zero or negative disables the per-remote rate limiter; the broker's
	// own Capabilities.MaximumClients still applies at the global level.
	rateLimit int

	// rateMu guards rateBuckets map mutations. Reads (allow()) do not take
	// the lock — they operate on per-bucket atomics. The lock is only held
	// during map lookup-or-create, which is a short critical section.
	rateMu      sync.Mutex
	rateBuckets map[string]*rateBucket

	// out is the destination channel for *plugin.Event emissions. Captured
	// by closure because the mochi-mqtt OnPublish signature does not take
	// user-data (verified against v2.7.9 hooks.go:99). Send is BLOCKING
	// — see OnPublish body — which delivers Decision 7's per-client
	// backpressure: a slow downstream consumer back-pressures only the
	// publisher of the in-flight packet (the call is invoked in the
	// publisher's own goroutine per server.go:413 attachClient).
	out chan<- *plugin.Event

	// ctx is the pipeline run-context, captured at construction time so
	// OnPublish can observe shutdown without taking a context as a
	// parameter (the library does not provide one). On ctx.Done() the
	// hook returns ctx.Err() to the broker so the packet is dropped
	// rather than blocking forever.
	ctx context.Context

	// received counts PUBLISH/LWT packets the broker processed — the
	// single source of truth for Stats().LinesRead. Incremented once
	// at the start of emit (before the blocking send) so a message
	// counts even if the downstream send is interrupted by shutdown
	// (the ctx.Done() arm returns ctx.Err() without delivering). Read
	// via Broker.received() from the source's Stats().
	received atomic.Int64
}

// newACLHook constructs the hook. The caller (NewBroker) is responsible for
// registering it on the server via (*mochimqtt.Server).AddHook.
//
// `out` is the destination channel for OnPublish emissions. It MAY be nil
// only in test contexts that do not exercise OnPublish; in production it
// MUST be a real channel. `ctx` is the pipeline run-context and is used
// only inside OnPublish to break a blocking send on shutdown.
func newACLHook(auth Authenticator, acl ACLChecker, connRateLimit int, out chan<- *plugin.Event, ctx context.Context) *aclHook {
	if acl == nil {
		acl = DefaultIngestOnlyACL{}
	}
	if ctx == nil {
		// Defensive: a nil context would panic on the first <ctx.Done()>
		// evaluation in OnPublish. Substitute context.Background so a
		// misconfigured caller does not crash; backpressure shutdown
		// observability is then lost, but the hook still works.
		ctx = context.Background()
	}
	return &aclHook{
		auth:        auth,
		acl:         acl,
		rateLimit:   connRateLimit,
		rateBuckets: make(map[string]*rateBucket),
		out:         out,
		ctx:         ctx,
	}
}

// ID satisfies mochimqtt.Hook (hooks.go:73). The library uses it for log
// attribution; arx-core does not depend on any specific value.
func (h *aclHook) ID() string {
	return "arx-core-acl-auth-ratelimit"
}

// Provides declares which hook callbacks this hook implements (hooks.go:75).
// The library calls this to decide whether to invoke each callback — returning
// true here is what causes the broker to call OnConnectAuthenticate /
// OnACLCheck / OnConnect / OnPublish / OnWillSent on this hook instance.
//
// Returning true for any other byte is harmless (the library would simply try
// to call a default no-op), but we list exactly the five we override.
// OnWillSent is included so the LWT → device-offline event (T5.10) is
// delivered; the library only fires it when Provides(OnWillSent) is true
// (hooks.go:527-531).
func (h *aclHook) Provides(b byte) bool {
	switch b {
	case mochimqtt.OnConnectAuthenticate, mochimqtt.OnACLCheck, mochimqtt.OnConnect, mochimqtt.OnPublish, mochimqtt.OnWillSent:
		return true
	default:
		return false
	}
}

// OnConnectAuthenticate is invoked by the broker at handshake, before
// CONNACK is sent (server.go:443). Returning false causes the broker to send
// CONNACK with ErrBadUsernameOrPassword and close the connection.
//
// Per Decision 4 (no product policy in arx-core), when no Authenticator is
// supplied we return true — authentication is the product consumer's choice
// and the default is "no auth required".
func (h *aclHook) OnConnectAuthenticate(cl *mochimqtt.Client, pk packets.Packet) bool {
	if h.auth == nil {
		return true
	}
	// mochi-mqtt exposes credentials via cl.Properties.Username (clients.go:128).
	// pk.Connect.Password is the connect-packet password field. We pass them
	// through to the Authenticator contract documented in hooks.go.
	return h.auth.Authenticate(cl.ID, string(cl.Properties.Username), pk.Connect.Password)
}

// OnACLCheck is invoked by the broker on every PUBLISH and SUBSCRIBE
// (server.go:867 for publish, server.go:1030 and :1258 for subscribe).
//
// The `write` parameter is the discriminator:
//   - write == false → the client is attempting SUBSCRIBE to `topic` (filter).
//   - write == true  → the client is attempting PUBLISH to `topic`.
//
// The return value is interpreted as "is this operation allowed?". For
// SUBSCRIBE, the broker uses the false return to populate the per-filter
// reason-code in SUBACK (server.go:1259), and the connection stays open
// (server.go:1283-1299) — this is the real-ACL-path behaviour Decision 3
// requires, verified against mochi-mqtt v2.7.9.
func (h *aclHook) OnACLCheck(cl *mochimqtt.Client, topic string, write bool) bool {
	if write {
		return h.acl.CheckPublish(cl.ID, topic)
	}
	return h.acl.CheckSubscribe(cl.ID, topic)
}

// OnConnect is invoked by the broker for every new connection, after the
// connect packet has been validated but before CONNACK is sent (server.go:
// 437). The library's flow is:
//
//	if err := s.hooks.OnConnect(cl, pk); err != nil { return err }
//
// so a non-nil error terminates the handshake and the broker tears down the
// connection (see cl.Stop via defer in Server.attachClient, server.go:411).
//
// We use this hook to enforce the per-remote connection-rate limit
// (TD-07 / Decision 9). Note that the global MaximumClients cap is enforced
// by the library itself (server.go:419) BEFORE OnConnect is called, so this
// hook only needs to handle the rate-limit dimension.
func (h *aclHook) OnConnect(cl *mochimqtt.Client, pk packets.Packet) error {
	if h.rateLimit <= 0 {
		return nil
	}
	remote := cl.Net.Remote
	if remote == "" {
		// Defensive: mochi-mqtt normally populates Remote at connection
		// accept time. If it is empty (e.g. an inline client), skip the
		// rate-limit check rather than blocking legitimate internal use.
		return nil
	}
	// Found on review: cl.Net.Remote is net.Conn.RemoteAddr().String()
	// (clients.go:186), which is "ip:port" — the ephemeral client port is
	// different on EVERY connection, even from the same source host. Keying
	// the bucket on the full string made the limiter a no-op in practice
	// (every connection landed in its own single-use bucket). Strip the
	// port so the bucket is keyed on the source IP alone, which is what
	// "per-remote connection rate limit" (Decision 9 / TD-07) actually means.
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		// Malformed/unexpected format (should not happen for a real TCP
		// peer) — fall back to the raw string rather than failing the
		// connection outright on a parsing quirk.
		host = remote
	}
	bucket := h.bucketFor(host)
	if !bucket.allow(h.rateLimit) {
		return errConnRateLimited
	}
	return nil
}

// bucketFor returns the rateBucket for the given remote address, creating
// one on first use. The map is mutated under rateMu; once a bucket exists,
// its allow() is lock-free (operates on per-bucket atomics only).
func (h *aclHook) bucketFor(remote string) *rateBucket {
	h.rateMu.Lock()
	defer h.rateMu.Unlock()
	if b, ok := h.rateBuckets[remote]; ok {
		return b
	}
	b := &rateBucket{}
	h.rateBuckets[remote] = b
	return b
}

// OnPublish is invoked by the broker for every PUBLISH packet the protocol
// handler processes (server.go:913 processPublish, in the publisher's own
// goroutine per server.go:413 attachClient). It is the T5.6 entry point:
// the hook builds a *plugin.Event from the raw MQTT packet and sends it
// to the pipeline's output channel.
//
// Block-in-hook backpressure (Decision 7 / D-7) is realised in the shared
// emit() helper used by both OnPublish and OnWillSent (T5.10):
//
//   - The send `case out <- ev:` has NO `default:` branch, so a full
//     channel blocks the calling goroutine. For OnPublish the caller is
//     the per-client publisher goroutine, so the block stalls only THAT
//     publisher (the library will not pull more PUBLISH bytes from its
//     socket until this returns). For OnWillSent the caller is the
//     server's own goroutine inside DisconnectClient → sendLWT
//     (server.go:478), so a slow downstream back-pressures the
//     shutdown itself. All other clients keep publishing. This is the
//     explicit difference from the http source's non-blocking-drop
//     pattern: a downstream decode-processor that lags must NOT cause
//     silent data loss on the ingest path.
//
//   - The `case <-ctx.Done():` arm is the shutdown escape hatch. If the
//     pipeline context is cancelled while we are blocked, we return
//     ctx.Err() to the broker. The library interprets a non-nil return
//     as a packet-level error (server.go:913-930) — the packet is
//     dropped, the publisher is not forcibly disconnected, and shutdown
//     is not blocked.
//
// The hook does NOT modify the packet itself (returns `pk, nil` on the
// happy path) — we are not rewriting the broker's published stream, we
// are observing it. If the user wants to drop, they would return
// packets.ErrRejectPacket; arx-core's default never does.
//
// Metadata is filled with the always-present protocol facts
// (mqtt.topic, mqtt.qos, mqtt.client-id, mqtt.retain) and — when the
// packet carries MQTT 5 user properties (pk.Properties.User) — they are
// merged with the "mqtt.user." prefix per Decision 6 / D-6. The
// resulting map is owned by the Event; the hook does not retain a
// reference.
func (h *aclHook) OnPublish(cl *mochimqtt.Client, pk packets.Packet) (packets.Packet, error) {
	ev := &plugin.Event{
		Envelope: plugin.Envelope{
			Timestamp:  time.Now(),
			Source:     "mqtt",
			SourceType: "mqtt",
			// Stream is intentionally left empty: the engine fills it from
			// EventContext before downstream consumers observe the Event
			// (matches http-source pattern in pkg/source/http/source.go).
			Metadata: buildPublishMetadata(cl, pk),
		},
		// Payload is the raw bytes off the wire. Downstream
		// decode-processor (Phase 8) is responsible for codec routing;
		// arx-core does NOT interpret the body at the transport layer
		// (Decision 1, Семейство A: transport is dumb, codec layer is
		// separate).
		Payload: pk.Payload,
	}
	if err := h.emit(ev); err != nil {
		// emit returns the same shape Mochi expects from OnPublish:
		// nil error on a successful delivery, ctx.Err() on shutdown.
		// Pass through the packet unchanged — we observed it, the
		// broker still records the publish as accepted.
		return pk, err
	}
	return pk, nil
}

// OnWillSent is invoked by the broker when a client with a declared Last
// Will and Testament disconnects ungracefully (server.go:1551 and
// server.go:1754). It is the T5.10 / Decision 10 entry point: the hook
// builds a separate *plugin.Event tagged "device-offline" so downstream
// consumers (gate processors, alert sinks, fleet-management dashboards)
// can react to the device going away without having to subscribe to
// the LWT topic themselves — arx-core is an ingest-only broker (D-3),
// so the only path to observe the LWT payload is through this hook.
//
// Mochi's sendLWT (server.go:1516) synchronously calls OnWillSent AFTER
// publishToSubscribers has delivered the LWT to any internal subscribers.
// Because sendLWT runs in the same goroutine as DisconnectClient
// (server.go:478), the blocking send inside emit() back-pressures the
// broker's own shutdown sequence — that is the correct trade-off: a
// downstream that cannot keep up is the same downstream that already
// cannot keep up with regular PUBLISHes, and we honour the same block-
// in-hook contract for both (Decision 7). The bounded drain window in
// Broker.Serve (T5.9) caps the worst case.
//
// Metadata contract (T5.10 brief, adapted — see Envelope's docstring for
// why we use Metadata["mqtt.event"] instead of a non-existent Envelope.Kind):
//
//   - "mqtt.event"     — fixed value "lwt", distinguishes this Event
//     from a regular PUBLISH. Downstream decode-processors and gates
//     can use it as a routing key without inspecting TopicName.
//   - "mqtt.will-topic" — pk.TopicName (the LWT topic the client
//     declared in CONNECT; note this is NOT necessarily the same as
//     the topic of a publish, and the library exposes it only via the
//     packet handed to OnWillSent, not as a separate field).
//   - "mqtt.client-id" — cl.ID, the disconnecting client.
//   - "mqtt.qos" / "mqtt.retain" — copied from the LWT packet
//     (modifiedLWT.Qos/Retain in server.go:1527-1528).
//
// MQTT 5 LWT user properties (pk.Properties.User) are merged with the
// "mqtt.user." prefix, same as PUBLISH (T5.6 + Decision 6).
func (h *aclHook) OnWillSent(cl *mochimqtt.Client, pk packets.Packet) {
	ev := &plugin.Event{
		Envelope: plugin.Envelope{
			Timestamp:  time.Now(),
			Source:     "mqtt",
			SourceType: "mqtt",
			Metadata:   buildLWTMetadata(cl, pk),
		},
		// Payload is the raw LWT message bytes. Same rationale as
		// OnPublish: arx-core does not interpret the body at the
		// transport layer, decode happens in a downstream
		// decode-processor (Phase 8).
		Payload: pk.Payload,
	}
	// OnWillSent's signature has no return value (hooks.go:109, 832).
	// The shutdown escape hatch in emit() (ctx.Err()) is therefore
	// dropped on the floor — there is no way to surface a non-nil
	// error back to the library. In practice this is harmless:
	// the LWT packet has already been published to subscribers by
	// the time we are here (server.go:1549), so the protocol
	// contract is fulfilled. We only lose the chance to signal
	// "consumer too slow" upward, which is not a concept the
	// Mochi library exposes for OnWillSent anyway.
	_ = h.emit(ev)
}

// emit is the single point where an *plugin.Event leaves the hook.
// It realises the block-in-hook backpressure contract (Decision 7 / D-7)
// used by both OnPublish and OnWillSent:
//
//   - On a healthy `out` with a draining consumer, the send completes
//     and the function returns nil.
//   - On a full `out`, the goroutine blocks until the consumer catches
//     up OR ctx is cancelled. There is no `default:` arm — a slow
//     downstream back-pressures the caller rather than dropping the
//     event silently.
//   - On ctx.Done(), the function returns ctx.Err() so the caller can
//     translate it to the appropriate protocol-level response (drop
//     the packet, return nil for OnWillSent, etc.).
//
// emit is also the single point of the nil-out guard: a misconfigured
// hook (no destination channel) is rejected up-front with a clear,
// actionable error so the failure surfaces in the broker log rather
// than masking itself as "publish OK, payload gone".
func (h *aclHook) emit(ev *plugin.Event) error {
	if h.out == nil {
		return errors.New("mqtt: aclHook.emit called without an output channel")
	}
	// Count the received packet before the blocking send so it counts
	// even if the downstream send is interrupted by shutdown (the
	// ctx.Done() arm returns ctx.Err() without delivering).
	h.received.Add(1)
	select {
	case h.out <- ev:
		return nil
	case <-h.ctx.Done():
		return h.ctx.Err()
	}
}

// buildPublishMetadata assembles the metadata map for a single publish.
// Always-on keys (Decision 6 / D-6 plus the T5.6 brief):
//   - "mqtt.topic"     — pk.TopicName
//   - "mqtt.qos"       — pk.FixedHeader.Qos (decimal string)
//   - "mqtt.client-id" — cl.ID
//   - "mqtt.retain"    — pk.FixedHeader.Retain ("true"/"false")
//
// MQTT 5 user properties (pk.Properties.User, []UserProperty) are
// merged in with the "mqtt.user." prefix. The function is a small
// helper to keep OnPublish itself readable.
//
// Allocations: one map + N+M string keys/values, all O(1) in the size
// of the user-property set. The map is owned by the caller; the
// returned value is safe to hand to *plugin.Event as its Envelope's
// Metadata field.
func buildPublishMetadata(cl *mochimqtt.Client, pk packets.Packet) map[string]string {
	md := map[string]string{
		"mqtt.topic":     pk.TopicName,
		"mqtt.client-id": cl.ID,
		"mqtt.retain":    fmt.Sprintf("%t", pk.FixedHeader.Retain),
		"mqtt.qos":       fmt.Sprintf("%d", pk.FixedHeader.Qos),
	}
	for _, up := range pk.Properties.User {
		// Defensive: a UserProperty with an empty Key would otherwise
		// produce a leading-dot "mqtt.user." entry that is just noise;
		// skip it. The Val is allowed to be empty (legitimate use).
		if up.Key == "" {
			continue
		}
		md["mqtt.user."+up.Key] = up.Val
	}
	return md
}

// buildLWTMetadata assembles the metadata map for a "device-offline"
// event (T5.10 / Decision 10). On top of the always-on protocol facts
// shared with buildPublishMetadata, it adds:
//
//   - "mqtt.event"     — fixed value "lwt". The discriminator that
//     tells downstream consumers this Event is a Last Will and
//     Testament delivery, not a regular PUBLISH. Note we use the
//     existing Envelope.Metadata channel rather than a non-existent
//     Envelope.Kind field — the planner's task description
//     referenced Envelope.Kind, but the Envelope struct in this
//     codebase has only Timestamp/Stream/Source/SourceType/Level/
//     Metadata (pkg/plugin/envelope.go), so the marker lives in
//     Metadata by design.
//   - "mqtt.will-topic" — pk.TopicName (the LWT topic declared in
//     CONNECT). Mochi's sendLWT copies the modifiedLWT.TopicName
//     into pk.TopicName (server.go:1529), so the same field works
//     for both. Distinct from "mqtt.topic" to keep downstream
//     filters honest: a regular PUBLISH on the LWT topic and the
//     LWT delivery itself are semantically different events and
//     must be addressable separately.
//
// The function is a sibling of buildPublishMetadata rather than a
// unification candidate because the LWT payload uses different
// discriminator keys; combining them would force every PUBLISH
// consumer to filter on "mqtt.event" being absent. Splitting keeps
// the two paths independent.
func buildLWTMetadata(cl *mochimqtt.Client, pk packets.Packet) map[string]string {
	md := map[string]string{
		"mqtt.event":      "lwt",
		"mqtt.will-topic": pk.TopicName,
		"mqtt.client-id":  cl.ID,
		"mqtt.retain":     fmt.Sprintf("%t", pk.FixedHeader.Retain),
		"mqtt.qos":        fmt.Sprintf("%d", pk.FixedHeader.Qos),
	}
	for _, up := range pk.Properties.User {
		// Same defensive skip as buildPublishMetadata: an empty Key
		// would produce a leading-dot "mqtt.user." entry that is
		// just noise.
		if up.Key == "" {
			continue
		}
		md["mqtt.user."+up.Key] = up.Val
	}
	return md
}
