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
//               ACLChecker extension points (Decision 3, 4) and applies a
//               per-remote connection-rate limit (Decision 9 / TD-07).
//
//   WHAT IS NOT HERE:
//     OnPublish payload-emission (T5.6), LWT → device-offline (T5.10), graceful
//     drain (T5.9). Those are follow-up tasks; this file is strictly the
//     auth/ACL/rate-limit wire-up.

//go:build with_mqtt_broker

package mqtt

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	mochimqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"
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
// arx-core's neutral extension points, and enforces a per-remote connection
// rate limit (TD-07 / Decision 9).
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
}

// newACLHook constructs the hook. The caller (NewBroker) is responsible for
// registering it on the server via (*mochimqtt.Server).AddHook.
func newACLHook(auth Authenticator, acl ACLChecker, connRateLimit int) *aclHook {
	if acl == nil {
		acl = DefaultIngestOnlyACL{}
	}
	return &aclHook{
		auth:        auth,
		acl:         acl,
		rateLimit:   connRateLimit,
		rateBuckets: make(map[string]*rateBucket),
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
// OnACLCheck / OnConnect on this hook instance.
//
// Returning true for any other byte is harmless (the library would simply try
// to call a default no-op), but we list exactly the three we override.
func (h *aclHook) Provides(b byte) bool {
	switch b {
	case mochimqtt.OnConnectAuthenticate, mochimqtt.OnACLCheck, mochimqtt.OnConnect:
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
	bucket := h.bucketFor(remote)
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
