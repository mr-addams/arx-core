// Package transport (security_callbacks.go): product-agnostic security-event
// notification hook (Flow 006 Decision 5).
//
// Shaped after pkg/runtime.MetricsCallbacks — a nil-safe struct of func
// fields, not an interface. arx-core never imports product types (Gate B /
// RESOLVED-D); a product (e.g. arxsentinel) decides whether/how to escalate
// a security event (e.g. into ThreatEvent scoring) by wiring its own closure
// into OnSecurityEvent. A zero-value SecurityCallbacks (nil func field) is
// the default and every call site nil-checks before invoking it.
package transport

// SecurityEventReason identifies which security-relevant condition fired the
// callback. All values except SecurityEventPeerAddressChanged represent a
// hard-reject: the connection was refused and no state was pinned/rotated.
// SecurityEventPeerAddressChanged is informational only — see Pin's doc
// comment (tofu.go) for why an address change is never a rejection.
type SecurityEventReason int

const (
	// SecurityEventChallengeFailure fires when the signed-challenge
	// protocol (runMutualChallenge) fails — the peer could not prove
	// possession of the private key matching its presented certificate,
	// or the pairing HMAC tag (Decision 2) did not match on first
	// contact. Hard-reject.
	SecurityEventChallengeFailure SecurityEventReason = iota

	// SecurityEventPinnedCrossCheckMismatch fires when the defensive
	// cross-check between an operator-configured PeerConfig.Fingerprint
	// and the actually-presented fingerprint disagrees (crossCheckPinned).
	// Hard-reject.
	SecurityEventPinnedCrossCheckMismatch

	// SecurityEventRatchetDesync fires when a known (already-pinned)
	// fingerprint's presented pairing secret matches neither the current
	// nor the previous ratchet slot (Decision 3). This is the fingerprint-
	// keyed store's replacement for the old host-keyed "TOFU mismatch"
	// hard-reject — see tofu.go's file header for the full rationale.
	SecurityEventRatchetDesync

	// SecurityEventPeerAddressChanged fires when a known fingerprint
	// reconnects from a different IP than last recorded (Pin, tofu.go).
	// INFORMATIONAL ONLY — never a rejection. The IP-only comparison
	// (not full host:port) avoids firing on the ordinary ephemeral-port
	// churn every accept-side reconnect exhibits.
	SecurityEventPeerAddressChanged
)

// String returns a human-readable label for logging. Never returns an
// empty string, including for an out-of-range value (defensive: a future
// enum addition that forgets to extend this switch gets a labeled
// "unknown" instead of an empty log field).
func (r SecurityEventReason) String() string {
	switch r {
	case SecurityEventChallengeFailure:
		return "challenge_failure"
	case SecurityEventPinnedCrossCheckMismatch:
		return "pinned_cross_check_mismatch"
	case SecurityEventRatchetDesync:
		return "ratchet_desync"
	case SecurityEventPeerAddressChanged:
		return "peer_address_changed"
	default:
		return "unknown"
	}
}

// SecurityCallbacks is the nil-safe hook set Transport invokes on the
// security-relevant conditions above. A caller that never configures this
// (the zero value) sees no behavioural change — every invocation site
// nil-checks both the struct pointer and the func field before calling.
type SecurityCallbacks struct {
	// OnSecurityEvent is called with the peer's network address (as seen
	// at the point of failure — accept-side RemoteAddr().String() or the
	// configured dial-side peer.Host) and the reason. Called synchronously
	// on the connection-handling goroutine; a slow implementation delays
	// that connection's teardown, not other connections (each accepted
	// conn runs its own goroutine, per acceptLoop).
	OnSecurityEvent func(sourceAddr string, reason SecurityEventReason)
}
