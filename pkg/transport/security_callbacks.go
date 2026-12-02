// Package transport (security_callbacks.go): product-agnostic security-event
// notification hook (Flow 006 Decision 5).
//
// Shaped after pkg/runtime.MetricsCallbacks — a nil-safe struct of func
// fields, not an interface. arx-core never imports product types (Gate B /
// RESOLVED-D); a product (e.g. arxsentinel) decides whether/how to escalate
// a security event (e.g. into ThreatEvent scoring) by wiring its own closure
// into OnSecurityEvent. A zero-value SecurityCallbacks (nil func field) is
// the default and every call site nil-checks before invoking it.
//
// What is here (EV1, Decision S8):
//   - SecurityEventReason — the enum of security-relevant conditions
//   - SecurityEvent — the event payload passed to the callback
//   - SecurityCallbacks — the nil-safe hook set
//   - (*Transport).emitSecurityEvent — the single emission point: the only
//     place in the package that runs a product's closure, so the recover
//     guard protecting the process from a broken implementation exists once,
//     not at every call site.
//
// What is NOT here: the call sites. Every Transport-side call goes through
// emitSecurityEvent; KnownNodes.Pin (tofu.go) calls the callback directly
// because it has no Transport receiver — that site is already synchronous
// under kn.mu and stays out of EV1's scope.
package transport

// SecurityEventReason identifies which security-relevant condition fired the
// callback. All values except SecurityEventPeerAddressChanged represent a
// hard-reject: the connection was refused and no state was pinned/rotated.
// SecurityEventPeerAddressChanged is informational only — see Pin's doc
// comment (tofu.go) for why an address change is never a rejection.
//
// Numeric values are not part of the contract — a product MUST compare
// against the named constants, never against the underlying int. Removing a
// constant (as this flow does for the former ratchet-desync value) shifts the
// numeric value of every constant declared after it; this is intentional and
// does not break a caller that follows the contract.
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

	// SecurityEventPeerAddressChanged fires when a known fingerprint
	// reconnects from a different IP than last recorded (Pin, tofu.go).
	// INFORMATIONAL ONLY — never a rejection. The IP-only comparison
	// (not full host:port) avoids firing on the ordinary ephemeral-port
	// churn every accept-side reconnect exhibits.
	SecurityEventPeerAddressChanged

	// SecurityEventRateLimited fires when Tier 2 (acceptLoop's cooldown
	// check) closes a connection because its source address exceeded
	// MaxAttemptsPerWindow full handshakes within Window — the source is
	// in CooldownDuration. Hard-reject (the connection never reaches
	// handleAcceptedConn / runMutualChallenge).
	SecurityEventRateLimited

	// SecurityEventNotInAllowlist fires when Config.StrictPeerAllowlist is
	// true (Decision S9 of Flow 004) and an inbound peer's presented
	// fingerprint matches no configuredPeerByFingerprint entry. Hard-reject,
	// before either half of the mutual challenge runs — the peer is
	// rejected on identity alone, independent of whether it also knows the
	// pairing secret.
	SecurityEventNotInAllowlist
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
	case SecurityEventPeerAddressChanged:
		return "peer_address_changed"
	case SecurityEventNotInAllowlist:
		return "not_in_allowlist"
	case SecurityEventRateLimited:
		return "rate_limited"
	default:
		return "unknown"
	}
}

// SecurityEvent carries the details of a single security-relevant condition
// passed to OnSecurityEvent. Fingerprint is the peer's Ed25519 public-key
// fingerprint when known at the point of failure; it is empty only when no
// certificate was ever presented (not currently reachable — every call site
// below has a fingerprint by the time it fires, see each call site's comment).
//
// Change (EV1, Decision S8): the callback used to take two positional
// arguments, func(sourceAddr string, reason SecurityEventReason). A struct is
// the single point that can grow the fingerprint without another signature
// change, and is what a product needs for scoring: the address alone
// identifies a connection, not the key that presented it.
type SecurityEvent struct {
	// SourceAddr is the peer's network address as seen at the point of
	// failure — accept-side RemoteAddr().String() or the configured
	// dial-side peer.Host.
	SourceAddr string

	// Fingerprint is the peer's Ed25519 public-key fingerprint, when known
	// at the point of failure. On the cross-check-mismatch and
	// challenge-failure paths this is the fingerprint actually PRESENTED by
	// the peer (not the operator-configured expected one), since that is what
	// identifies the connection that triggered the event.
	Fingerprint string

	// Reason identifies which security-relevant condition fired.
	Reason SecurityEventReason
}

// SecurityCallbacks is the nil-safe hook set Transport invokes on the
// security-relevant conditions above. A caller that never configures this
// (the zero value) sees no behavioural change — every invocation site
// nil-checks both the struct pointer and the func field before calling.
type SecurityCallbacks struct {
	// OnSecurityEvent is called with the event's details. Called
	// synchronously on the connection-handling goroutine; a slow
	// implementation delays that connection's teardown, not other
	// connections (each accepted conn runs its own goroutine, per
	// acceptLoop). A panicking implementation is caught by
	// Transport.emitSecurityEvent and logged — it never crashes the
	// process or aborts the handshake rejection in progress.
	OnSecurityEvent func(SecurityEvent)
}

// emitSecurityEvent is the single point through which every security-relevant
// condition in this package must be reported to a configured
// SecurityCallbacks. It nil-checks both the struct pointer and the func
// field, and recovers from a panicking implementation so a broken product-side
// callback can never crash the process or interrupt the hard-reject already in
// progress on the calling goroutine (EV1, Decision S8).
//
// The recovery is deliberately scoped to the callback call: the caller's own
// error return is untouched, so the rejection is still delivered to the peer
// even when the implementation misbehaves.
func (t *Transport) emitSecurityEvent(ev SecurityEvent) {
	if t.securityCallbacks == nil || t.securityCallbacks.OnSecurityEvent == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil && t.logger != nil {
			t.logger.Errorf("transport: SecurityCallbacks.OnSecurityEvent panicked (reason=%v): %v", ev.Reason, r)
		}
	}()
	t.securityCallbacks.OnSecurityEvent(ev)
}
