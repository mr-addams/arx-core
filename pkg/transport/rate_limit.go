// Package transport (rate_limit.go): connection-rate limiting (Flow 006
// Decision 4).
//
// Two independent tiers, both gated by the same Config.RateLimit (zero
// value = off, matching the D21 "disabled by default" convention):
//
//   - Tier 1 (verifySourceAddress): wired into quic.Transport.
//     VerifySourceAddress, called BEFORE any handshake crypto runs, purely
//     on the (unvalidated, possibly-spoofed) source address. Returning
//     true forces quic-go's RFC 9000 §8.1.2 Retry mechanism — an extra
//     round trip that costs the flooder real time and costs us a
//     stateless token, no crypto. This is real, cheap, pre-handshake
//     throttling that a previous investigation wrongly assumed was
//     impossible without dropping to a lower-level API; quic.Transport
//     (used instead of the quic.ListenAddr convenience wrapper, see
//     defaultListenFunc) exposes exactly this hook.
//   - Tier 2 (checkCooldown): called from acceptLoop AFTER a connection
//     has fully completed its QUIC/TLS handshake (Accept succeeded) and
//     BEFORE handleAcceptedConn's challenge/dispatch work begins. Tier 1
//     alone does not stop a source that keeps completing the Retry round
//     trip; Tier 2 caps how many FULL handshakes a single source can force
//     within a window, and places repeat offenders in a cooldown during
//     which their connections are closed immediately — no challenge, no
//     dispatch goroutine spent.
//
// Both tiers use a simple fixed-window counter (not a true sliding
// window) keyed by source IP (not IP:port — the port is not a stable
// identity, see tofu.go's file header for the same reasoning applied to
// TOFU keying). A fixed window is a deliberate simplicity choice: the
// worst case (a burst right at a window boundary effectively doubling the
// allowed rate for one window) is an acceptable tradeoff against the
// complexity of a true sliding window, for a defense whose job is
// "make flooding materially more expensive," not "enforce an exact rate."
package transport

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// maxRateLimitEntries bounds the size of both rate-limiter maps
// (attempts, handshakes). addr passed to verifySourceAddress is NOT
// validated by quic-go at the point it is called (see quic-go's
// VerifySourceAddress doc) — an attacker can spoof arbitrary source
// addresses to grow these maps unboundedly, turning a defense into an
// OOM vector. A var (not const) so a test can shrink it.
var maxRateLimitEntries = 65536

// rateLimitSweepEvery is how many verifySourceAddress/checkCooldown
// calls between lazy-cleanup sweeps of the rate-limiter maps. A var
// (not const) so a test can shrink it to trigger a sweep quickly.
var rateLimitSweepEvery = 1024

// RateLimitConfig configures both rate-limiting tiers. The zero value
// disables both tiers entirely (MaxAttemptsPerWindow == 0 is treated as
// "off," matching Config's D21 zero-value-safe convention) — an operator
// who never sets this sees no behavioural change from pre-Flow-006
// versions.
type RateLimitConfig struct {
	// MaxAttemptsPerWindow is the per-source-IP cap for BOTH tiers within
	// Window: Tier 1 counts connection attempts (VerifySourceAddress
	// calls), Tier 2 counts completed handshakes. Zero disables rate
	// limiting entirely.
	MaxAttemptsPerWindow int

	// Window is the fixed-window duration both tiers count within.
	Window time.Duration

	// CooldownDuration is how long a source IP that tripped Tier 2 stays
	// in cooldown (all connections closed immediately, no challenge run)
	// after exceeding MaxAttemptsPerWindow completed handshakes within
	// Window.
	CooldownDuration time.Duration
}

// enabled reports whether rate limiting is configured at all.
func (c RateLimitConfig) enabled() bool {
	return c.MaxAttemptsPerWindow > 0
}

// rateLimiter holds both tiers' per-IP state. Safe for concurrent use —
// acceptLoop and quic-go's internal accept machinery (which calls
// VerifySourceAddress) both invoke this from multiple goroutines.
type rateLimiter struct {
	cfg RateLimitConfig

	mu         sync.Mutex
	attempts   map[string]*fixedWindowCounter // Tier 1, keyed by IP
	handshakes map[string]*cooldownCounter    // Tier 2, keyed by IP

	// now is the injectable time source, defaulting to time.Now. Tests
	// swap it for a controllable function so they can advance time
	// without real sleeps (see the sweep tests).
	now func() time.Time

	// sweepCounter counts verifySourceAddress/checkCooldown calls between
	// lazy-cleanup sweeps of the maps above. It is shared across both
	// tiers so a sweep fires once per rateLimitSweepEvery total calls,
	// not once per tier. Guarded by mu.
	sweepCounter int
}

// fixedWindowCounter is Tier 1's per-IP state: a count that resets once
// Window has elapsed since windowStart.
type fixedWindowCounter struct {
	count       int
	windowStart time.Time
}

// cooldownCounter is Tier 2's per-IP state: a count that resets once
// Window has elapsed since windowStart, plus a cooldownUntil deadline set
// once the count exceeds the threshold within a window.
type cooldownCounter struct {
	count         int
	windowStart   time.Time
	cooldownUntil time.Time
}

// newRateLimiter constructs a rateLimiter for cfg. Always returns a
// non-nil value, even when cfg is the zero value (disabled) — callers
// nil-check the Transport field they store this on, not this struct;
// verifySourceAddress and checkCooldown both short-circuit to "allow"
// when cfg.enabled() is false, so an idle rateLimiter costs one map
// lookup's worth of nothing per call.
func newRateLimiter(cfg RateLimitConfig) *rateLimiter {
	return &rateLimiter{
		cfg:        cfg,
		now:        time.Now,
		attempts:   make(map[string]*fixedWindowCounter),
		handshakes: make(map[string]*cooldownCounter),
	}
}

// rateLimitKey derives the rate-limiter map key from addr. IPv4
// addresses use the full address (no realistic rotation space to
// exploit). IPv6 addresses use the /64 prefix — an operator-assigned
// /64 is the common allocation unit, and an attacker who controls it
// can rotate the trailing 64 bits near-freely, so keying on the full
// address would let that rotation defeat rate limiting entirely. If
// addr does not parse as an IP:port (same fallback as the old ipOf),
// behavior is unchanged: the raw address string is used verbatim.
func rateLimitKey(addr net.Addr) string {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if ip.Is4() || ip.Is4In6() {
		return ip.String()
	}
	// IPv6: key on the /64 prefix. bits=64 is within the 128-bit range
	// of an IPv6 address, so PrefixFrom (this toolchain's netip returns a
	// Prefix, not (Prefix, error)) cannot produce an invalid prefix here.
	// Masked() drops the trailing 64 host bits so two addresses in the
	// same /64 collapse to one key.
	prefix := netip.PrefixFrom(ip, 64)
	return prefix.Masked().String()
}

// verifySourceAddress is Tier 1, wired into quic.Transport.
// VerifySourceAddress (defaultListenFunc). Returns true ("this source
// needs to go through Retry validation," per quic-go's doc on the field)
// once addr's IP has made more than cfg.MaxAttemptsPerWindow attempts
// within the current window.
func (r *rateLimiter) verifySourceAddress(addr net.Addr) bool {
	if !r.cfg.enabled() {
		return false
	}
	ip := rateLimitKey(addr)
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.maybeSweepLocked(now)

	c, ok := r.attempts[ip]
	if !ok && len(r.attempts) >= maxRateLimitEntries {
		// Brand-new IP and the map is already at its bound: don't create
		// a new entry. Forcing Retry here is cheap for us and costs the
		// flooder real time — the same semantics as "too many attempts"
		// (see maxRateLimitEntries for why the bound exists). An existing
		// IP is never blocked by the bound, so a legit source that shares
		// an address with a flood keeps working.
		return true
	}
	if !ok || now.Sub(c.windowStart) > r.cfg.Window {
		c = &fixedWindowCounter{windowStart: now}
		r.attempts[ip] = c
	}
	c.count++
	return c.count > r.cfg.MaxAttemptsPerWindow
}

// checkCooldown is Tier 2, called from acceptLoop after a connection has
// fully completed its handshake and before any challenge/dispatch work
// runs. Returns true if conn's remote address should be REJECTED
// (already in cooldown, or this handshake just pushed it over the
// threshold within the current window) — the caller closes the
// connection immediately without running handleAcceptedConn.
func (r *rateLimiter) checkCooldown(addr net.Addr) bool {
	if !r.cfg.enabled() {
		return false
	}
	ip := rateLimitKey(addr)
	now := r.now()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.maybeSweepLocked(now)

	c, ok := r.handshakes[ip]
	if !ok && len(r.handshakes) >= maxRateLimitEntries {
		// Brand-new IP and the map is already at its bound: don't create
		// a new entry. Per the deliberate asymmetry with Tier 1, Tier 2
		// returns false here (the source is NOT rejected) — unlike Tier 1,
		// which forces Retry on overflow. See maxRateLimitEntries.
		return false
	}
	if !ok {
		c = &cooldownCounter{windowStart: now}
		r.handshakes[ip] = c
	}

	if now.Before(c.cooldownUntil) {
		return true
	}

	// Either the window naturally elapsed, or a cooldown was set and has
	// now passed — both cases start a fresh window. Without the
	// cooldownUntil check, a source whose cooldown just expired but
	// whose ORIGINAL rate window (which can be much longer than
	// CooldownDuration) has not yet elapsed would keep its stale
	// over-threshold count and re-trip cooldown on its very next
	// handshake — "served the cooldown" must mean a clean slate, not an
	// instant re-trip.
	if now.Sub(c.windowStart) > r.cfg.Window || !c.cooldownUntil.IsZero() {
		c.windowStart = now
		c.count = 0
		c.cooldownUntil = time.Time{}
	}
	c.count++
	if c.count > r.cfg.MaxAttemptsPerWindow {
		c.cooldownUntil = now.Add(r.cfg.CooldownDuration)
		return true
	}
	return false
}

// maybeSweepLocked runs a lazy cleanup of both rate-limiter maps once
// every rateLimitSweepEvery calls to verifySourceAddress/checkCooldown.
// The counter is shared across both tiers, so a sweep fires per
// rateLimitSweepEvery total calls to either method, not per tier.
// Callers must hold r.mu.
func (r *rateLimiter) maybeSweepLocked(now time.Time) {
	r.sweepCounter++
	if r.sweepCounter < rateLimitSweepEvery {
		return
	}
	r.sweepCounter = 0
	r.sweepLocked(now)
}

// sweepLocked removes expired entries from both rate-limiter maps.
// Tier 1 entries whose window has elapsed are stale — the IP is no
// longer relevant for throttling. Tier 2 entries are removed only when
// BOTH the window has elapsed AND any cooldown has fully passed: an IP
// still in an active cooldown must be kept so its cooldown state is not
// lost early (now.After(cooldownUntil) is false while cooldown is live).
// This cleanup sits on top of the maxRateLimitEntries bound (H6): it
// lowers len(map), which merely reduces how often the H6 overflow gate
// fires — the bound logic itself is unchanged. Callers must hold r.mu.
func (r *rateLimiter) sweepLocked(now time.Time) {
	for ip, c := range r.attempts {
		if now.Sub(c.windowStart) > r.cfg.Window {
			delete(r.attempts, ip)
		}
	}
	for ip, c := range r.handshakes {
		if now.Sub(c.windowStart) > r.cfg.Window && now.After(c.cooldownUntil) {
			delete(r.handshakes, ip)
		}
	}
}
