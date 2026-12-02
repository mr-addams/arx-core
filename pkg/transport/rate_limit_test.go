package transport

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testUDPAddr builds a *net.UDPAddr for the given IP with a fixed port —
// the rate limiter is keyed by IP only (rateLimitKey strips the port), so
// tests that vary only the IP use a constant port to prove that.
func testUDPAddr(t *testing.T, ip string, port int) *net.UDPAddr {
	t.Helper()
	return &net.UDPAddr{IP: net.ParseIP(ip), Port: port}
}

// TestRateLimitDisabledByZeroValueAllowsEverything locks down the D21-style
// "off by default" contract: a zero-value RateLimitConfig
// (MaxAttemptsPerWindow == 0) must never throttle or cool down any source,
// no matter how many attempts. A regression here would silently start
// rate-limiting operators who never opted in.
func TestRateLimitDisabledByZeroValueAllowsEverything(t *testing.T) {
	rl := newRateLimiter(RateLimitConfig{})
	addr := testUDPAddr(t, "203.0.113.1", 1)

	for i := 0; i < 1000; i++ {
		if rl.verifySourceAddress(addr) {
			t.Fatalf("attempt %d: verifySourceAddress returned true (needs Retry) with rate limiting disabled", i)
		}
		if rl.checkCooldown(addr) {
			t.Fatalf("attempt %d: checkCooldown returned true (reject) with rate limiting disabled", i)
		}
	}
}

// TestVerifySourceAddressTier1TripsOverThreshold is the core Tier 1
// contract: the first MaxAttemptsPerWindow attempts from one IP within a
// window are allowed (false = no Retry needed); every attempt after that
// within the same window requires Retry (true).
func TestVerifySourceAddressTier1TripsOverThreshold(t *testing.T) {
	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 3,
		Window:               time.Minute,
	})
	addr := testUDPAddr(t, "203.0.113.2", 1)

	for i := 1; i <= 3; i++ {
		assert.False(t, rl.verifySourceAddress(addr),
			"attempt %d (within threshold) must not require Retry", i)
	}
	assert.True(t, rl.verifySourceAddress(addr),
		"attempt 4 (over threshold) must require Retry")
	assert.True(t, rl.verifySourceAddress(addr),
		"attempt 5 (still over threshold, same window) must require Retry")
}

// TestVerifySourceAddressTier1IsolatesByIPNotPort proves the rate limiter
// keys by IP only, ignoring the port — two attempts from the same IP but
// different ports must share one counter. A regression that keyed by the
// full address string would make Tier 1 useless against a flood that
// varies its ephemeral source port (which is the common case for UDP
// floods, since the source port is trivially attacker-controlled).
func TestVerifySourceAddressTier1IsolatesByIPNotPort(t *testing.T) {
	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 2,
		Window:               time.Minute,
	})

	assert.False(t, rl.verifySourceAddress(testUDPAddr(t, "203.0.113.3", 1111)))
	assert.False(t, rl.verifySourceAddress(testUDPAddr(t, "203.0.113.3", 2222)))
	// Third attempt, yet another port, same IP: over threshold.
	assert.True(t, rl.verifySourceAddress(testUDPAddr(t, "203.0.113.3", 3333)),
		"third attempt from the same IP (different port) must trip Tier 1 — port must not reset the counter")
}

// TestVerifySourceAddressTier1WindowResets proves the fixed-window
// counter actually resets once Window has elapsed — a stuck-forever
// counter would permanently throttle a source that had one brief burst,
// which is not the intended "temporary" throttling behaviour.
func TestVerifySourceAddressTier1WindowResets(t *testing.T) {
	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 1,
		Window:               20 * time.Millisecond,
	})
	addr := testUDPAddr(t, "203.0.113.4", 1)

	require.False(t, rl.verifySourceAddress(addr), "first attempt must not require Retry")
	require.True(t, rl.verifySourceAddress(addr), "second attempt within the window must require Retry")

	time.Sleep(30 * time.Millisecond)

	assert.False(t, rl.verifySourceAddress(addr),
		"attempt after the window elapsed must not require Retry — the counter must have reset")
}

// TestCheckCooldownTier2TripsAndBlocksUntilCooldownElapses is the core
// Tier 2 contract: the first MaxAttemptsPerWindow completed handshakes
// from one IP are accepted (false = do not reject); the next one trips
// cooldown (true = reject, AND every subsequent check within
// CooldownDuration also rejects, even from a fresh window).
func TestCheckCooldownTier2TripsAndBlocksUntilCooldownElapses(t *testing.T) {
	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 2,
		Window:               time.Minute,
		CooldownDuration:     30 * time.Millisecond,
	})
	addr := testUDPAddr(t, "203.0.113.5", 1)

	assert.False(t, rl.checkCooldown(addr), "handshake 1 (within threshold) must not be rejected")
	assert.False(t, rl.checkCooldown(addr), "handshake 2 (within threshold) must not be rejected")
	assert.True(t, rl.checkCooldown(addr), "handshake 3 (over threshold) must trip cooldown and be rejected")
	assert.True(t, rl.checkCooldown(addr), "handshake 4, still within CooldownDuration, must still be rejected")

	time.Sleep(40 * time.Millisecond)

	assert.False(t, rl.checkCooldown(addr),
		"handshake after CooldownDuration elapsed must be accepted again — cooldown must not be permanent")
}

// TestCheckCooldownIsolatesByIP proves Tier 2, like Tier 1, keys by IP —
// a cooldown tripped by one source must not affect an unrelated source.
func TestCheckCooldownIsolatesByIP(t *testing.T) {
	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 1,
		Window:               time.Minute,
		CooldownDuration:     time.Minute,
	})

	addrA := testUDPAddr(t, "203.0.113.6", 1)
	addrB := testUDPAddr(t, "203.0.113.7", 1)

	assert.False(t, rl.checkCooldown(addrA))
	assert.True(t, rl.checkCooldown(addrA), "second handshake from A must trip A's cooldown")

	assert.False(t, rl.checkCooldown(addrB),
		"B's first handshake must not be affected by A's cooldown")
}

// TestRateLimiterSpoofedFloodBoundedMemory proves the map-size bound
// (maxRateLimitEntries) actually holds: a flood of distinct, spoofed
// source addresses must not grow the Tier 1 map without limit. Each
// VerifySourceAddress call is on an unvalidated address (quic-go does not
// check the UDP source address before calling it), so this is the exact
// OOM vector from the file header — an attacker with plenty of IPv6
// address space can enumerate arbitrary source IPs.
func TestRateLimiterSpoofedFloodBoundedMemory(t *testing.T) {
	const bound = 100
	orig := maxRateLimitEntries
	maxRateLimitEntries = bound
	t.Cleanup(func() { maxRateLimitEntries = orig })

	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 1,
		Window:               time.Minute,
	})

	// 1000 distinct spoofed source addresses — far more than the bound.
	for i := 0; i < 1000; i++ {
		addrStr := fmt.Sprintf("10.0.%d.%d:1234", i/256, i%256)
		addr, err := net.ResolveUDPAddr("udp", addrStr)
		require.NoError(t, err)
		rl.verifySourceAddress(addr)
	}

	assert.Equal(t, bound, len(rl.attempts),
		"Tier 1 map must reach exactly the bound after flooding distinct spoofed IPs")

	// A brand-new IP after the map is full must force Retry (true) without
	// being added to the map.
	freshAddr, err := net.ResolveUDPAddr("udp", "10.0.99.99:1234")
	require.NoError(t, err)
	assert.True(t, rl.verifySourceAddress(freshAddr),
		"a new IP after overflow must force Retry")
	assert.LessOrEqual(t, len(rl.attempts), bound,
		"the overflow-forced Retry must not add the new IP to the map")
}

// TestCheckCooldownOverflowDoesNotBlock proves the Tier 2 asymmetry: when
// the handshakes map is full, a brand-new source is NOT rejected (returns
// false) — it simply isn't tracked, so it slips through without a cooldown
// entry rather than being force-closed. This is the deliberate asymmetry
// with Tier 1 (which forces Retry on overflow), documented in checkCooldown.
func TestCheckCooldownOverflowDoesNotBlock(t *testing.T) {
	const bound = 100
	orig := maxRateLimitEntries
	maxRateLimitEntries = bound
	t.Cleanup(func() { maxRateLimitEntries = orig })

	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 1,
		Window:               time.Minute,
		CooldownDuration:     time.Minute,
	})

	// Fill the handshakes map with distinct spoofed IPs up to the bound.
	for i := 0; i < 1000; i++ {
		addrStr := fmt.Sprintf("10.0.%d.%d:1234", i/256, i%256)
		addr, err := net.ResolveUDPAddr("udp", addrStr)
		require.NoError(t, err)
		rl.checkCooldown(addr)
	}

	assert.Equal(t, bound, len(rl.handshakes),
		"Tier 2 map must reach exactly the bound after flooding distinct spoofed IPs")

	freshAddr, err := net.ResolveUDPAddr("udp", "10.0.99.99:1234")
	require.NoError(t, err)
	assert.False(t, rl.checkCooldown(freshAddr),
		"a new IP after overflow must NOT be rejected (Tier 2 asymmetry)")
	assert.LessOrEqual(t, len(rl.handshakes), bound,
		"the overflow path must not add the new IP to the map")
}

// TestRateLimiterExistingIPNotBlockedWhenMapFull locks down the other half
// of the overflow contract: the bound must NOT change behaviour for an
// EXISTING IP once the map is full. The guard fires only for a brand-new
// key (!ok), so a source already tracked must keep its normal
// counter/cooldown semantics and must not be force-Retried (Tier 1) or
// force-rejected (Tier 2) merely because the map is at maxRateLimitEntries.
// This catches a regression that force-rejects existing IPs once the map
// fills (e.g. `if len >= max { return true }` in Tier 2, or dropping `!ok`
// in Tier 1). The mirror direction — an existing cooldown source must NOT
// fail-open on a full map — is covered by
// TestCheckCooldownExistingIPStillRejectedWhenMapFull.
func TestRateLimiterExistingIPNotBlockedWhenMapFull(t *testing.T) {
	const bound = 2
	orig := maxRateLimitEntries
	maxRateLimitEntries = bound
	t.Cleanup(func() { maxRateLimitEntries = orig })

	// MaxAttemptsPerWindow is high enough that the existing IP's normal
	// counter never trips the threshold during the loop below — so any
	// non-false return is attributable to the bound, not to the threshold.
	cfg := RateLimitConfig{
		MaxAttemptsPerWindow: 5,
		Window:               time.Minute,
		CooldownDuration:     time.Minute,
	}

	// Fill both maps to the bound with two distinct IPs.
	rl := newRateLimiter(cfg)
	ipA := testUDPAddr(t, "198.51.100.1", 1)
	ipB := testUDPAddr(t, "198.51.100.2", 1)
	require.False(t, rl.verifySourceAddress(ipA))
	require.False(t, rl.verifySourceAddress(ipB))
	assert.Equal(t, bound, len(rl.attempts), "Tier 1 map should be exactly at the bound")
	require.False(t, rl.checkCooldown(ipA))
	require.False(t, rl.checkCooldown(ipB))
	assert.Equal(t, bound, len(rl.handshakes), "Tier 2 map should be exactly at the bound")

	// Existing IP_A keeps working normally while the maps are full: its
	// counter increments and neither tier blocks it.
	for i := 0; i < 3; i++ {
		assert.False(t, rl.verifySourceAddress(ipA),
			"existing Tier 1 IP must not be force-Retried just because the map is full")
		assert.False(t, rl.checkCooldown(ipA),
			"existing Tier 2 IP must not be rejected just because the map is full")
	}
	assert.Equal(t, bound, len(rl.attempts), "Tier 1 map must not grow for an existing IP")
	assert.Equal(t, bound, len(rl.handshakes), "Tier 2 map must not grow for an existing IP")
}

// TestCheckCooldownExistingIPStillRejectedWhenMapFull is the mirror of
// TestRateLimiterExistingIPNotBlockedWhenMapFull for Tier 2: on a full map,
// an EXISTING source that is already in cooldown must STILL be rejected.
// The bound must not fail-open for a tracked offender. This catches a
// regression that drops the `!ok` guard in Tier 2 — under such a mutation
// the guard returns false for the existing cooldown source, and this
// assertion fails. (The benign-IP direction, that a tracked source is not
// force-rejected, is covered by TestRateLimiterExistingIPNotBlockedWhenMapFull.)
func TestCheckCooldownExistingIPStillRejectedWhenMapFull(t *testing.T) {
	const bound = 2
	orig := maxRateLimitEntries
	maxRateLimitEntries = bound
	t.Cleanup(func() { maxRateLimitEntries = orig })

	cfg := RateLimitConfig{
		MaxAttemptsPerWindow: 1,
		Window:               time.Minute,
		CooldownDuration:     time.Minute,
	}

	rl := newRateLimiter(cfg)
	ipA := testUDPAddr(t, "198.51.100.1", 1)
	ipB := testUDPAddr(t, "198.51.100.2", 1)

	// Fill both maps to the bound (each IP at count 1, not yet in cooldown).
	require.False(t, rl.checkCooldown(ipA))
	require.False(t, rl.checkCooldown(ipB))
	assert.Equal(t, bound, len(rl.handshakes), "both maps should be exactly at the bound")

	// ipA trips cooldown on its 2nd handshake (count 2 > MaxAttemptsPerWindow).
	require.True(t, rl.checkCooldown(ipA), "ipA must trip cooldown")

	// Map is full AND ipA is in cooldown: a further check must still reject
	// ipA. Under a `!ok`-drop mutation the guard returns false here.
	assert.True(t, rl.checkCooldown(ipA),
		"existing Tier 2 IP in cooldown must still be rejected when the map is full (no fail-open)")
	assert.Equal(t, bound, len(rl.handshakes), "map must not grow for an existing IP")
}

// fakeClock is a manually-advancible time source. Advancing *t advances
// the value returned by the func, letting sweep tests trigger time-based
// expiry without real sleeps.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// TestRateLimiterSweepRemovesExpired proves the lazy sweep deletes Tier 1
// entries whose window has elapsed. An IP whose windowStart is older than
// Window must be gone from the attempts map after a sweep. The sweep is
// triggered by shrinking rateLimitSweepEvery and driving verifySourceAddress
// calls; time is faked via the now field so no real sleep is needed. The
// sweep is fired by a call for a DIFFERENT IP (B): the sweep-triggering
// call re-adds its own IP, so A can only be observed absent when the sweep
// runs on a call that does not re-create A.
func TestRateLimiterSweepRemovesExpired(t *testing.T) {
	orig := rateLimitSweepEvery
	rateLimitSweepEvery = 2
	t.Cleanup(func() { rateLimitSweepEvery = orig })

	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 100, // high enough the counter never trips during the test
		Window:               time.Minute,
	})

	clock := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	rl.now = clock.now

	addrA := testUDPAddr(t, "203.0.113.10", 1)
	addrB := testUDPAddr(t, "203.0.113.11", 1)

	// Call 1 (T0): creates the Tier 1 entry for A at windowStart = T0.
	require.False(t, rl.verifySourceAddress(addrA), "first attempt must not require Retry")
	require.Len(t, rl.attempts, 1, "Tier 1 entry for A must exist after the first call")

	// Advance now well past the window so A's entry is expired.
	clock.advance(2 * time.Minute)

	// Two more calls with the advanced time trigger the sweep on the
	// first of them (rateLimitSweepEvery == 2, one prior call already on
	// the counter): A's expired entry is removed, B is added in its place.
	require.False(t, rl.verifySourceAddress(addrB), "B's attempt must not require Retry")
	require.False(t, rl.verifySourceAddress(addrB), "B's second attempt must not require Retry")

	_, exists := rl.attempts["203.0.113.10"]
	assert.False(t, exists, "expired Tier 1 entry for A must be removed by the sweep")
}

// TestRateLimiterSweepKeepsActiveCooldown proves the sweep does NOT remove
// a Tier 2 entry that is still in an active cooldown even though its
// window has elapsed: now.After(cooldownUntil) is false while cooldown is
// live, so the entry must survive. The entry is constructed directly
// (same-package test) to place it in exactly that state.
func TestRateLimiterSweepKeepsActiveCooldown(t *testing.T) {
	orig := rateLimitSweepEvery
	rateLimitSweepEvery = 2
	t.Cleanup(func() { rateLimitSweepEvery = orig })

	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 100,
		Window:               time.Minute,
		CooldownDuration:     time.Hour,
	})

	clock := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	rl.now = clock.now

	// IP A: window started at T0 (will be elapsed once now advances), but
	// cooldownUntil is an hour ahead — an active cooldown.
	cooldownIP := "203.0.113.20"
	rl.handshakes[cooldownIP] = &cooldownCounter{
		count:         2,
		windowStart:   clock.t,
		cooldownUntil: clock.t.Add(time.Hour),
	}
	require.Len(t, rl.handshakes, 1, "Tier 2 cooldown entry for A must exist")

	// Advance now past the window but still inside the cooldown.
	clock.advance(2 * time.Minute)

	// Two calls for a different IP B trigger the sweep on the first of
	// them. A's window has elapsed, but its cooldown is still live, so
	// the sweep must keep it.
	addrB := testUDPAddr(t, "203.0.113.21", 1)
	require.False(t, rl.checkCooldown(addrB), "B's handshake must not be rejected")
	require.False(t, rl.checkCooldown(addrB), "B's second handshake must not be rejected")

	_, exists := rl.handshakes[cooldownIP]
	assert.True(t, exists, "an IP still in active cooldown must NOT be removed by the sweep")
}

// TestRateLimitKeyIPv6SameSlash64Shared proves two distinct IPv6
// addresses that share the same operator-assigned /64 prefix collapse to
// the same rate-limiter key — the whole point of keying IPv6 on the /64
// rather than the full address. Different ports are used to also show the
// port is stripped before keying.
func TestRateLimitKeyIPv6SameSlash64Shared(t *testing.T) {
	addr1 := testUDPAddr(t, "2001:db8:1234:5678:aaaa::1:1234", 1111)
	addr2 := testUDPAddr(t, "2001:db8:1234:5678:bbbb::2:1234", 2222)

	key1 := rateLimitKey(addr1)
	key2 := rateLimitKey(addr2)

	assert.Equal(t, "2001:db8:1234:5678::/64", key1,
		"the first address must key to its /64 prefix")
	assert.Equal(t, key1, key2,
		"two addresses in the same /64 must produce the same rate-limiter key")
}

// TestRateLimitKeyIPv4Unchanged locks down that IPv4 behavior is unchanged
// from the old ipOf: the full dotted-quad address is the key, no prefix,
// no surprise for the overwhelmingly common IPv4 case.
func TestRateLimitKeyIPv4Unchanged(t *testing.T) {
	addr := testUDPAddr(t, "192.0.2.1", 1234)

	assert.Equal(t, "192.0.2.1", rateLimitKey(addr),
		"IPv4 must key to the full address, unchanged from ipOf")
}

// TestRateLimiterIPv6RotationWithinSlash64StillLimited is the end-to-end
// NEG: with rate limiting enabled, several connections from DIFFERENT
// IPv6 addresses that all share one /64 must trip the limit together. If
// rateLimitKey keyed on the full address, each rotation would get its own
// bucket and none would ever trip — the exact bypass this change closes.
// After MaxAttemptsPerWindow attempts within the same /64, the next must
// require Retry (true).
func TestRateLimiterIPv6RotationWithinSlash64StillLimited(t *testing.T) {
	rl := newRateLimiter(RateLimitConfig{
		MaxAttemptsPerWindow: 3,
		Window:               time.Minute,
	})

	// Four distinct IPv6 addresses, all in 2001:db8:1234:5678::/64 but
	// with different trailing 64 bits.
	addresses := []string{
		"2001:db8:1234:5678:aaaa::1:1234",
		"2001:db8:1234:5678:bbbb::2:1234",
		"2001:db8:1234:5678:cccc::3:1234",
		"2001:db8:1234:5678:dddd::4:1234",
	}

	for i, a := range addresses {
		addr := testUDPAddr(t, a, 1)
		if i < len(addresses)-1 {
			assert.False(t, rl.verifySourceAddress(addr),
				"attempt %d (within threshold) must not require Retry", i+1)
		}
	}
	assert.True(t, rl.verifySourceAddress(testUDPAddr(t, addresses[0], 1)),
		"the 4th attempt within the same /64 must trip Tier 1 — rotation within /64 must not defeat rate limiting")
}
