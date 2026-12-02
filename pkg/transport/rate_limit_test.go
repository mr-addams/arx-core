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
// the rate limiter is keyed by IP only (ipOf strips the port), so tests
// that vary only the IP use a constant port to prove that.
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

	assert.LessOrEqual(t, len(rl.attempts), bound,
		"Tier 1 map must stay bounded by maxRateLimitEntries even under a flood of distinct spoofed IPs")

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

	assert.LessOrEqual(t, len(rl.handshakes), bound,
		"Tier 2 map must stay bounded by maxRateLimitEntries even under a flood of distinct spoofed IPs")

	freshAddr, err := net.ResolveUDPAddr("udp", "10.0.99.99:1234")
	require.NoError(t, err)
	assert.False(t, rl.checkCooldown(freshAddr),
		"a new IP after overflow must NOT be rejected (Tier 2 asymmetry)")
	assert.LessOrEqual(t, len(rl.handshakes), bound,
		"the overflow path must not add the new IP to the map")
}
