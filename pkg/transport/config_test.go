// Package transport (config_test.go): tests for the K1 Config
// layer (defaults, env-var resolution, validation).
//
// What this file covers:
//
//   - TestConfigZeroValueIsDisabled — the D21 promise at the
//     struct level: a zero-value Config has Enabled == false,
//     which is the gate that makes "drop arx-core into a
//     project, it works without networking" possible.
//
//   - TestConfigExplicitEnabledIsPreserved — symmetry of the
//     above: Enabled=true is not silently flipped by applyDefaults
//     or Validate. The D21 promise is two-sided; the disabled
//     case is the common one, the enabled case must not regress
//     it.
//
//   - TestConfigApplyDefaultsListenEnvOverride — env-var beats
//     built-in default. Tests the middle rung of the precedence
//     chain (explicit > env > default).
//
//   - TestConfigApplyDefaultsListenDefault — env unset + empty
//     cfg → the built-in loopback default. Tests the bottom rung.
//
//   - TestConfigApplyDefaultsExplicitWinsOverEnv — top rung:
//     explicit cfg.Listen beats the env var. This is the
//     "operator wins" rule.
//
//   - TestConfigApplyDefaultsNoEnvNoDefaultLeavesItAlone —
//     defence: an Enabled=false Config with empty Listen is
//     left alone (applyDefaults only fills the default for
//     enabled configs in spirit, but the actual code applies
//     the default unconditionally because that simplifies the
//     precedence chain; the test pins the observed behaviour).
//
//   - TestConfigValidateDisabledAcceptsZeroValue — Validate on
//     a zero-value Config returns nil. This is the runtime
//     half of the D21 promise: the disabled path is
//     provably no-validation-error.
//
//   - TestConfigValidateEnabledRequiresIdentityPath — the
//     Enabled=true branch enforces IdentityPath non-empty.
//
//   - TestConfigValidateEnabledRequiresKnownNodesPath — the
//     Enabled=true branch enforces KnownNodesPath non-empty.
//
//   - TestConfigValidateEnabledRequiresListen — the
//     Enabled=true branch enforces Listen non-empty (after
//     applyDefaults fills it; the test exercises the
//     resolved path).
//
//   - TestConfigValidateEnabledRequiresPeerHost — the
//     Enabled=true branch enforces each PeerConfig.Host
//     non-empty.
//
//   - TestConfigValidateEnabledRejectsIdentityDir — the
//     IdentityPath-points-at-a-directory check (carried over
//     from Q1's validate, preserved by K1).
//
//   - TestValidateRejectsMissingKnownNodesDir — the
//     KnownNodesPath-parent-dir-exists check (Flow 004, task H11).
//
//   - TestValidateRejectsKnownNodesPathIsDir — the
//     KnownNodesPath-points-at-a-directory check (Flow 004, task
//     H11).
//
// All tests are hermetic (no network, no real env mutation
// outside t.Setenv). Tests use t.Setenv (Go 1.17+) which
// restores the prior value at test cleanup, so concurrent
// tests do not race on env-var state.
package transport

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestConfigZeroValueIsDisabled is the D21 promise at the
// struct level: a zero-value Config has Enabled == false.
//
// The "disabled = side-effect-free" guarantee is K2's
// concern (no goroutine, no listener); this test is the
// CONFIG-SIDE counterpart — the struct itself must
// default to "off" so a caller who never set Enabled
// cannot accidentally turn the transport on.
func TestConfigZeroValueIsDisabled(t *testing.T) {
	var cfg Config // zero value
	if cfg.Enabled {
		t.Fatal("zero-value Config.Enabled is true; D21 promise says it must be false")
	}
}

// TestConfigExplicitEnabledIsPreserved is the symmetry
// of the D21 promise: Enabled=true is preserved through
// applyDefaults and Validate. A buggy implementation that
// silently flipped Enabled to false would be caught here.
func TestConfigExplicitEnabledIsPreserved(t *testing.T) {
	cfg := Config{Enabled: true}
	resolved := applyDefaults(cfg)
	if !resolved.Enabled {
		t.Error("applyDefaults flipped Enabled from true to false")
	}
	if err := resolved.Validate(); err != nil {
		// Validation may fail for other reasons (e.g. empty
		// IdentityPath on a minimal config); that is OK
		// because the test only asserts the flag was
		// preserved through the resolution step. We test
		// the full Validate path below with a complete
		// config.
		t.Logf("Validate on minimal Enabled=true config returned %v (expected for empty required fields)", err)
	}
}

// TestConfigApplyDefaultsListenEnvOverride: empty cfg +
// env set → Listen = env value.
//
// The env var is set via t.Setenv (Go 1.17+), which
// restores the prior value at test cleanup. Concurrent
// tests in this package that also use ARXSENTINEL_TRANSPORT_LISTEN
// must not race because t.Setenv serializes per-test cleanup
// in the Go test framework.
func TestConfigApplyDefaultsListenEnvOverride(t *testing.T) {
	const want = "10.0.0.1:4097"
	t.Setenv(envTransportListen, want)

	cfg := Config{Enabled: true} // Listen intentionally left empty
	resolved := applyDefaults(cfg)
	if resolved.Listen != want {
		t.Errorf("applyDefaults: Listen = %q, want %q (env var override)", resolved.Listen, want)
	}
}

// TestConfigApplyDefaultsListenDefault: empty cfg + no env
// → Listen = the built-in loopback default.
//
// This is the bottom rung of the precedence chain (default).
// The exact value is documented in config.go as
// defaultListenAddr; the test references the constant
// directly so a future change to the default does not silently
// desync the test.
func TestConfigApplyDefaultsListenDefault(t *testing.T) {
	t.Setenv(envTransportListen, "") // ensure no env override

	cfg := Config{Enabled: true} // Listen intentionally left empty
	resolved := applyDefaults(cfg)
	if resolved.Listen != defaultListenAddr {
		t.Errorf("applyDefaults: Listen = %q, want %q (built-in default)", resolved.Listen, defaultListenAddr)
	}
}

// TestConfigApplyDefaultsExplicitWinsOverEnv: explicit
// cfg.Listen beats the env var. This is the top rung of
// the precedence chain ("operator wins"). A buggy
// implementation that read the env unconditionally
// would be caught here.
func TestConfigApplyDefaultsExplicitWinsOverEnv(t *testing.T) {
	t.Setenv(envTransportListen, "10.0.0.1:4097")

	const explicit = "192.0.2.1:7777"
	cfg := Config{Enabled: true, Listen: explicit}
	resolved := applyDefaults(cfg)
	if resolved.Listen != explicit {
		t.Errorf("applyDefaults overrode explicit Listen: got %q, want %q (explicit must win over env)",
			resolved.Listen, explicit)
	}
}

// TestConfigApplyDefaultsNoEnvNoDefault: a Listen value
// that is already set is preserved verbatim, regardless
// of env or default. This is the "explicit beats everything"
// test for the case where the operator set the value
// explicitly.
func TestConfigApplyDefaultsPreservesExplicit(t *testing.T) {
	t.Setenv(envTransportListen, "") // no env

	const explicit = "0.0.0.0:4097"
	cfg := Config{Enabled: true, Listen: explicit}
	resolved := applyDefaults(cfg)
	if resolved.Listen != explicit {
		t.Errorf("applyDefaults changed explicit Listen: got %q, want %q", resolved.Listen, explicit)
	}
}

// TestConfigApplyDefaultsDisabledLeavesListenAlone: when
// Enabled is false, applyDefaults still resolves Listen
// (the function is "applies defaults unconditionally"
// — the Enabled flag is Validate's concern, not the
// default-resolution step's). The test pins the observed
// behaviour so a future refactor that makes applyDefaults
// skip resolution for disabled configs is intentional, not
// accidental.
func TestConfigApplyDefaultsDisabledLeavesListenAlone(t *testing.T) {
	t.Setenv(envTransportListen, "")

	cfg := Config{} // zero value: disabled, no Listen
	resolved := applyDefaults(cfg)
	// applyDefaults unconditionally fills the default; the
	// Enabled=false gate lives in Validate, not here. The
	// test asserts the observed behaviour: Listen is filled
	// even on a disabled config. The disabled path then
	// never reads Listen (Run early-returns before any
	// listen construction), so filling it is harmless.
	if resolved.Listen != defaultListenAddr {
		t.Errorf("applyDefaults: Listen = %q on disabled cfg, want %q (default applies unconditionally)",
			resolved.Listen, defaultListenAddr)
	}
}

// TestConfigValidateDisabledAcceptsZeroValue: a zero-value
// Config validates clean. This is the runtime half of
// the D21 promise: a caller who constructs a
// transport.New(zero-value-Config) gets back a usable
// (but disabled) Transport with no validation error.
func TestConfigValidateDisabledAcceptsZeroValue(t *testing.T) {
	var cfg Config // zero value
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate on zero-value Config returned %v; D21 promise says disabled is always valid", err)
	}
}

// TestConfigValidateEnabledRequiresIdentityPath: Enabled=true
// with empty IdentityPath is a validation error.
func TestConfigValidateEnabledRequiresIdentityPath(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   "", // missing
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on Enabled=true with empty IdentityPath returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "IdentityPath") {
		t.Errorf("error %q does not mention IdentityPath", err.Error())
	}
}

// TestConfigValidateEnabledRequiresKnownNodesPath: Enabled=true
// with empty KnownNodesPath is a validation error.
func TestConfigValidateEnabledRequiresKnownNodesPath(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: "", // missing
		Listen:         "127.0.0.1:0",
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on Enabled=true with empty KnownNodesPath returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "KnownNodesPath") {
		t.Errorf("error %q does not mention KnownNodesPath", err.Error())
	}
}

// TestConfigValidateEnabledRequiresListen: Enabled=true
// with empty Listen is a validation error. (applyDefaults
// fills the default in New; this test exercises the raw
// Validate call, which is the case where a caller skipped
// applyDefaults.)
func TestConfigValidateEnabledRequiresListen(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "", // missing
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on Enabled=true with empty Listen returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "Listen") {
		t.Errorf("error %q does not mention Listen", err.Error())
	}
}

// TestConfigValidateEnabledRequiresPeerHost: Enabled=true
// with a PeerConfig whose Host is empty is a validation
// error.
func TestConfigValidateEnabledRequiresPeerHost(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		Peers: []PeerConfig{
			{Host: ""}, // missing
		},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on Enabled=true with empty Peers[0].Host returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "Peers[0]") {
		t.Errorf("error %q does not name the offending Peers index", err.Error())
	}
}

// TestConfigValidateEnabledAcceptsEmptyPeers: Enabled=true
// with no Peers at all is valid. The transport can run
// with zero configured peers (it just does not dial out).
// The bootstrap might add peers later via the v0.x live-
// reconfig flow (DECISION D25 forbids it for v0.1.0; but
// the validation step itself does not require non-empty
// Peers).
func TestConfigValidateEnabledAcceptsEmptyPeers(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		Peers:          nil, // explicitly empty
		// Decision S2 of Flow 004: the secret is mandatory at Enabled=true
		// even with no peers, so the fixture needs a compliant value. The
		// test's purpose (empty Peers is a valid shape) is unchanged.
		PairingSecret: testPairingSecret,
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate on Enabled=true with empty Peers returned %v; empty is valid", err)
	}
}

// TestConfigValidateEnabledRejectsIdentityDir: an IdentityPath
// that points at an existing directory is rejected. This
// rule was preserved from Q1's validate; K1 keeps it.
func TestConfigValidateEnabledRejectsIdentityDir(t *testing.T) {
	dir := t.TempDir()
	// Use dir itself as the IdentityPath — it exists and
	// is a directory. Validate should reject this.
	cfg := Config{
		Enabled:        true,
		IdentityPath:   dir, // a directory
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on IdentityPath=directory returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "directory") {
		t.Errorf("error %q does not explain the directory problem", err.Error())
	}
}

// TestValidateRejectsMissingKnownNodesDir: a KnownNodesPath whose
// parent directory does not exist is a validation error. This is
// the mirror of the IdentityPath parent-dir check (Flow 004, task
// H11): without it a missing known-nodes dir would surface only on
// the first Pin at runtime, failing every handshake with an opaque
// error.
func TestValidateRejectsMissingKnownNodesDir(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "nonexistent-subdir", "known-nodes"), // parent dir does not exist
		Listen:         "127.0.0.1:0",
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on KnownNodesPath with missing parent dir returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "KnownNodesPath") {
		t.Errorf("error %q does not mention KnownNodesPath", err.Error())
	}
}

// TestValidateRejectsKnownNodesPathIsDir: a KnownNodesPath that
// points directly at an existing directory is rejected. This is
// the mirror of TestConfigValidateEnabledRejectsIdentityDir (Flow
// 004, task H11): a directory where a file is expected would fail
// later with a confusing error.
func TestValidateRejectsKnownNodesPathIsDir(t *testing.T) {
	identityDir := t.TempDir()
	knownNodesDir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(identityDir, "node.key"),
		KnownNodesPath: knownNodesDir, // a directory
		Listen:         "127.0.0.1:0",
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on KnownNodesPath=directory returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("error %q does not explain the directory problem", err.Error())
	}
}

// TestConfigValidateEnabledAcceptsCompleteConfig: a
// well-formed Enabled=true Config validates clean. This
// is the "happy path" gate for the K1 validation story;
// every other test in this file exercises a specific
// failure mode, and this one asserts the all-fields-
// populated shape is accepted.
func TestConfigValidateEnabledAcceptsCompleteConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		Peers: []PeerConfig{
			{Host: "10.0.0.1:4097", Fingerprint: "sha256:abc"},
			{Host: "10.0.0.2:4097", Fingerprint: ""}, // empty fingerprint = TOFU, valid
		},
		// PairingSecret (Decision S2 of Flow 004): required unconditionally
		// at Enabled=true and must be a hex string decoding to at least 32
		// bytes — this "complete config" fixture needs a compliant value
		// too, or Validate correctly rejects it as incomplete. The package
		// constant testPairingSecret (quic_test.go) is the shared valid
		// value for this package's tests.
		PairingSecret: testPairingSecret,
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate on a complete Enabled=true Config returned %v; expected nil", err)
	}
}

// TestNewAppliesDefaultsBeforeValidate: New(cfg) resolves
// defaults (env > built-in) BEFORE running Validate, so a
// caller who supplies a Config with empty Listen gets a
// successful New with the default Listen value baked in.
//
// The order matters: validating the un-defaulted config
// would produce a spurious "Listen is required" error on
// a config that would have been valid after env-var
// resolution. This test pins the order.
func TestNewAppliesDefaultsBeforeValidate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(envTransportListen, "")

	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		// Listen intentionally left empty — applyDefaults should
		// fill it with the default before Validate runs.
		PairingSecret: testPairingSecret, // compliant secret (Decision S2) so Validate passes on everything but Listen
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New with empty Listen and no env: %v (defaults should have filled it)", err)
	}
	if tr.listen != defaultListenAddr {
		t.Errorf("Transport.listen = %q, want %q (default applied)", tr.listen, defaultListenAddr)
	}
}

// TestNewEnvVarWinsOverDefault: ARXSENTINEL_TRANSPORT_LISTEN
// overrides the built-in default. The end-to-end form of
// TestConfigApplyDefaultsListenEnvOverride: the resolved
// value lands on the Transport's listen field.
func TestNewEnvVarWinsOverDefault(t *testing.T) {
	dir := t.TempDir()
	const want = "192.0.2.5:9999"
	t.Setenv(envTransportListen, want)

	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		// Listen left empty — env should win.
		PairingSecret: testPairingSecret, // compliant secret (Decision S2) so New succeeds
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New with env var: %v", err)
	}
	if tr.listen != want {
		t.Errorf("Transport.listen = %q, want %q (env var applied)", tr.listen, want)
	}
}

// TestNewDisabledZeroValueSucceeds: a zero-value Config
// (Enabled=false, no paths) goes through New successfully.
// The K2 regression test (TestRunDisabledReturnsImmediately)
// is the runtime half of the D21 promise; this is the
// construction half: a disabled Config is a valid input
// to New.
func TestNewDisabledZeroValueSucceeds(t *testing.T) {
	var cfg Config // zero value: Enabled=false, all paths empty

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New on zero-value Config returned %v; D21 promise says disabled is always valid", err)
	}
	if tr == nil {
		t.Fatal("New on zero-value Config returned nil Transport")
	}
	if tr.enabled {
		t.Error("Transport.enabled = true on zero-value Config; D21 promise says it must be false")
	}
}

// TestValidateRejectsRateLimitZeroWindow: Enabled=true with
// MaxAttemptsPerWindow > 0 but a zero Window is a validation
// error. This is the silent no-op guard (Decision H9 of Flow
// 004): a zero Window makes the fixed window expire on every
// call, so both rate-limiting tiers do nothing despite the
// config looking enabled.
func TestValidateRejectsRateLimitZeroWindow(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		// Decision S2 of Flow 004: PairingSecret is checked BEFORE
		// RateLimit, so without a compliant value Validate would fail on
		// the secret and this test would assert the wrong error. The
		// fixture keeps the rate-limit misconfiguration as the only
		// failure.
		PairingSecret: testPairingSecret,
		RateLimit: RateLimitConfig{
			MaxAttemptsPerWindow: 5,
			Window:               0, // missing — the misconfiguration under test
			CooldownDuration:     time.Minute,
		},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on Enabled=true with MaxAttemptsPerWindow>0 and zero Window returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "Window") {
		t.Errorf("error %q does not mention Window", err.Error())
	}
}

// TestValidateRejectsRateLimitZeroCooldown: Enabled=true with
// MaxAttemptsPerWindow > 0 but a zero CooldownDuration is a
// validation error. A zero CooldownDuration makes the Tier 2
// penalty lapse instantly, so the cooldown tier does nothing
// (Decision H9 of Flow 004).
func TestValidateRejectsRateLimitZeroCooldown(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		PairingSecret:  testPairingSecret, // compliant so the asserted error is the rate-limit one (see the Window test above)
		RateLimit: RateLimitConfig{
			MaxAttemptsPerWindow: 5,
			Window:               time.Minute,
			CooldownDuration:     0, // missing — the misconfiguration under test
		},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on Enabled=true with MaxAttemptsPerWindow>0 and zero CooldownDuration returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "CooldownDuration") {
		t.Errorf("error %q does not mention CooldownDuration", err.Error())
	}
}

// TestValidateRejectsRateLimitNegativeMax: a negative
// MaxAttemptsPerWindow is a validation error regardless of the
// other RateLimit fields (Decision H9 of Flow 004).
func TestValidateRejectsRateLimitNegativeMax(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		PairingSecret:  testPairingSecret, // compliant so the asserted error is the rate-limit one (see the Window test above)
		RateLimit: RateLimitConfig{
			MaxAttemptsPerWindow: -1, // invalid — must be >= 0
			Window:               time.Minute,
			CooldownDuration:     time.Minute,
		},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on Enabled=true with negative MaxAttemptsPerWindow returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "MaxAttemptsPerWindow") {
		t.Errorf("error %q does not mention MaxAttemptsPerWindow", err.Error())
	}
}

// TestValidateAcceptsDisabledRateLimit: a zero-value RateLimit
// (MaxAttemptsPerWindow == 0) is valid — rate limiting is off
// by default and the zero Window/CooldownDuration are not
// checked in that state (Decision H9 of Flow 004).
func TestValidateAcceptsDisabledRateLimit(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		PairingSecret:  testPairingSecret, // compliant so the test asserts rate limiting, not the secret gate
		RateLimit:      RateLimitConfig{}, // zero value — disabled
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate on Enabled=true with zero-value RateLimit returned %v; disabled rate limiting is valid", err)
	}
}

// TestValidateRejectsShortPairingSecret verifies the minimum-entropy gate of
// Decision S2 (Flow 004, task P7).
//
// Before S2 Validate checked non-empty only, so a short value passed and the
// frame encoder hashed it anyway — the anti-echo protection was weaker than the
// documented minimum. The error must name PairingSecret, otherwise a consumer
// that parses errors cannot tell which field failed.
func TestValidateRejectsShortPairingSecret(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		PairingSecret:  "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbe", // 62 hex chars = 31 bytes: valid hex, below the minimum
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on a short PairingSecret returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "PairingSecret") {
		t.Errorf("error %q does not name PairingSecret", err.Error())
	}
	if !strings.Contains(err.Error(), "32") {
		t.Errorf("error %q does not state the 32-byte minimum", err.Error())
	}
}

// TestValidateRejectsNonHexPairingSecret verifies the format gate of Decision S2
// (Flow 004, task P7).
//
// Before S2 any non-empty string passed Validate, and hex.DecodeString inside the
// HelloFrame encoder failed later with an opaque error — the operator got the
// failure mid-handshake instead of at config load.
//
// Uppercase hex is NOT rejected, and that is deliberate: hex.DecodeString accepts
// uppercase, so a mesh where one operator typed uppercase still decodes to the
// same bytes as the lowercase form and the tags still match. Enforcing lowercase
// would reject a value that works, so Validate only enforces "decodable hex" and
// the minimum length. The sub-case below pins that observed behaviour so a future
// change is intentional.
func TestValidateRejectsNonHexPairingSecret(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.PairingSecret = "zz0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" // not hex
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on a non-hex PairingSecret returned nil; expected error")
	}
	if !strings.Contains(err.Error(), "PairingSecret") {
		t.Errorf("error %q does not name PairingSecret", err.Error())
	}

	// Uppercase hex decodes to the same bytes as the lowercase form: the same mesh
	// secret is still the same secret, so it must stay valid.
	upper := validConfig(t, dir)
	upper.PairingSecret = strings.ToUpper(testPairingSecret)
	if err := upper.Validate(); err != nil {
		t.Errorf("Validate on an uppercase hex PairingSecret returned %v; uppercase hex decodes identically and must stay valid", err)
	}

	// hex.DecodeString returns a distinct error for an odd-length string
	// (ErrLength) than for an invalid byte (InvalidByteError) — both must
	// still surface as a PairingSecret validation error, not just the
	// invalid-byte case above.
	oddLength := validConfig(t, dir)
	oddLength.PairingSecret = "abc" // valid hex characters, odd length
	if err := oddLength.Validate(); err == nil {
		t.Fatal("Validate on an odd-length hex PairingSecret returned nil; expected error")
	} else if !strings.Contains(err.Error(), "PairingSecret") {
		t.Errorf("error %q does not name PairingSecret", err.Error())
	}
}

// TestValidateRejectsEmptyPairingSecretEvenWithoutPeers pins the unconditional
// gate of Decision S2 (Flow 004, task P7) — the core change of this task.
//
// Before S2 an empty secret passed Validate when Peers was empty, which is the
// common shape for a node that starts with no configured peers. The gate must not
// depend on Peers.
func TestValidateRejectsEmptyPairingSecretEvenWithoutPeers(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		PairingSecret:  "",  // the failure under test
		Peers:          nil, // no peers: the shape that previously passed
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate on an empty PairingSecret with empty Peers returned nil; S2 requires the secret regardless of Peers")
	}
	if !strings.Contains(err.Error(), "PairingSecret") {
		t.Errorf("error %q does not name PairingSecret", err.Error())
	}

	// Disabled config must still accept an empty secret: the gate is scoped to
	// Enabled=true, and TestConfigValidateDisabledAcceptsZeroValue pins that.
	disabled := Config{Enabled: false}
	if err := disabled.Validate(); err != nil {
		t.Errorf("Validate on a disabled Config with empty PairingSecret returned %v; disabled Config must stay valid", err)
	}
}

// TestGeneratePairingSecretFormat verifies that the helper output is accepted by
// Validate as-is, so a generated value can be stored in configuration without
// manual encoding (Decision S2, Flow 004, task P7).
func TestGeneratePairingSecretFormat(t *testing.T) {
	secret, err := GeneratePairingSecret()
	if err != nil {
		t.Fatalf("GeneratePairingSecret returned %v; expected nil", err)
	}
	if len(secret) != 64 {
		t.Errorf("GeneratePairingSecret length = %d, want 64 hex characters", len(secret))
	}
	if strings.ToLower(secret) != secret {
		t.Errorf("GeneratePairingSecret = %q, want lowercase hex", secret)
	}
	decoded, err := hex.DecodeString(secret)
	if err != nil {
		t.Fatalf("GeneratePairingSecret = %q, want valid hex: %v", secret, err)
	}
	if len(decoded) != 32 {
		t.Errorf("GeneratePairingSecret decodes to %d bytes, want 32", len(decoded))
	}

	// The helper must be consistent with Validate, otherwise the recommended
	// value would be rejected by the very function that recommends it. Use the
	// package fixture helper here so Validate sees the paths in the shape it
	// requires: file paths under a directory, not directories themselves.
	cfg := validConfig(t, t.TempDir())
	cfg.PairingSecret = secret
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate on a generated secret returned %v; generated values must pass Validate", err)
	}
}

// TestGeneratePairingSecretUnique verifies that repeated calls produce different
// values. Without it, key rotation would be impossible to express in configuration
// (Decision S2, Flow 004, task P7).
func TestGeneratePairingSecretUnique(t *testing.T) {
	seen := make(map[string]struct{}, 6)
	for range 6 {
		secret, err := GeneratePairingSecret()
		if err != nil {
			t.Fatalf("GeneratePairingSecret returned %v; expected nil", err)
		}
		if _, ok := seen[secret]; ok {
			t.Errorf("GeneratePairingSecret repeated %q; each call must produce a distinct value", secret)
		}
		seen[secret] = struct{}{}
	}
}

// TestValidateStrictAllowlistRequiresFingerprints verifies that under
// StrictPeerAllowlist=true (Decision S9 of Flow 004) Validate rejects a
// Peers entry whose Fingerprint is empty — the whole point of the opt-in
// strict allowlist is that a TOFU/peer-without-pin is not admitted.
func TestValidateStrictAllowlistRequiresFingerprints(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.StrictPeerAllowlist = true
	cfg.Peers = []PeerConfig{{Host: "peerA:4433", Fingerprint: ""}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected an error for a Peers entry with no Fingerprint under StrictPeerAllowlist=true")
	}
}

// TestValidateStrictAllowlistAcceptsFullFingerprints verifies that a
// fully-populated Fingerprint still passes under StrictPeerAllowlist=true —
// the gate only requires non-empty, it does not validate the fingerprint
// format here (that is the caller's concern).
func TestValidateStrictAllowlistAcceptsFullFingerprints(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.StrictPeerAllowlist = true
	cfg.Peers = []PeerConfig{{Host: "peerA:4433", Fingerprint: "sha256:aaaa"}}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate returned %v; a full Fingerprint should pass under StrictPeerAllowlist=true", err)
	}
}

// TestStrictAllowlistDefaultFalse verifies the default is false (the lenient
// TOFU-on-first-contact behaviour Flow 006 shipped) and that an empty
// Fingerprint is still accepted when the flag is false — strict mode is
// opt-in, not the default.
func TestStrictAllowlistDefaultFalse(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	if cfg.StrictPeerAllowlist {
		t.Fatal("StrictPeerAllowlist must default to false")
	}
	cfg.Peers = []PeerConfig{{Host: "peerA:4433", Fingerprint: ""}}
	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate returned %v; an empty Fingerprint must still be accepted when StrictPeerAllowlist is false (default, TOFU)", err)
	}
}
