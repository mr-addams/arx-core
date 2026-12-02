// Package transport (quic_test.go): tests for the Q1 Transport
// constructor, Q2 QUIC/TLS config builders, Q2
// VerifyPeerCertificate TOFU logic, and Q3 Listen/Dial +
// signed-challenge handshake.
//
// The Q1 tests are:
//
//   - TestNewValidConfig             — happy path: temp dir, valid
//     paths → New returns *Transport
//     with a non-nil identity and
//     a non-nil known-nodes store.
//   - TestNewGeneratesIdentityOnFirstStart
//     — the D23 first-start path:
//     non-existent identity file in
//     a writable dir → New creates
//     the file, the loaded identity
//     has the same fingerprint as a
//     freshly-generated one would.
//   - TestNewLoadsExistingIdentity   — round-trip: pre-write an
//     identity, New loads it, the
//     loaded fingerprint matches
//     what Generate produced.
//   - TestNewUnwritableIdentityPathErrors
//     — failure path: identity path
//     under a read-only dir → New
//     returns a non-nil error.
//
// The Q2 tests are:
//
//   - TestBuildQUICConfig                 — *quic.Config sanity
//     checks (MaxIdleTimeout set,
//     Allow0RTT=false).
//   - TestBuildTLSConfig                  — *tls.Config sanity
//     checks (TLS 1.3 only,
//     InsecureSkipVerify=true,
//     cert present).
//   - TestVerifyPeerCertificateAcceptsValidEd25519Cert
//     — Flow 006 Decision 1
//     removed all TOFU trust logic
//     from verifyPeerCertificateImpl
//     (now structural validation
//     ONLY — Ed25519 key type
//     check). The old "first
//     contact" vs "matching peer"
//     distinction is gone because
//     this function no longer
//     distinguishes them.
//   - TestVerifyPeerCertificateDefensiveGuards
//     — failure-shape edge cases:
//     empty/garbage/non-Ed25519
//     certs return errors, not
//     panics.
//
// All tests run on a per-test temp directory (t.TempDir) so
// they are hermetic, parallel-safe with each other, and leave no
// on-disk artefacts behind. The "unwritable" test uses
// os.Chmod(0o500) on a fresh dir; this is best-effort across
// platforms (root bypasses 0o500 on Linux, but in a normal user
// CI environment it works as expected) — see the test body for
// the skip condition.
//
// Q1 deliberately does NOT test the listener field (it is nil
// until Q3's Listen) or the peer roster (R1 introduces the
// runtime Peer struct). Those belong to their respective tasks.
//
// Q2 tests drive buildQUICConfig / buildTLSConfig and the
// underlying verifyPeerCertificateImpl directly. We do not
// stand up a real QUIC connection (that is Q3 / Q4); instead
// we call the verification primitives with a hand-built
// self-signed cert (the same code path Q3 will exercise
// end-to-end). This keeps the security-critical TOFU logic
// covered without an integration test, and matches the
// D31 "security-critical tests" instruction in
// .claude/CLAUDE.md.
//
// The Q3 tests are:
//
//   - TestListenDialLoopbackHandshake
//     — full in-process QUIC
//     loopback: server Transport
//     (Listen on 127.0.0.1:0),
//     client Transport (Dial to
//     server address). Both
//     sides run the signed
//     challenge, both see the
//     other's fingerprint, the
//     connections are usable.
//   - TestDialSignedChallengeRejectsForgedKey
//     — security-critical
//     D31 path: server Transport
//     has a different identity
//     than the cert it presents,
//     so the signed challenge
//     fails and Dial errors.
//   - TestListenEmptyAddrErrors
//     — Q3 guard: Listen on a
//     Transport whose Listen
//     field is "" returns a
//     non-nil error rather than
//     silently binding port 0.
//   - TestDialEmptyPeerHostErrors
//     — Q3 guard: Dial with a
//     zero-value PeerConfig
//     returns a non-nil error
//     rather than panicking on
//     net.ResolveUDPAddr.
//   - TestV1ALPNClientRejectedAtTLS
//     — Flow 004 Task P3: a client
//     offering the pre-P3 ALPN token
//     "arx-core/1" is rejected at the
//     TLS layer, before any challenge
//     stream exists (Task P3,
//     Decision S1).
//
// Q3 tests stand up a real QUIC connection (Listen +
// Dial) in-process on 127.0.0.1:0. The OS picks an
// ephemeral port; the resolved address is read from
// the listener and used as the dial target. D31
// requires "in-process QUIC loopback where possible";
// quic-go supports this on Linux, macOS, and Windows
// without root.
//
// The Q4 tests are:
//
//   - TestDialTOFUMismatchEndToEnd
//     — D24 §2 end-to-end
//     integration: client
//     pre-pins the server's
//     HONEST fingerprint,
//     server rotates its
//     identity and presents
//     a DIFFERENT
//     fingerprint. The
//     full Dial path is
//     exercised: TLS
//     VerifyPeerCertificate
//     detects the mismatch,
//     emits an ERROR log
//     with both
//     fingerprints, the
//     known-nodes pin is
//     NOT overwritten, the
//     returned conn is nil.
//   - TestDialForgedKeyEndToEnd
//     — D23 §4 end-to-end
//     integration: server
//     presents an honest
//     cert (TLS passes) but
//     signs the signed
//     challenge with a
//     different priv key.
//     The client's
//     runChallengeOutbound
//     rejects the forged
//     signature via
//     VerifyChallenge, the
//     conn is closed, the
//     server emits an ERROR
//     log. Exercises
//     production code paths
//     (Dial → quic.DialAddr
//     → runMutualChallenge
//     → runChallengeInbound)
//     through a real
//     Listen + Dial loop,
//     not just the
//     VerifyChallenge
//     primitive.
//
// Q4 tests use the same in-process QUIC loopback as Q3
// (127.0.0.1:0, t.TempDir, t.Cleanup). They add two
// test-injection points on Transport that the production
// code path uses by default: a capture Logger (via
// WithLogger) for asserting the D24 §2 / D23 §4 operator
// alert contract, and a challengeSigner override (via
// newTestTransportWithChallengeSigner) for forcing the
// "honest cert + wrong priv key" attacker scenario. Both
// injection points are documented as test-only in quic.go
// and are NOT production knobs.
package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	pb "github.com/mr-addams/arx-core/pkg/transport/proto"
)

// testPairingSecret is the package-wide test pairing secret. Decision S2
// of Flow 004 requires Config.PairingSecret to be a hex string decoding
// to at least 32 bytes, so the test value has to look like what
// GeneratePairingSecret produces — the previous prose-shaped literal was
// rejected by Validate once the hex/32-byte rule landed. Hoisted to
// package level because validConfig is shared by every test in this
// package (handshake, security-callback, rate-limit tests all build a
// Transport through it), so one value here is one value everywhere.
const testPairingSecret = "9fd2e4db0e84ba86e26140bb776bbf9f1be9a87c218c457421c60e7b170f0e02"

// validConfig returns a Config pointing at paths under dir that
// satisfy all Q1 validation rules.
//
// Why a helper instead of inline literals: the four tests share
// the same shape (IdentityPath, KnownNodesPath in a temp dir)
// and inlining four times invites a copy-paste bug where one
// test forgets a field. The helper makes the "what counts as
// valid" definition live in exactly one place.
func validConfig(t *testing.T, dir string) Config {
	t.Helper()
	return Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		Listen:         "127.0.0.1:0", // 0 = "let the OS pick", used by Q3 loopback tests
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		// PairingSecret is required whenever Enabled=true, regardless of
		// Peers (Decision S2 of Flow 004).
		// Tests set an empty Peers, but validConfig sets this for the
		// mutual-challenge end-to-end tests to work (their Dial call
		// invokes runMutualChallenge which needs a pairing secret to
		// gate first contact). Flow 006 Decision 2 requires it to be
		// identical mesh-wide; this test value is arbitrary but fixed.
		PairingSecret: testPairingSecret,
		// Peers intentionally left nil — R1 owns the conversion
		// to runtime Peer; Q1 only stores the slice.
	}
}

// TestNewValidConfig is the happy-path test for New.
//
// Expectations:
//
//   - err is nil.
//   - returned *Transport is non-nil.
//   - Identity() returns a non-nil *Identity with a fingerprint
//     starting with the "sha256:" prefix (D23 §3 format).
//   - KnownNodes() returns a non-nil *KnownNodes (the constructor
//     never returns nil even on a fresh dir — T1 contract).
//
// We deliberately do NOT assert "fingerprint has length N" —
// that would couple the test to the SHA-256 hex length, which
// is a property of crypto/sha256, not the transport. The
// "sha256:" prefix is the operator-visible contract (D23 + the
// brief) and is what an operator greps for in logs.
func TestNewValidConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(validConfig) returned error: %v", err)
	}
	if tr == nil {
		t.Fatal("New(validConfig) returned nil *Transport")
	}
	t.Cleanup(func() {
		// No Close in Q1 (Q3 owns the lifecycle), but a
		// non-nil guard is harmless and protects future
		// refactors that add a Close.
		_ = tr
	})

	if tr.Identity() == nil {
		t.Error("New returned Transport with nil Identity")
	} else {
		fp := tr.Identity().Fingerprint()
		if !strings.HasPrefix(fp, "sha256:") {
			t.Errorf("Identity.Fingerprint() = %q, want sha256: prefix", fp)
		}
	}

	if tr.KnownNodes() == nil {
		t.Error("New returned Transport with nil KnownNodes")
	}
}

// TestNewDoesNotAliasCallerPeers is the HP-C2 test.
//
// Setup: a valid config with a non-empty Peers slice.
// Action: New(cfg), then mutate the caller's slice in place
// (cfg.Peers[0]) — the same backing array the caller still holds.
// Expect: tr.Peers()[0] is still the original value, not the
// mutated one.
//
// This proves New clones the input slice (slices.Clone in the
// Transport literal) rather than aliasing the caller's slice.
// Without the clone, a caller that mutates cfg.Peers after
// construction would corrupt the transport's internal roster —
// the same aliasing bug HP-C1 guards against on the way out
// (Peers returns a snapshot), now guarded on the way in.
func TestNewDoesNotAliasCallerPeers(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.Peers = []PeerConfig{{Host: "a"}, {Host: "b"}}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(validConfig with peers) returned error: %v", err)
	}

	// Mutate the caller's slice in place. If New had aliased
	// cfg.Peers into t.peers, this would be visible through
	// tr.Peers(); the clone must protect against that.
	cfg.Peers[0] = PeerConfig{Host: "mutated"}

	got := tr.Peers()
	if len(got) != 2 {
		t.Fatalf("tr.Peers() len = %d, want 2", len(got))
	}
	if got[0].Host != "a" {
		t.Errorf("tr.Peers()[0].Host = %q, want %q (New must clone, not alias, cfg.Peers)", got[0].Host, "a")
	}
	if got[1].Host != "b" {
		t.Errorf("tr.Peers()[1].Host = %q, want %q", got[1].Host, "b")
	}
}

// TestNewGeneratesIdentityOnFirstStart is the D23 "generate on
// first start" test.
//
// Setup: a temp dir that does NOT contain node.key.
// Action: New(cfg).
// Expect:
//
//   - err is nil.
//   - The on-disk node.key exists after New (Generate + Save).
//   - The loaded identity's fingerprint is non-empty and starts
//     with "sha256:" (sanity: generation actually happened, not
//     e.g. silent zero-key).
//   - The fingerprint of the loaded identity equals the
//     fingerprint of a freshly-generated identity that was
//     passed through Save + Load — this catches a class of bugs
//     where Save writes bytes that Load does not parse back to
//     the same key (e.g. endianness, padding).
//
// We do not pre-compare against a hard-coded fingerprint: the
// key is freshly random per call, so the fingerprint is too.
// The "round-trip via Save/Load" comparison is what proves
// generation worked correctly.
func TestNewGeneratesIdentityOnFirstStart(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)

	// Sanity: the identity file must not exist before New.
	if _, err := os.Stat(cfg.IdentityPath); !os.IsNotExist(err) {
		t.Fatalf("pre-condition: identity file should not exist, stat err = %v", err)
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New returned error on first start: %v", err)
	}

	// Generation side-effect: file must now exist on disk.
	if _, err := os.Stat(cfg.IdentityPath); err != nil {
		t.Fatalf("after New, identity file stat: %v", err)
	}

	// Identity is non-nil and has a well-formed fingerprint.
	id := tr.Identity()
	if id == nil {
		t.Fatal("Transport.Identity() returned nil after first-start New")
	}
	fp := id.Fingerprint()
	if !strings.HasPrefix(fp, "sha256:") {
		t.Errorf("first-start fingerprint = %q, want sha256: prefix", fp)
	}

	// Round-trip: generate a fresh identity, save it to a
	// DIFFERENT path, load it back, and confirm the public key
	// matches. This proves that what New wrote to disk is what
	// Load can read back — the contract identity.go promises.
	roundTripPath := filepath.Join(dir, "node.key.roundtrip")
	roundTripID, err := Generate()
	if err != nil {
		t.Fatalf("Generate for round-trip: %v", err)
	}
	if err := roundTripID.Save(roundTripPath); err != nil {
		t.Fatalf("Save round-trip identity: %v", err)
	}
	loaded, err := Load(roundTripPath)
	if err != nil {
		t.Fatalf("Load round-trip identity: %v", err)
	}
	if !bytesEqualPubKeys(loaded.PublicKey(), roundTripID.PublicKey()) {
		t.Errorf("Save/Load round-trip changed the public key: got %x, want %x",
			loaded.PublicKey(), roundTripID.PublicKey())
	}
}

// TestNewLoadsExistingIdentity proves the "load existing" path
// does not silently regenerate.
//
// Setup: pre-write an identity to node.key via Generate + Save.
// Action: New(cfg) — the file exists.
// Expect:
//
//   - err is nil.
//   - The on-disk node.key is byte-identical to what we wrote
//     (Load did not rewrite it).
//   - The loaded identity's fingerprint equals the fingerprint
//     of the identity we wrote — proves New took the "load"
//     branch, not the "generate" branch.
//
// The byte-identical check is what catches a class of bugs
// where New's "exists → load" branch inadvertently regenerates
// and overwrites (e.g. a copy-paste between the two code
// paths in loadOrGenerateIdentity). The fingerprint check
// alone would not catch that: regenerate-then-rewrite would
// still produce a valid fingerprint, just a different one
// from what was there before.
func TestNewLoadsExistingIdentity(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)

	// Pre-write a known identity.
	preWritten, err := Generate()
	if err != nil {
		t.Fatalf("pre-write Generate: %v", err)
	}
	if err := preWritten.Save(cfg.IdentityPath); err != nil {
		t.Fatalf("pre-write Save: %v", err)
	}
	wantFingerprint := preWritten.Fingerprint()
	preWriteBytes, err := os.ReadFile(cfg.IdentityPath)
	if err != nil {
		t.Fatalf("pre-write ReadFile: %v", err)
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New on existing identity returned error: %v", err)
	}

	// Identity loaded matches the one we wrote.
	if got := tr.Identity().Fingerprint(); got != wantFingerprint {
		t.Errorf("loaded fingerprint = %q, want %q (New may have regenerated)",
			got, wantFingerprint)
	}

	// On-disk bytes unchanged: Load is read-only on the
	// existing-file path.
	postWriteBytes, err := os.ReadFile(cfg.IdentityPath)
	if err != nil {
		t.Fatalf("post-New ReadFile: %v", err)
	}
	if !bytesEqual(preWriteBytes, postWriteBytes) {
		t.Error("New modified the on-disk identity file on the load-existing path")
	}
}

// TestNewUnwritableIdentityPathErrors is the failure-path test.
//
// Setup: create a fresh sub-dir, chmod it 0o500 (read+execute,
// no write). Place IdentityPath inside it.
// Action: New(cfg) — Generate-then-Save will fail because the
// file cannot be created.
// Expect:
//
//   - err is non-nil.
//   - The error message references the identity file path so
//     the operator can diagnose ("save new identity: open …").
//
// The skip condition is documented inline: a process running
// as root bypasses 0o500 on Linux, so the test would falsely
// pass (New would succeed because root can write to a 0o500
// dir). On a normal user CI environment this test runs. On a
// root CI environment it skips with a clear message rather
// than silently passing.
//
// We do NOT test "non-existent parent dir" here — Config.validate
// already rejects that case before any I/O. Adding a duplicate
// test for it would only verify that the validate path is
// called, not that New handles an unwritable-file scenario.
func TestNewUnwritableIdentityPathErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits; Windows ACL semantics differ")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0o500 on Linux; cannot test unwritable-dir failure reliably")
	}

	parent := t.TempDir()
	roDir := filepath.Join(parent, "ro")
	if err := os.Mkdir(roDir, 0o500); err != nil {
		t.Fatalf("mkdir read-only dir: %v", err)
	}
	// Best-effort cleanup: t.TempDir cleans up `parent`, but a
	// 0o500 dir may resist removal on some filesystems. The
	// chmod in the cleanup restores write permission so the
	// remove succeeds.
	t.Cleanup(func() {
		_ = os.Chmod(roDir, 0o700)
	})

	cfg := validConfig(t, roDir)

	_, err := New(cfg)
	if err == nil {
		t.Fatal("New on unwritable identity dir returned nil error; want failure")
	}
	// The exact error message depends on the OS ("permission
	// denied" vs "read-only file system") so we do a soft
	// check: the error chain should mention "identity" or the
	// file path, giving the operator a starting point. The
	// exact string would couple the test to the wrap message.
	if !strings.Contains(err.Error(), "identity") {
		t.Errorf("error %q should mention 'identity' for operator diagnostics", err.Error())
	}
}

// TestNewFailsOnMalformedKnownNodesAndLeavesFileUntouched verifies the H1
// contract: New() must fail fast when the known-nodes file is malformed, and
// must NOT rewrite the file — a failed construction leaves the operator's
// broken file intact so it can be inspected or restored from backup.
//
// Setup: a temp dir with a known-nodes file containing a line that has no
// '|' separator — load() rejects it as "malformed line ... got 1".
// Action: New(cfg) with KnownNodesPath pointing at that file.
// Expect:
//
//   - err is non-nil (New surfaces the parse error via Load()).
//   - The on-disk file is byte-identical to what we wrote (New did not
//     rewrite or truncate the broken file).
func TestNewFailsOnMalformedKnownNodesAndLeavesFileUntouched(t *testing.T) {
	dir := t.TempDir()
	malformedPath := filepath.Join(dir, "known-nodes")

	// A line with no '|' separator: load() rejects it as a malformed line
	// (expected 2 or 4 '|'-separated fields, got 1).
	const malformed = "this-line-has-no-separator\n"
	if err := os.WriteFile(malformedPath, []byte(malformed), 0o600); err != nil {
		t.Fatalf("write malformed known-nodes: %v", err)
	}

	cfg := validConfig(t, dir)

	_, err := New(cfg)
	if err == nil {
		t.Fatal("New on malformed known-nodes returned nil error; want failure")
	}

	// The file must be untouched: New's failed Load() mutates only the
	// in-memory map (and even then it returns before the swap on error),
	// never the on-disk bytes.
	postBytes, err := os.ReadFile(malformedPath)
	if err != nil {
		t.Fatalf("read known-nodes after failed New: %v", err)
	}
	if !bytesEqual([]byte(malformed), postBytes) {
		t.Error("New modified the malformed known-nodes file on the failure path")
	}
}

// TestNewSucceedsWithMissingKnownNodes verifies the first-start contract:
// a KnownNodesPath that points at a non-existent file is the common path
// (empty trust store), and New must succeed — the malformed-file fast-fail
// from H1 must not turn a missing file into an error.
//
// Setup: a temp dir with NO known-nodes file.
// Action: New(cfg).
// Expect:
//
//   - err is nil.
//   - The returned *Transport is non-nil with a non-nil known-nodes store.
func TestNewSucceedsWithMissingKnownNodes(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)

	// Sanity: the known-nodes file must not exist before New.
	if _, err := os.Stat(cfg.KnownNodesPath); !os.IsNotExist(err) {
		t.Fatalf("pre-condition: known-nodes file should not exist, stat err = %v", err)
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New on missing known-nodes returned error: %v", err)
	}
	if tr == nil {
		t.Fatal("New on missing known-nodes returned nil *Transport")
	}
	if tr.KnownNodes() == nil {
		t.Error("New returned Transport with nil KnownNodes")
	}
}

// bytesEqual is a tiny helper to keep the test body readable.
// We could use bytes.Equal from the standard library, but that
// would require an additional import for a single use; a local
// helper is clearer at the call site.
func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// bytesEqualPubKeys compares two ed25519.PublicKey values.
// ed25519.PublicKey is just []byte, so bytesEqual works, but
// spelling it out at the call site documents intent ("is the
// key material the same") better than passing two []byte
// arguments.
func bytesEqualPubKeys(a, b ed25519.PublicKey) bool {
	return bytesEqual(a, b)
}

// ========================== Q2 — buildQUICConfig / buildTLSConfig tests ==========================
//
// The Q2 tests verify the two builder methods on *Transport
// (buildQUICConfig, buildTLSConfig) and the TOFU verification
// core (verifyPeerCertificateImpl) that the TLS callback wraps.
//
// Strategy: drive the builders + verification primitives
// directly. We do not stand up a real QUIC connection — that
// is Q3 / Q4 territory. Driving the primitives directly keeps
// the security-critical TOFU logic in a tight, deterministic
// unit test that runs in milliseconds and does not require
// UDP port allocation.

// TestBuildQUICConfig is a sensibility test for buildQUICConfig.
//
// Asserts:
//
//   - The returned *quic.Config is non-nil.
//   - MaxIdleTimeout is set to a non-zero value (we set 30s;
//     the test checks "non-zero" rather than the exact 30s so
//     a future tuning of the constant is a one-line change).
//   - Allow0RTT is false (D24: 0-RTT is unsafe for TOFU; this
//     is the security-critical default).
//   - KeepAlivePeriod is set to a non-zero value (lib default
//     is 0, i.e. disabled; we want it on, so the assertion
//     catches a regression that turns it off).
//
// We do NOT assert on the exact MaxIdleTimeout / KeepAlivePeriod
// values: those are tuning constants, and the test should
// survive a future reviewer's decision to bump them. The
// "non-zero" check is what proves the field was set at all.
func TestBuildQUICConfig(t *testing.T) {
	dir := t.TempDir()
	tr, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	cfg := tr.buildQUICConfig()
	if cfg == nil {
		t.Fatal("buildQUICConfig returned nil *quic.Config")
	}

	if cfg.MaxIdleTimeout == 0 {
		t.Error("MaxIdleTimeout is zero; expected a non-zero default (lib would default to 30s if unset)")
	}

	if cfg.Allow0RTT {
		t.Error("Allow0RTT is true; D24 / D22 require 0-RTT off for TOFU safety")
	}

	if cfg.KeepAlivePeriod == 0 {
		t.Error("KeepAlivePeriod is zero; expected a non-zero keepalive (lib would disable keepalive if unset)")
	}
}

// TestBuildTLSConfig is a sensibility test for buildTLSConfig.
//
// Asserts:
//
//   - The returned *tls.Config is non-nil.
//   - MinVersion == MaxVersion == TLS 1.3 (D22: no downgrade
//     to TLS 1.2; both bounds are set to make a future
//     misconfiguration that widens the range impossible).
//   - InsecureSkipVerify is true (D22 / D24: required to
//     bypass stdlib chain verification; the real security
//     gate is VerifyPeerCertificate).
//   - Certificates is non-empty (a TLS config without a
//     cert cannot present one).
//   - VerifyPeerCertificate is non-nil (a TLS config without
//     a callback would fall back to stdlib chain verification
//     and reject the self-signed cert).
func TestBuildTLSConfig(t *testing.T) {
	dir := t.TempDir()
	tr, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tc := tr.buildTLSConfig("test-host")
	if tc == nil {
		t.Fatal("buildTLSConfig returned nil *tls.Config")
	}

	if tc.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %x, want TLS 1.3 (%x)", tc.MinVersion, tls.VersionTLS13)
	}
	if tc.MaxVersion != tls.VersionTLS13 {
		t.Errorf("MaxVersion = %x, want TLS 1.3 (%x)", tc.MaxVersion, tls.VersionTLS13)
	}

	if !tc.InsecureSkipVerify {
		t.Error("InsecureSkipVerify = false; D22 requires true to bypass stdlib chain verification")
	}

	if len(tc.Certificates) == 0 {
		t.Error("Certificates is empty; the transport must present a self-signed cert")
	}

	if tc.VerifyPeerCertificate == nil {
		t.Error("VerifyPeerCertificate is nil; the D24 TOFU check is the security gate and must be wired")
	}
}

// TestVerifyPeerCertificateFirstContact is the TOFU first-contact
// path of the verification callback.
//
// Setup: a fresh Transport with an empty known-nodes store.
// Action: invoke the callback with a peer cert derived from a
// freshly-generated peer identity. The expected host is
// "test-host".
// Expect:
//
//   - err is nil (first contact is the legitimate TOFU path,
//     not an error).
//   - The peer is now pinned in known-nodes (Check returns
//     pinned=true for the same fingerprint).
//
// The post-condition Check is the strong assertion: a buggy
// implementation that returns nil but does not pin would
// re-pin on every subsequent contact, and a buggy one that
// pins but returns an error would block the handshake.
// Either deviation must fail this test.
// TestVerifyPeerCertificateAcceptsValidEd25519Cert is the structural
// validation test for verifyPeerCertificateImpl.
//
// Flow 006 Decision 1 removed all TOFU trust logic from this function —
// it is now structural validation ONLY (parse cert, check Ed25519 key type).
// The old "first-contact" vs "matching-peer" distinction made sense when
// this function did the pinning itself (the old TLS-callback-era design);
// that logic moved to the post-TLS mutual challenge (runMutualChallenge),
// which now does the pairing-secret gate (Decision 2) before any pinning
// happens, and also does the early fingerprint cross-check (expectedFingerprint
// parameter) before Pin is called. Pinning happens in the post-challenge
// phase now, not in the TLS callback — this function cannot and does not pin.
// Since verifyPeerCertificateImpl no longer distinguishes "first contact"
// from "known peer" (it does the exact same structural check either way),
// the two old test cases (TestVerifyPeerCertificateFirstContact and
// TestVerifyPeerCertificateMatchingPeer) collapse into one: any valid
// Ed25519 cert should pass.
func TestVerifyPeerCertificateAcceptsValidEd25519Cert(t *testing.T) {
	// Generate a peer identity + cert. The peer identity is
	// independent of any Transport — we are testing the structural
	// validation primitive in isolation.
	peerID, err := Generate()
	if err != nil {
		t.Fatalf("Generate peer identity: %v", err)
	}
	peerCert := buildSelfSignedCert(peerID)

	// Drive the verification primitive directly. verifyPeerCertificateImpl
	// now takes only the raw cert bytes and host string — no TOFU logic.
	if err := verifyPeerCertificateImpl([][]byte{peerCert.Certificate[0]}, "test-host"); err != nil {
		t.Fatalf("valid Ed25519 cert returned error: %v", err)
	}
}

// TestVerifyPeerCertificateDefensiveGuards covers the
// failure-shape edge cases that must not panic.
//
// The callback is a security gate: if it panics on a nil
// or malformed cert, the entire TLS handshake crashes the
// process (no defer / recover in stdlib tls). D24's
// hard-reject is the correct answer for "weird input";
// a panic would be a DoS surface.
//
// Sub-tests:
//
//   - empty rawCerts: error returned, not panic.
//   - garbage rawCerts (random bytes): error returned, not panic.
//   - non-Ed25519 cert (RSA-style self-signed): error
//     returned on key-type mismatch, not panic.
//
// We do NOT test "nil rawCerts" (passing a nil slice) —
// the stdlib always passes a non-nil slice (possibly empty).
// Passing nil would be a stdlib-internal bug, not something
// we can defend against without an extra nil-check that the
// spec does not justify.
func TestVerifyPeerCertificateDefensiveGuards(t *testing.T) {
	t.Run("empty rawCerts", func(t *testing.T) {
		err := verifyPeerCertificateImpl(nil, "test-host")
		if err == nil {
			t.Error("empty rawCerts returned nil error; expected an error")
		}
	})

	t.Run("garbage rawCerts", func(t *testing.T) {
		err := verifyPeerCertificateImpl([][]byte{[]byte("not a certificate")}, "test-host")
		if err == nil {
			t.Error("garbage rawCerts returned nil error; expected parse error")
		}
	})

	t.Run("non-ed25519 cert", func(t *testing.T) {
		// Build a self-signed cert with a non-Ed25519
		// key. The simplest way without importing rsa /
		// ecdsa is to use a hand-crafted template that
		// x509.CreateCertificate rejects; but the goal
		// here is to feed the verification path a cert
		// whose .PublicKey is not ed25519.PublicKey.
		//
		// Easiest path: build a self-signed cert with an
		// ECDSA key. The verification's type assertion
		// will fail and the callback returns an error.
		//
		// We use the stdlib's ecdsa.GenerateKey for the
		// minimal scaffolding — a 5-line helper below.
		ecCert := buildECDSASelfSignedCert(t)
		err := verifyPeerCertificateImpl([][]byte{ecCert.Certificate[0]}, "test-host")
		if err == nil {
			t.Error("non-Ed25519 cert returned nil error; expected key-type-mismatch error")
		}
		if !strings.Contains(err.Error(), "not Ed25519") {
			t.Errorf("error %q does not mention the Ed25519 mismatch", err.Error())
		}
	})
}

// buildECDSASelfSignedCert is a test helper: a minimal
// self-signed x509 cert whose public key is ECDSA (P-256),
// not Ed25519. Used by TestVerifyPeerCertificateDefensiveGuards
// to feed the verification path a cert that fails the
// "is Ed25519" type assertion.
//
// The helper is intentionally bare-minimum: it does not
// validate expiry, set SKID, or any of the polish the
// production cert builder does — its only job is to produce
// a DER-encoded x509 cert whose PublicKey field is a
// non-Ed25519 type. The transport's verification path
// type-asserts PublicKey to ed25519.PublicKey, and the
// assertion fails for this cert — which is exactly what
// the sub-test wants to assert.
func buildECDSASelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ecdsa-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate (ecdsa): %v", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

// ========================== Q3 — Listen / Dial / signed-challenge tests ==========================
//
// The Q3 tests stand up a real QUIC connection between two
// Transports in-process on 127.0.0.1:0. quic-go supports
// this on Linux, macOS, and Windows without root — the OS
// picks an ephemeral port (":0") and the listener's
// Addr() reports the resolved address.
//
// Concurrency model: server Transport's Listen runs in a
// goroutine, blocking on the accept loop. The test
// orchestrates the listener via a context (cancellation
// tears down the listener) and waits for a successful
// handshake on the client side before asserting. The
// server-side handleAcceptedConn goroutine is owned by
// the transport; we don't wait for it explicitly, but the
// test's t.Cleanup cancels the context which causes the
// listener to close and the per-conn goroutine to exit
// via the select on ctx.Done() / conn.Context().Done().

// TestListenDialLoopbackHandshake is the end-to-end
// happy-path test for Q3.
//
// Setup: two independent Transports (server, client)
// in temp dirs. Server Listen on 127.0.0.1:0; client
// Dial to the server's resolved address.
//
// Expect:
//
//   - Listen starts without error.
//   - Dial completes (TLS handshake + signed challenge)
//     within a short deadline.
//   - The client can read the server's Ed25519
//     public key from conn.ConnectionState(); the
//     derived fingerprint equals the server's
//     identity fingerprint.
//   - The client's known-nodes store has a pin for
//     the server at the dial-target host.
//
// The "both sides see the same fingerprint" assertion
// is the contract: TOFU keyed on the host string (the
// server's resolved address) yields the same fingerprint
// on both sides. This is the most direct proof that the
// handshake is not "almost working" — if the cert chain
// or pub-key extraction were broken differently on
// server vs client, the fingerprints would diverge.
//
// Cleanup: t.Cleanup cancels the listen context,
// which causes Listen to return nil and the per-conn
// goroutine to exit via ctx.Done(). We also close
// the client conn explicitly so any in-flight
// stream operations see a clean close.
func TestListenDialLoopbackHandshake(t *testing.T) {
	serverDir := t.TempDir()
	clientDir := t.TempDir()

	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	// Capture the server's identity fingerprint
	// before the handshake so we can cross-check
	// the client's view of the peer.
	serverFP := serverTr.Identity().Fingerprint()
	clientFP := clientTr.Identity().Fingerprint()
	if serverFP == clientFP {
		t.Fatal("server and client identities produced the same fingerprint; loopback setup is broken")
	}

	// Start the server's Listen in a goroutine. t.Cleanup waits for the
	// goroutine to actually return (not just for cancelListen to be
	// called) — see TestDialForgedKeyEndToEnd's identical fix for the
	// CI flake ("TempDir cleanup: directory not empty") this ordering
	// closes.
	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		<-listenErrCh
	})

	// Poll briefly for the listener to be bound.
	// quic-go's ListenAddr synchronously binds
	// the UDP socket, so the listener field is
	// non-nil by the time Listen returns to
	// its goroutine — but that goroutine may
	// not have run yet. A 100ms ceiling is
	// generous; in practice it is sub-millisecond
	// on Linux loopback.
	deadline := time.Now().Add(2 * time.Second)
	var addr *net.UDPAddr
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			if udp, ok := ln.Addr().(*net.UDPAddr); ok {
				addr = udp
				break
			}
			t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == nil {
		t.Fatal("server listener did not bind within 2s")
	}
	target := addr.String()

	// Run Dial in a goroutine because the
	// server side of the handshake runs in
	// handleAcceptedConn on a goroutine
	// spawned by Listen. The two halves run
	// in parallel; a short timeout catches
	// deadlocks.
	type dialResult struct {
		conn *quic.Conn
		err  error
	}
	dialCh := make(chan dialResult, 1)
	go func() {
		conn, err := clientTr.Dial(context.Background(), PeerConfig{Host: target})
		dialCh <- dialResult{conn: conn, err: err}
	}()

	// Wait for Dial with a deadline. The
	// handshake (TLS + challenge) should
	// complete in well under a second on
	// loopback; we allow 5s as a generous
	// upper bound for slow CI.
	var (
		conn *quic.Conn
	)
	select {
	case res := <-dialCh:
		conn, err = res.conn, res.err
	case <-time.After(5 * time.Second):
		t.Fatal("Dial did not complete within 5s; handshake deadlocked or listener not accepting")
	}
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if conn == nil {
		t.Fatal("Dial returned nil conn with nil err")
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test cleanup") })

	// Client side: read the peer's (server's)
	// cert and compute the fingerprint. The
	// fingerprint MUST equal the server's
	// identity fingerprint computed from the
	// same public key bytes.
	state := conn.ConnectionState()
	if len(state.TLS.PeerCertificates) == 0 {
		t.Fatal("client: conn.ConnectionState().TLS.PeerCertificates is empty")
	}
	clientPeerPub, ok := state.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("client: peer cert public key is %T, want ed25519.PublicKey", state.TLS.PeerCertificates[0].PublicKey)
	}
	gotFP := peerFingerprint(t, clientPeerPub)
	if gotFP != serverFP {
		t.Errorf("client view of server fingerprint = %q, want %q", gotFP, serverFP)
	}

	// Cross-check: the client should have
	// pinned the server's fingerprint during
	// the mutual challenge. Read it back from known-nodes.
	if !clientTr.KnownNodes().Check(serverFP) {
		t.Errorf("client known-nodes: server fingerprint not pinned after handshake")
	}

	// Server side: the mutual challenge pinned the client's
	// fingerprint. The Pin call runs asynchronously in
	// handleAcceptedConn on the server side (after Dial returns),
	// so we must poll for it. A 2-second deadline is generous; in
	// practice it completes in milliseconds.
	pinDeadline := time.Now().Add(2 * time.Second)
	var serverPinned bool
	for time.Now().Before(pinDeadline) {
		if findHostPinnedTo(t, serverTr.KnownNodes(), clientFP) != "" {
			serverPinned = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !serverPinned {
		t.Errorf("server known-nodes: client fingerprint not pinned after handshake (polled for 2s)")
	}
}

// TestDialSignedChallengeRejectsForgedKey is the
// security-critical D31 "signed challenge rejects
// forged key" path. The TLS handshake cannot detect
// a peer that has the right cert but the wrong priv
// key (the cert is self-signed; the TOFU check is on
// the cert, not on the key), so the signed challenge
// is the gate that catches this case.
//
// This test exercises the verification primitive
// directly because the production Transport does not
// expose a hook to inject a wrong signing key. An
// end-to-end forged-key test would require either
// a test-only signing-key injection point on
// Transport (out of scope for Q3's minimal API
// surface) or a fully mocked signing layer (Q4
// territory). The D31 instruction allows this
// test to be the unit-level primitive rather
// than the end-to-end path; the end-to-end path
// is Q4's job.
//
// What this test actually proves:
//
//   - VerifyChallenge rejects a signature made
//     with a different priv key (the D31
//     invariant).
//   - VerifyChallenge rejects a signature
//     against a tampered nonce (basic message
//     integrity).
//
// Together with the runMutualChallenge code path
// (which calls VerifyChallenge on every
// connection), these two properties close the
// D31 "forged key" attack surface.
func TestDialSignedChallengeRejectsForgedKey(t *testing.T) {
	honestID, err := Generate()
	if err != nil {
		t.Fatalf("Generate honest: %v", err)
	}
	// "Wrong" priv key whose pub does not match
	// honestID's pub. We never publish this pub
	// as a cert; we only use it to produce a
	// signature that the honestID pub will (and
	// must) reject.
	wrongPub, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Generate wrong: %v", err)
	}
	honestPub := honestID.PublicKey()

	// Sanity: the two pub keys differ — otherwise
	// the test is testing the wrong thing.
	if bytesEqual(wrongPub, honestPub) {
		t.Fatal("honest and wrong identities produced the same pub key; test setup is broken")
	}

	nonce := make([]byte, challengeNonceSize)
	if _, err := ioReadFull(rand.Reader, nonce); err != nil {
		t.Fatalf("read nonce: %v", err)
	}
	honestSig, err := honestID.SignChallenge(nonce)
	if err != nil {
		t.Fatalf("honest SignChallenge: %v", err)
	}
	wrongSig := ed25519.Sign(wrongPriv, nonce)

	// Positive control: the honest signature
	// must verify under the honest pub key.
	// If this fails, the test setup is broken
	// (not the transport).
	if !VerifyChallenge(honestPub, nonce, honestSig) {
		t.Fatal("honest signature did not verify under honest pub key; VerifyChallenge is broken")
	}

	// D31 invariant: a signature made with a
	// different priv key must NOT verify
	// under the honest pub key. This is the
	// attack surface the signed challenge
	// closes.
	if VerifyChallenge(honestPub, nonce, wrongSig) {
		t.Error("forged signature VERIFIED under honest pub key; D31 invariant violated")
	}

	// Tampered nonce: the honest signature
	// on a different nonce must NOT verify.
	// (This is the same as the "signature
	// does not bind to this message" property
	// Ed25519 provides for free; we assert it
	// explicitly so a future "we strip the
	// nonce" refactor would be caught.)
	tamperedNonce := make([]byte, challengeNonceSize)
	copy(tamperedNonce, nonce)
	tamperedNonce[0] ^= 0xFF
	if VerifyChallenge(honestPub, tamperedNonce, honestSig) {
		t.Error("honest signature verified against tampered nonce; D31 invariant violated")
	}
}

// TestListenEmptyAddrErrors is the Q3 guard: a
// Transport constructed with an explicit empty
// Listen field should be rejected at New time by
// K1's validation, before Listen can be called.
//
// K1 changed the contract here. Under Q1 the
// guard lived inside Listen itself (a defensive
// check on the empty string). Under K1, New runs
// applyDefaults + Validate, and an Enabled=true
// config with Listen="" gets the built-in
// loopback default (127.0.0.1:4097) — so by
// the time a caller has a *Transport, the listen
// field is never empty.
//
// The test's purpose in v0.1.0 is the K1
// resolution: an Enabled=true Config with
// Listen="" must still get a usable Transport
// (applyDefaults fills it), and a Config that
// somehow ends up with Listen="" after
// resolution (theoretically reachable only via
// direct field mutation, not through New) would
// fail at Run / Listen. The Listen() guard is
// preserved as defence-in-depth; the public
// API is the resolution path.
func TestListenEmptyAddrErrors(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.Listen = "" // explicitly unset

	// Under K1, New resolves Listen to the built-in
	// default. The Transport's listen field is
	// therefore non-empty after New returns.
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New with empty Listen (and no env): %v", err)
	}
	if tr.listen == "" {
		t.Fatal("New left t.listen empty; applyDefaults should have filled the default")
	}
	// Sanity: the filled value is the default.
	if tr.listen != defaultListenAddr {
		t.Errorf("New with empty Listen filled %q; want %q (the built-in default)",
			tr.listen, defaultListenAddr)
	}
}

// TestDialEmptyPeerHostErrors is the mirror guard
// for Dial: a PeerConfig with an empty Host must
// fail Dial with a clear, non-nil error before
// touching the network.
//
// Without this guard, Dial would call
// quic.DialAddr(ctx, "", ...) which on Linux tries
// to resolve "" via DNS, which can take seconds
// before returning an error — far worse than a
// loud "you forgot the host" message at the API
// boundary.
func TestDialEmptyPeerHostErrors(t *testing.T) {
	dir := t.TempDir()
	tr, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = tr.Dial(context.Background(), PeerConfig{Host: ""})
	if err == nil {
		t.Fatal("Dial on empty PeerConfig.Host returned nil error; expected an explicit guard")
	}
	if !strings.Contains(err.Error(), "Host") {
		t.Errorf("error %q does not mention Host; operator-diagnostics gate", err.Error())
	}
}

// ========================== Q3 test helpers ==========================
//
// Small utilities used by the Q3 tests. They live at the
// bottom of the file (alongside buildECDSASelfSignedCert
// from Q2) so the test bodies above are readable.

// peerFingerprint computes the "sha256:<hex>" fingerprint
// of an Ed25519 public key, matching the format used by
// Identity.Fingerprint and verifyPeerCertificateImpl.
//
// The function duplicates the format rather than calling
// Identity.Fingerprint because the pub key here comes
// from a foreign cert (not from an *Identity). The
// fingerprint algorithm is a property of the transport,
// not of the local identity.
//
// t.Helper: keeps the failure line at the call site.
func peerFingerprint(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("peer pub key has unexpected length %d, want %d", len(pub), ed25519.PublicKeySize)
	}
	return "sha256:" + hexEncodeToString(sha256Of(pub))
}

// findHostPinnedTo returns the host pinned to the given fingerprint, or ""
// on no match.
//
// KnownNodes.entries is unexported but this test is in the same package, so
// it reads the map directly under the store's RLock — no internal accessor
// needed (RA7 removed the old one).
func findHostPinnedTo(t *testing.T, kn *KnownNodes, fingerprint string) string {
	t.Helper()
	kn.mu.RLock()
	defer kn.mu.RUnlock()
	rec, ok := kn.entries[fingerprint]
	if !ok {
		return ""
	}
	return rec.Host
}

// ioReadFull is a thin shim around io.ReadFull so the
// test code can call it without importing "io" directly.
// The shim keeps the call sites visually aligned with
// the production code that uses io.ReadFull in
// runChallengeOutbound / runChallengeInbound.
func ioReadFull(r io.Reader, buf []byte) (int, error) {
	return io.ReadFull(r, buf)
}

// hexEncodeToString wraps encoding/hex.EncodeToString.
// The helper exists so the test file does not need to
// import the hex package directly (the production file
// imports it; the test reuses the helper for symmetry).
func hexEncodeToString(b []byte) string {
	return hexEncode(b)
}

// hexEncode is a hand-rolled hex encoder used by the
// fingerprint helper. The test file's import list
// avoids the "encoding/hex" import to keep the diff
// against Q2's test file focused; the implementation
// is a 6-line table-driven encoder.
func hexEncode(b []byte) string {
	const hexChars = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexChars[c>>4]
		out[i*2+1] = hexChars[c&0x0F]
	}
	return string(out)
}

// sha256Of is a thin shim around sha256.Sum256. Same
// rationale as the other helpers in this section: keep
// the test file's import surface small.
func sha256Of(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// ========================== Q4 — TOFU hard-reject + forged-key integration ==========================
//
// The two tests in this section are the end-to-end coverage D31
// requires for the security-critical paths. They stand up a real
// QUIC connection (Listen + Dial) in-process and assert the
// production code's behaviour from the API surface down through
// the TLS callback and the signed-challenge engine.
//
// Why these tests are NOT in the Q2 / Q3 sections: Q2 tests
// verifyPeerCertificateImpl directly (unit-level primitive);
// Q3 tests TestDialSignedChallengeRejectsForgedKey verify
// VerifyChallenge directly. The unit-level tests stay — they
// are the most direct proof the primitive behaves correctly. The
// Q4 tests add the integration coverage the unit tests cannot
// give: the production code path Dial → quic.DialAddr →
// VerifyPeerCertificate → runMutualChallenge → VerifyChallenge,
// with the same quic-go transport library real peer traffic
// uses.

// captureQ4Logger is the Q4 test-injection logger. It implements
// the package's Logger interface (defined in protocol.go) and
// records every Warnf / Errorf invocation into in-memory slices
// for later assertion.
//
// It is intentionally not concurrency-safe — the Q4 tests run
// each scenario in a single goroutine, and a race-detector trip
// here would mean a future refactor started emitting logs from
// multiple goroutines for the same Transport, which would be a
// real bug (the log would lose ordering, defeating the operator
// alert's diagnostic value).
//
// Reusing the captureLogger from protocol_test.go would couple
// the Q4 test file to a P3-internal test type; the Q4-specific
// copy is two extra methods and is the simpler separation. The
// shape is deliberately parallel to captureLogger so a future
// refactor that consolidates them is a mechanical change.
type captureQ4Logger struct {
	warnings []string
	errors   []string
}

func (c *captureQ4Logger) Warnf(format string, args ...any) {
	c.warnings = append(c.warnings, fmtSprintf(format, args...))
}

func (c *captureQ4Logger) Errorf(format string, args ...any) {
	c.errors = append(c.errors, fmtSprintf(format, args...))
}

// fmtSprintf is a tiny indirection that lets the test file call
// Sprintf through a local symbol rather than importing fmt at
// the test-body level. (The production file already imports
// fmt; the test file's import list stays focused on the test's
// needs.)
func fmtSprintf(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}

// atLeastOneErrorContaining asserts the capture logger recorded
// at least one Errorf call whose formatted string contains every
// one of the wanted substrings. Returns the matching error line
// for callers that want to inspect further.
//
// The "contains" matcher is intentional: the exact log format
// is an implementation detail of the security alert, and an
// operator grepping for "MISMATCH" or a specific fingerprint
// does not care about the surrounding prefix. A regression that
// drops the fingerprint from the alert will fail this assertion
// regardless of the surrounding wording.
func (c *captureQ4Logger) atLeastOneErrorContaining(t *testing.T, wanted ...string) string {
	t.Helper()
	for _, e := range c.errors {
		matched := true
		for _, w := range wanted {
			if !strings.Contains(e, w) {
				matched = false
				break
			}
		}
		if matched {
			return e
		}
	}
	t.Fatalf("expected at least one Errorf containing %v, got errors=%v warnings=%v",
		wanted, c.errors, c.warnings)
	return ""
}

// waitForListenerBind polls the server Transport's listener
// field until it is non-nil or the deadline elapses. Mirrors
// the polling loop in TestListenDialLoopbackHandshake (Q3) —
// reused here so the Q4 tests do not duplicate the
// 2s-allowance loop with subtle drift.
//
// The helper returns the resolved *net.UDPAddr so the caller
// can use it as the dial target. Failing to bind within the
// deadline is a fatal test error (the Q3 helper does the same).
func waitForListenerBind(t *testing.T, tr *Transport, deadline time.Duration) *net.UDPAddr {
	t.Helper()
	end := time.Now().Add(deadline)
	for time.Now().Before(end) {
		tr.listenerMu.Lock()
		ln := tr.listener
		tr.listenerMu.Unlock()
		if ln != nil {
			udp, ok := ln.Addr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
			}
			return udp
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("server listener did not bind within %v", deadline)
	return nil
}

// TestDialTOFUMismatchEndToEnd is the D24 §2 integration
// gate: a pinned peer rotates its identity and presents the
// new fingerprint over a real Dial. The TLS VerifyPeerCertificate
// callback detects the mismatch, emits an ERROR log with BOTH
// the expected (pinned) and the presented (attacker)
// fingerprints, and returns a hard-reject error. The conn
// handed to the caller is nil, the known-nodes pin is
// unchanged (the attacker's fingerprint did NOT silently
// overwrite the trusted one), and the server's accept loop
// sees the failed handshake as a connection error and
// continues (no half-open state).
//
// Setup:
//
//   - honestID and attackerID are two independent freshly
//     generated identities. Their fingerprints differ (sanity
//     assertion below).
//   - server Transport uses attackerID. The honest fingerprint
//     is never on the server.
//   - client Transport's known-nodes is pre-pinned with the
//     HONEST fingerprint (honestID.Fingerprint()) under the
//     dial target host. This simulates "an operator who
//     pinned the right key last week; this week the server
//     is presenting a different key (legitimate rotation
//     or attacker)".
//
// Assertions:
//
//   - Dial returns a NON-NIL error.
//   - The returned *quic.Conn is nil (no half-open state).
//   - The error message (or its wrap chain) contains BOTH
//     fingerprints (D24 §2 operator alert contract).
//   - The capture logger recorded an ERROR whose formatted
//     string contains BOTH fingerprints (the D24 §2 "log"
//     half of the contract — the error message and the
//     log are two surfaces of the same alert).
//   - The known-nodes pin for the dial target is UNCHANGED:
//     the honest fingerprint is still there, the attacker's
//     is NOT (D24 silent re-pin closure).
//
// Cleanup: t.Cleanup cancels the listen context, which
// tears down the listener. The server's handleAcceptedConn
// goroutine (if it ran at all — quic-go may not deliver
// a fully-accepted conn when the client fails TLS) exits
// via the conn-context-done branch.
// TestDialTOFUMismatchEndToEnd tests the Flow 006 design where the operator
// declares an expected peer fingerprint (via PeerConfig.Fingerprint) and the
// handshake hard-rejects if it differs. This is a redesign from the pre-Flow-006
// test, which relied on TOFU mismatch detection in the TLS callback
// (verifyPeerCertificateImpl). The old test premise no longer applies because:
//
//  1. verifyPeerCertificateImpl no longer does any TOFU checking (Decision 1) —
//     it is now structural validation only (Ed25519 key type check).
//  2. The real security property "operator declares fingerprint, hard-reject on
//     mismatch" moved to the post-TLS mutual challenge (runMutualChallenge's
//     expectedFingerprint cross-check, Decision 1).
//  3. The ordering changed critically: the cross-check now runs BEFORE Pin is
//     called (inside runMutualChallenge). The old design pinned THEN checked,
//     which meant an unexpected-but-pairing-secret-valid fingerprint could be
//     silently pinned. The new design checks FIRST, rejecting before any state
//     is mutated.
//
// This test proves the new mechanism works: an operator-declared expected
// fingerprint (via Dial's PeerConfig.Fingerprint parameter) causes a hard-reject
// when it differs from what the server presents, and the ordering guarantee
// (cross-check before Pin) is verified by asserting the attacker's fingerprint
// is NOT pinned even though it would have passed the pairing-secret gate.
func TestDialTOFUMismatchEndToEnd(t *testing.T) {
	serverDir := t.TempDir()
	clientDir := t.TempDir()

	// Setup: two independent identities.
	honestID, err := Generate()
	if err != nil {
		t.Fatalf("Generate honest identity: %v", err)
	}
	attackerID, err := Generate()
	if err != nil {
		t.Fatalf("Generate attacker identity: %v", err)
	}
	honestFP := honestID.Fingerprint()
	attackerFP := attackerID.Fingerprint()
	if honestFP == attackerFP {
		t.Fatal("honest and attacker identities produced the same fingerprint; setup is broken")
	}

	// Server uses the ATTACKER identity. This is the scenario: the
	// operator trusted A last week, but the server is now presenting B.
	// Pre-save the attacker identity so New() loads it.
	serverCfg := validConfig(t, serverDir)
	if err := attackerID.Save(serverCfg.IdentityPath); err != nil {
		t.Fatalf("save attacker identity: %v", err)
	}
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	if got := serverTr.Identity().Fingerprint(); got != attackerFP {
		t.Fatalf("server identity fingerprint = %q, want %q (test setup broken)", got, attackerFP)
	}

	// Client uses an independent identity.
	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	// Capture logger on the CLIENT. The mismatch detection happens in the
	// client's runMutualChallenge (the expectedFingerprint cross-check),
	// so the client's logger records the hard-reject alert.
	clientLog := &captureQ4Logger{}
	clientTr.WithLogger(clientLog)

	// Start the server's Listen in a goroutine. t.Cleanup waits for the
	// goroutine to actually return — see TestDialForgedKeyEndToEnd's
	// identical fix for the CI flake this ordering closes.
	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		<-listenErrCh
	})

	// Wait for the listener to bind.
	addr := waitForListenerBind(t, serverTr, 2*time.Second)
	target := addr.String()

	// Drive the full Dial path with the operator's declared expected
	// fingerprint. This is the key difference from the old test: the
	// expected fingerprint is declared in the Dial call (PeerConfig.Fingerprint),
	// not pre-pinned in known-nodes. The expectation is checked in
	// runMutualChallenge's early cross-check, which runs BEFORE Pin and
	// BEFORE the pairing-secret ratchet verification.
	type dialResult struct {
		conn *quic.Conn
		err  error
	}
	dialCh := make(chan dialResult, 1)
	go func() {
		conn, err := clientTr.Dial(context.Background(), PeerConfig{
			Host:        target,
			Fingerprint: honestFP, // Operator declares we expect the HONEST fingerprint
		})
		dialCh <- dialResult{conn: conn, err: err}
	}()

	var (
		gotConn *quic.Conn
		gotErr  error
	)
	select {
	case res := <-dialCh:
		gotConn, gotErr = res.conn, res.err
	case <-time.After(5 * time.Second):
		t.Fatal("Dial did not complete within 5s; handshake deadlocked or listener not accepting")
	}

	// Hard-reject: Dial returns a non-nil error and a nil conn.
	if gotErr == nil {
		t.Fatal("Dial returned nil error; Flow 006 Decision 1 requires hard reject on fingerprint cross-check mismatch")
	}
	if gotConn != nil {
		t.Errorf("Dial returned non-nil conn alongside the error; Flow 006 Decision 1 requires no half-open state on hard-reject")
		_ = gotConn.CloseWithError(0, "test cleanup")
	}

	// The error message must contain BOTH fingerprints (the expected and
	// the presented). The error type is errFingerprintCrossCheck, which
	// formats both for the operator alert.
	if !strings.Contains(gotErr.Error(), honestFP) {
		t.Errorf("Dial error %q does not contain the expected (honest) fingerprint %q", gotErr.Error(), honestFP)
	}
	if !strings.Contains(gotErr.Error(), attackerFP) {
		t.Errorf("Dial error %q does not contain the presented (attacker) fingerprint %q", gotErr.Error(), attackerFP)
	}

	// The capture logger must record an ERROR containing both fingerprints.
	clientLog.atLeastOneErrorContaining(t, honestFP, attackerFP)

	// CRITICAL REGRESSION GUARD: The attacker's fingerprint must NOT be
	// pinned. This is the specific property the reordering (cross-check
	// before Pin) protects. If the ordering regressed (cross-check after Pin,
	// the old TLS-callback-era shape), the attacker's fingerprint would already
	// be pinned by the time the cross-check rejects it. We assert it is not,
	// which proves the ordering is correct.
	if clientTr.KnownNodes().Check(attackerFP) {
		t.Errorf("after hard-reject, attacker fingerprint %q is now pinned; Flow 006 Decision 1 requires cross-check BEFORE Pin to prevent silent acceptance of unexpected-but-pairing-valid fingerprints", attackerFP)
	}

	// The honest fingerprint was never pinned either (it was never actually
	// connected with — only declared as an expectation that was rejected).
	if clientTr.KnownNodes().Check(honestFP) {
		t.Errorf("after hard-reject, honest fingerprint %q is now pinned; nobody proved possession of honestID's private key in this test", honestFP)
	}
}

// TestDialForgedKeyEndToEnd is the D23 §4 integration
// gate: a peer presents an honest cert (so TLS passes
// the TOFU check) but signs the signed-challenge nonce
// with a different private key. The client's
// runChallengeOutbound calls VerifyChallenge with the
// cert's public key and the wrong-key signature; the
// verification fails, the conn is closed with a quic
// application error, and an ERROR log is emitted.
//
// This is the END-TO-END version of the unit-level
// TestDialSignedChallengeRejectsForgedKey (Q3). The
// unit test exercises VerifyChallenge directly; this
// test exercises the production code path Dial →
// quic.DialAddr → runMutualChallenge → runChallengeInbound
// on a real loopback QUIC connection, with the
// "honest cert + wrong priv key" attacker scenario
// constructed via the test-only challengeSigner
// override on Transport.
//
// Setup:
//
//   - honestID is the cert identity: the server's
//     transport identity and the cert it presents.
//   - signerID is the WRONG priv key: the server's
//     Transport.challengeSigner override, so its
//     runChallengeInbound signs the client's nonce
//     with signerID's priv key. The signature, when
//     verified with honestID's pub (extracted from
//     the cert), MUST fail.
//   - client pre-pins honestID's fingerprint for the
//     dial target. TLS passes; signed challenge fails.
//
// Assertions:
//
//   - Dial returns a non-nil error.
//   - The returned *quic.Conn is nil.
//   - The error message indicates a signed-challenge
//     failure (the production code wraps the
//     verification failure with "signed challenge").
//   - The capture logger on the SERVER recorded an
//     ERROR for the signed-challenge failure. The
//     server is the side that detected the failure
//     (its runMutualChallenge's first-err path
//     logs before returning to the caller of
//     runMutualChallenge, which is handleAcceptedConn).
//   - The listener is still healthy after the rejection
//     (proves the failure did not poison the accept
//     loop).
//
// Cleanup: t.Cleanup cancels the listen context. The
// handleAcceptedConn goroutine for the failed conn
// exits via closeWithChallengeErr, which sends a quic
// application error (0x01) to the client before
// returning; the goroutine then returns without
// further action. The accept loop continues.
func TestDialForgedKeyEndToEnd(t *testing.T) {
	serverDir := t.TempDir()
	clientDir := t.TempDir()

	// Two independent identities: honestID is the cert
	// identity (used for both the TLS cert and the
	// default signer), signerID is the WRONG key that
	// the server's challengeSigner override will use.
	honestID, err := Generate()
	if err != nil {
		t.Fatalf("Generate honest identity: %v", err)
	}
	signerID, err := Generate()
	if err != nil {
		t.Fatalf("Generate signer identity: %v", err)
	}
	if bytesEqualPubKeys(honestID.PublicKey(), signerID.PublicKey()) {
		t.Fatal("honest and signer identities produced the same pub key; setup is broken")
	}
	honestFP := honestID.Fingerprint()

	// Build the server with the challengeSigner override:
	// it presents honestID's cert (so TLS passes against
	// the client's honestFP pin) but signs challenges
	// with signerID's priv key (so VerifyChallenge
	// rejects).
	//
	// We pre-save honestID to the server's IdentityPath so
	// New() loads it (rather than generating a fresh
	// identity). The cert the server presents is built
	// from honestID; the challengeSigner override
	// (signerID) is the per-Transport hook that makes
	// runMutualChallenge sign with a different key.
	serverCfg := validConfig(t, serverDir)
	if err := honestID.Save(serverCfg.IdentityPath); err != nil {
		t.Fatalf("save honest identity: %v", err)
	}
	serverTr, err := newTestTransportWithChallengeSigner(serverCfg, signerID)
	if err != nil {
		t.Fatalf("newTestTransportWithChallengeSigner: %v", err)
	}
	// The cert identity is honestID, so the server
	// presents honestID's cert during TLS.
	if got := serverTr.Identity().Fingerprint(); got != honestFP {
		t.Fatalf("server identity fingerprint = %q, want %q (test setup broken)", got, honestFP)
	}
	if got := serverTr.effectiveSigner().Fingerprint(); got == honestFP {
		t.Fatalf("effectiveSigner fingerprint = honestFP=%q, want a different one (test setup broken)", got)
	}

	// Client uses an independent identity.
	clientCfg := validConfig(t, clientDir)
	clientTr, err := New(clientCfg)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	// Capture logger on BOTH sides. The signed-challenge
	// failure is logged in runMutualChallenge on whichever
	// side observes the error first; the test asserts on
	// the SERVER log because the server's first-err path
	// is the deterministic emitter (the server detects
	// the verification failure in its runChallengeOutbound,
	// which is the path that runs VerifyChallenge on
	// the client's response — but the client's RESPONSE
	// was signed with the client's own honest key, so
	// the SERVER's verify passes; the failure is in
	// the client's verify of the SERVER's response, which
	// is signed with the wrong key).
	//
	// The deterministic-emitter side is the CLIENT
	// (whose runChallengeOutbound's VerifyChallenge
	// fails first), so the client's log is the one
	// with the captured alert. We inject on both for
	// symmetry with the other Q4 test and to make a
	// future refactor that flips the emitter side
	// automatically testable.
	clientLog := &captureQ4Logger{}
	serverLog := &captureQ4Logger{}
	clientTr.WithLogger(clientLog)
	serverTr.WithLogger(serverLog)

	// Start the server.
	//
	// t.Cleanup waits for the Listen goroutine to actually return, not
	// just for cancelListen to be called — cancelling only requests
	// shutdown, and the goroutine (plus the UDP socket / QUIC listener
	// teardown it owns) can still be tearing down when TempDir's own
	// cleanup runs, an intermittent CI flake ("directory not empty")
	// this exact ordering fix closes.
	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(func() {
		cancelListen()
		<-listenErrCh
	})
	addr := waitForListenerBind(t, serverTr, 2*time.Second)
	target := addr.String()

	// Pre-pin honestID's fingerprint on the client. The
	// TLS layer checks this on the presented cert;
	// since honestID is the cert identity, the cert
	// fingerprint matches the pin and TLS passes.
	if err := clientTr.KnownNodes().Pin(target, honestFP, nil); err != nil {
		t.Fatalf("pre-pin honest fingerprint: %v", err)
	}

	// Drive the full Dial path. Run in a goroutine so
	// the test can also assert server-side state without
	// deadlocking.
	type dialResult struct {
		conn *quic.Conn
		err  error
	}
	dialCh := make(chan dialResult, 1)
	go func() {
		conn, err := clientTr.Dial(context.Background(), PeerConfig{Host: target})
		dialCh <- dialResult{conn: conn, err: err}
	}()

	var (
		gotConn *quic.Conn
		gotErr  error
	)
	select {
	case res := <-dialCh:
		gotConn, gotErr = res.conn, res.err
	case <-time.After(5 * time.Second):
		t.Fatal("Dial did not complete within 5s; handshake deadlocked or listener not accepting")
	}

	// Hard-reject contract: non-nil error, nil conn.
	// "No half-open state" is enforced by Dial returning
	// nil conn alongside the error — the conn is closed
	// via closeWithChallengeErr before Dial returns.
	if gotErr == nil {
		t.Fatal("Dial returned nil error; forged-key signed challenge must fail")
	}
	if gotConn != nil {
		t.Errorf("Dial returned non-nil conn alongside the error; forged-key path must close the conn")
		_ = gotConn.CloseWithError(0, "test cleanup")
	}

	// The error message must indicate a signed-challenge
	// failure. The production code's runMutualChallenge
	// wraps the underlying verify error with "signed
	// challenge FAILED" or similar; an exact-prefix
	// check is fragile to wording changes, so we
	// substring-match on the strongest stable signal
	// (the "signed challenge" phrase).
	if !strings.Contains(gotErr.Error(), "signed challenge") {
		t.Errorf("Dial error %q does not mention 'signed challenge'; forged-key path must surface the signed-challenge error", gotErr.Error())
	}

	// The capture logger must record an ERROR on the
	// side that detected the failure. The client is
	// the deterministic emitter: its runChallengeOutbound
	// calls VerifyChallenge on the server's response
	// and fails because the response was signed with
	// signerID's key but verified against honestID's
	// pub (the cert's pub). The client's
	// runMutualChallenge first-err path emits the log
	// before returning to Dial, which returns to us.
	//
	// The server's runMutualChallenge may also log if
	// its outbound path detects a different failure
	// (e.g. stream-context cancellation when the
	// client closes the conn). We do not assert on
	// the server's log directly because the
	// deterministic emitter is the client.
	clientLog.atLeastOneErrorContaining(t, "signed challenge")

	// Listener is still healthy. The accept loop must
	// continue after the failed handshake so a
	// follow-up peer (in a different test) can
	// connect. We assert the listener field is still
	// set and not closed by checking the addr is
	// resolvable. A more direct test would issue a
	// second Dial here; the Q3 happy-path test
	// already proves the loopback dial works after
	// the first one, so a follow-up Dial in this
	// test is redundant.
	serverTr.listenerMu.Lock()
	ln := serverTr.listener
	serverTr.listenerMu.Unlock()
	if ln == nil {
		t.Error("server listener was cleared by the rejected handshake; accept loop must survive a hard-reject")
	}
}

// ========================== K2 — Run enabled-gate regression tests ==========================
//
// K2 ships the D21 security gate: when the transport is disabled,
// Run is provably side-effect-free. The tests below pin the contract
// from multiple angles:
//
//   - Runtime.NumGoroutine snapshot (no new goroutine was spawned).
//   - listenFunc spy (the listener-construction path was not invoked).
//   - Transport.listener field (no listener was bound).
//   - Return value (nil, returned promptly).
//
// The "spy listenFunc" pattern is the K2-specific injection point
// added in this task. The test installs a closure that records the
// call and returns a sentinel error; production code never invokes
// it because the disabled path short-circuits before listenFunc is
// called. The "K2 disabled" assertion is therefore "the spy was not
// invoked", which is the provable property D21 demands.
//
// All tests are hermetic (no network — the disabled path never
// touches quic.ListenAddr). Goroutine count assertions use a small
// tolerance (±2) to absorb test-framework noise (a parallel test
// that briefly starts a goroutine, a finalizer, etc.). The exact
// tolerance is documented per-test.

// recordingListenFunc returns a listenFunc replacement that
// records every call and returns a sentinel error. K2 tests
// install this on Transport.listenFunc; the "disabled path
// did not invoke listenFunc" assertion is then a simple
// "called == false" check.
type recordingListenFunc struct {
	called bool
}

func (r *recordingListenFunc) spy(ctx context.Context, t *Transport) (*quic.Listener, error) {
	r.called = true
	return nil, errors.New("recordingListenFunc: deliberately not bound")
}

// TestRunDisabledReturnsImmediately: Run on a Transport
// constructed with Enabled=false returns nil quickly,
// with no error.
//
// "Quickly" is bounded by 50ms — a generous upper bound
// for a function whose only work is a boolean check and
// a return. A buggy implementation that called quic.ListenAddr
// or spawned a goroutine before the check would take
// observably longer (the real listener-bind path is on
// the order of tens of milliseconds; a goroutine spawn
// is microseconds but the runtime.NumGoroutine check
// in the next test would catch it).
func TestRunDisabledReturnsImmediately(t *testing.T) {
	var cfg Config // zero value: Enabled=false

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(zero-value Config) returned %v; D21 promise says disabled is always valid", err)
	}

	// Install the spy BEFORE calling Run, so any call into
	// listenFunc is observable.
	spy := &recordingListenFunc{}
	tr.listenFunc = spy.spy

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	start := time.Now()
	if err := tr.Run(ctx); err != nil {
		t.Errorf("Run(disabled) returned %v; expected nil", err)
	}
	elapsed := time.Since(start)

	if elapsed > 50*time.Millisecond {
		t.Errorf("Run(disabled) took %v; expected < 50ms (the disabled path should be near-instant)", elapsed)
	}
}

// TestRunDisabledCreatesNoGoroutine: Run on a disabled
// Transport creates no new goroutine. This is the
// runtime-level D21 gate; combined with
// TestRunDisabledBindsNoUDPPort (the listener-side gate),
// the disabled path is provably side-effect-free.
//
// Tolerance: ±2 goroutines. The Go test framework may have
// background goroutines (signal handling, GC assist, etc.)
// and a parallel test in the same package may have started
// or stopped goroutines between the two snapshots. A
// tolerance of 2 absorbs this noise; the disabled-path
// claim is "no NEW transport-owned goroutine", not
// "runtime.NumGoroutine is byte-identical before and after".
func TestRunDisabledCreatesNoGoroutine(t *testing.T) {
	var cfg Config // disabled

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(zero-value Config) returned %v", err)
	}
	spy := &recordingListenFunc{}
	tr.listenFunc = spy.spy

	// Settle the runtime. A freshly-started test may have
	// a non-steady-state goroutine count (GC, package
	// init, etc.). A short sleep + a small warm-up call
	// to runtime.Gosched gives the scheduler a chance
	// to reach a stable count before we snapshot.
	runtimeGosched()

	before := runtimeNumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := tr.Run(ctx); err != nil {
		t.Errorf("Run(disabled) returned %v", err)
	}

	// Small delay to let any "wrong" goroutine have
	// time to materialise. The disabled path should
	// not start any, so this delay is insurance; a
	// correct implementation shows no change.
	time.Sleep(20 * time.Millisecond)

	after := runtimeNumGoroutine()

	// runtime.NumGoroutine is process-wide: goroutines from earlier
	// tests exiting make the count go DOWN, which must NOT count as a
	// failure. Only growth (after > before) indicates a goroutine the
	// disabled path actually spawned, so we compare the raw delta, not
	// its absolute value.
	if after-before > 2 {
		t.Errorf("Run(disabled) created %d new goroutines (before=%d, after=%d); D21 promise says zero",
			after-before, before, after)
	}
}

// TestRunDisabledBindsNoUDPPort: Run on a disabled Transport
// leaves Transport.listener == nil. The listener field is
// the runtime's "is the QUIC socket bound?" signal; asserting
// it is nil after Run is the listener-side D21 gate.
//
// The check is taken under listenerMu because the field is
// guarded by that lock in the Q3 Listen path; the disabled
// path never takes the lock, so a nil read is safe either
// way, but using the lock keeps the test pattern aligned
// with how a future Close path would read the field.
func TestRunDisabledBindsNoUDPPort(t *testing.T) {
	var cfg Config

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(zero-value Config) returned %v", err)
	}
	spy := &recordingListenFunc{}
	tr.listenFunc = spy.spy

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := tr.Run(ctx); err != nil {
		t.Errorf("Run(disabled) returned %v", err)
	}

	tr.listenerMu.Lock()
	ln := tr.listener
	tr.listenerMu.Unlock()
	if ln != nil {
		t.Errorf("Run(disabled) bound a listener; expected Transport.listener to remain nil")
	}
}

// TestRunDisabledDoesNotInvokeListen: the K2 listenFunc
// spy was not invoked. This is the strongest D21
// assertion: the listener-construction path was not
// even reached, let alone the bind syscall.
func TestRunDisabledDoesNotInvokeListen(t *testing.T) {
	var cfg Config

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(zero-value Config) returned %v", err)
	}
	spy := &recordingListenFunc{}
	tr.listenFunc = spy.spy

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := tr.Run(ctx); err != nil {
		t.Errorf("Run(disabled) returned %v", err)
	}

	if spy.called {
		t.Error("Run(disabled) invoked listenFunc; D21 promise says listener-construction is skipped when disabled")
	}
}

// TestRunEnabledButMissingListenErrors: Run on an
// Enabled=true Transport whose listen value was cleared
// after New returns a non-nil error WITHOUT invoking
// listenFunc and WITHOUT starting a goroutine. This
// pins the defence-in-depth: the runtime re-validates
// after New, and a state mismatch (e.g. t.listen
// cleared between New and Run) is a loud failure that
// does not silently start a half-configured runtime.
//
// The test directly mutates tr.listen to empty,
// bypassing New's applyDefaults. This simulates a
// future caller that programmatically mutates the
// transport state — exactly the wire-up bug the
// re-validation step is designed to catch.
func TestRunEnabledButMissingListenErrors(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0",
		// Decision S2: New validates the secret before Run reaches the
		// post-construction listen check. The fixture must be otherwise valid,
		// so the asserted failure remains the cleared listen field.
		PairingSecret: testPairingSecret,
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(valid Config) returned %v", err)
	}
	spy := &recordingListenFunc{}
	tr.listenFunc = spy.spy

	// Clear the listen field after New. The re-validation
	// step in Run should catch this and return an error
	// before touching listenFunc.
	tr.listen = ""

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := tr.Run(ctx); err == nil {
		t.Error("Run with cleared listen returned nil; expected an error from post-construction validation")
	}
	if spy.called {
		t.Error("Run with cleared listen invoked listenFunc; validation should have rejected before listener construction")
	}
}

// TestRunEnabledInvokesListenAndBlocksUntilCancel: the
// happy-path K2 test. Run on an Enabled=true Transport
// calls listenFunc, starts the accept loop, blocks until
// ctx is cancelled, then returns nil. The listener
// remains in place after Run returns (cancellation
// tears down the loop but the *quic.Listener field is
// not explicitly cleared by Run — a Close / shutdown
// method would be the right place to clear it, and
// that is a future flow task).
//
// This test uses the real defaultListenFunc (the
// production quic.ListenAddr path), so it IS a real
// network test (it binds 127.0.0.1:0). The
// "run-test-in-parallel" warning is fine: each test
// binds a different port (the OS picks 0).
func TestRunEnabledInvokesListenAndBlocksUntilCancel(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(dir, "node.key"),
		KnownNodesPath: filepath.Join(dir, "known-nodes"),
		Listen:         "127.0.0.1:0", // OS-picked port
		// Decision S2 makes this fixture valid only if the secret is present.
		// The test itself verifies listener construction and cancellation, not
		// secret validation, so the shared valid constant keeps it focused.
		PairingSecret: testPairingSecret,
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(valid Config) returned %v", err)
	}

	// Sanity: the production listenFunc is in place
	// (New sets it). We do NOT override it — this
	// test exercises the real listener-construction
	// path, not a spy.
	if tr.listenFunc == nil {
		t.Fatal("New left listenFunc nil; production wire-up requires defaultListenFunc")
	}

	ctx, cancel := context.WithCancel(context.Background())

	// Run blocks. We drive it from a goroutine so the
	// test can cancel ctx and wait for the return.
	runDone := make(chan error, 1)
	go func() {
		runDone <- tr.Run(ctx)
	}()

	// Wait briefly for Run to bind the listener and
	// start the accept loop. The OS-pick of port 0
	// resolves within milliseconds on a healthy system;
	// 200ms is a generous upper bound that catches
	// real bugs (e.g. listenFunc returns an error)
	// without being flaky on slow CI.
	deadline := time.Now().Add(200 * time.Millisecond)
	var ln *quic.Listener
	for time.Now().Before(deadline) {
		tr.listenerMu.Lock()
		ln = tr.listener
		tr.listenerMu.Unlock()
		if ln != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ln == nil {
		cancel()
		<-runDone
		t.Fatal("Run(enabled) did not populate Transport.listener within 200ms; listenFunc may have failed silently")
	}

	// Cancel ctx; Run should return nil. The accept
	// loop's ctx-cancel path closes the listener, so
	// we expect the listener to be Closed but not nil
	// (Run does not clear the field on cancel).
	cancel()

	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run(enabled) returned %v on cancel; expected nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run(enabled) did not return within 2s of ctx cancel")
	}
}

// ========================== Flow 004 Group B — send-half scaffolding ====

// TestRunPopulatesAndClearsRoster is the B1 lifecycle test: Run
// populates t.roster (keyed by Host) right after building the R1
// roster slice, and clears it back to nil on return. The test does
// NOT exercise a real dial (that is B4/T2's job) — it only asserts the
// roster's presence/absence at the three lifecycle points SendToPeer
// cares about: before Run, during Run, after Run returns.
func TestRunPopulatesAndClearsRoster(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.Peers = []PeerConfig{
		{Host: "peer-a.example:4097", Fingerprint: ""},
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(cfg) returned error: %v", err)
	}

	// Before Run: nil (already pinned by TestNewTransportHasNilRoster,
	// re-asserted here for the full before/during/after narrative).
	tr.rosterMu.RLock()
	beforeRoster := tr.roster
	tr.rosterMu.RUnlock()
	if beforeRoster != nil {
		t.Fatalf("before Run: roster = %v, want nil", beforeRoster)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- tr.Run(ctx)
	}()

	// Poll for the roster to appear — Run does listener setup
	// before populating the roster, so a fixed sleep would be
	// either flaky (too short) or slow (too long). 200ms mirrors
	// the listener-bind poll pattern used elsewhere in this file.
	deadline := time.Now().Add(200 * time.Millisecond)
	var duringRoster map[string]*Peer
	for time.Now().Before(deadline) {
		tr.rosterMu.RLock()
		duringRoster = tr.roster
		tr.rosterMu.RUnlock()
		if duringRoster != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if duringRoster == nil {
		cancel()
		<-runDone
		t.Fatal("Run did not populate Transport.roster within 200ms")
	}
	if p, ok := duringRoster["peer-a.example:4097"]; !ok || p == nil {
		cancel()
		<-runDone
		t.Fatalf("during Run: roster = %v, want key %q -> non-nil *Peer", duringRoster, "peer-a.example:4097")
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run returned %v on cancel; expected nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s of ctx cancel")
	}

	tr.rosterMu.RLock()
	afterRoster := tr.roster
	tr.rosterMu.RUnlock()
	if afterRoster != nil {
		t.Errorf("after Run returns: roster = %v, want nil", afterRoster)
	}
}

// TestRunReturnsAfterPeersExit proves that Run's shutdown actually
// waits for every peer goroutine to exit (Decision 2 of Flow 004,
// HP-B1) rather than returning as soon as ctx is cancelled. A
// configured peer (unreachable host, real dial path — no fake dialer
// injection point exists in Run, see HP-A1/B1) is enough: Run must not
// return before that peer's goroutine has observed ctx.Done() and
// peer.run has itself returned.
//
// The proof has two halves. Asserting only "Run returns within N
// seconds" would not prove Decision 2 — the pre-HP-B1 shape (Run
// returns on cancel while a peer is still running) satisfies that, so
// the test asserts the mechanism instead:
//   - half 1: the peer goroutine really reached peer.run. The roster
//     map is populated before any peer goroutine is spawned, so
//     "roster != nil" alone is not evidence of a running peer;
//     peerStateIdle is the zero value and only peer.run moves it,
//     hence the state poll below.
//   - half 2: after Run returned, joining the peer goroutines is
//     already complete — a Run that returned without joining peers
//     would still have a peer pending and this Wait would block.
func TestRunReturnsAfterPeersExit(t *testing.T) {
	dir := t.TempDir()
	host := "127.0.0.1:1" // unroutable: dial fails fast, peer backs off
	cfg := validConfig(t, dir)
	cfg.Peers = []PeerConfig{
		{Host: host, Fingerprint: ""},
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(cfg) returned error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- tr.Run(ctx)
	}()

	// Half 1 — poll until the peer goroutine is inside peer.run (same
	// poll pattern as TestRunPopulatesAndClearsRoster). Without this
	// the test could cancel before any peer started, and a Run that
	// never joins peers would pass.
	deadline := time.Now().Add(1 * time.Second)
	var p *Peer
	for time.Now().Before(deadline) {
		tr.rosterMu.RLock()
		p = tr.roster[host]
		tr.rosterMu.RUnlock()
		if p != nil && p.State() != peerStateIdle {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if p == nil || p.State() == peerStateIdle {
		cancel()
		<-runDone
		t.Fatal("peer goroutine did not reach peer.run within 1s — nothing to prove")
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run returned %v on cancel; expected nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5s of ctx cancel — peerWG.Wait() may be stuck")
	}

	// Half 2 — the join already happened before Run returned. Reaching
	// this Wait from the test side is possible precisely because
	// peerWG is the shape Decision 2 requires: in the buggy shape the
	// peer is still dialing/backing off here and this select reports
	// the failure instead.
	peerExited := make(chan struct{})
	go func() {
		tr.peerWG.Wait()
		close(peerExited)
	}()
	select {
	case <-peerExited:
		t.Log("peer goroutine joined before Run returned")
	case <-time.After(200 * time.Millisecond):
		t.Fatal("Run returned while a peer goroutine was still running")
	}
}

// TestRunJoinsHeartbeatLoopBeforeReturning is the HP-B2b guard: Run must
// join the heartbeat goroutine through t.peerWG, so a caller observing
// Run's return is guaranteed that heartbeatLoop has already exited.
// Without the join, a still-running heartbeatLoop can read the
// package-level heartbeatInterval var while a later test mutates it — the
// -race failure this test prevents.
func TestRunJoinsHeartbeatLoopBeforeReturning(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	// No peers configured — heartbeatLoop starts regardless and is the
	// only background goroutine Run spawns besides acceptLoop (which
	// has its own close-on-cancel path, not peerWG).

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(cfg) returned error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- tr.Run(ctx)
	}()

	time.Sleep(50 * time.Millisecond) // let Run reach its blocking select
	cancel()

	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run returned %v on cancel; expected nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s of ctx cancel")
	}

	// If heartbeatLoop were still running (the HP-B2b bug), this Wait
	// would still see it as a pending peerWG entry and could race with
	// it exiting — but it must never need to actually wait: Run's own
	// return already implies peerWG is at zero, so this completes
	// immediately. A long wait here is itself evidence of the bug this
	// test guards against.
	waitDone := make(chan struct{})
	go func() {
		tr.peerWG.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("peerWG.Wait() still blocked after Run returned — heartbeatLoop was not joined")
	}
}

// TestRunReturnsWithBlockedDialInFlight proves that cancelling Run's
// ctx while a peer is mid-dial interrupts that dial promptly, instead
// of Run's shutdown blocking in peerWG.Wait() until the dial's own
// handshake bound elapses. No fake-dialer injection point exists in
// Run (it is hardwired to t.Dial), so this drives the real dial path
// against a hermetic local black hole: a UDP socket bound on loopback
// and never read, so the peer's Initial packets are never answered
// and quic.DialAddr stays in flight.
//
// Deviation from the brief, recorded here: Config has no
// HandshakeTimeout field, so the brief's cfg.HandshakeTimeout line was
// dropped rather than added to Config (that is a different task). The
// effective dial bound is quic-go's DefaultHandshakeIdleTimeout = 5s,
// which buildQUICConfig does not override — the package-level
// handshakeTimeout var bounds runMutualChallenge, not quic.DialAddr.
// The test's own 2s bound is strictly below that 5s, so a dial left to
// run to its own timeout cannot land inside the window: only ctx
// cancellation can end the goroutine here. The bound is also measured
// after the state poll, not after a fixed sleep, so the dial is
// provably in flight when cancel fires.
func TestRunReturnsWithBlockedDialInFlight(t *testing.T) {
	dir := t.TempDir()

	// The black hole is an unread UDP socket: nothing answers the peer,
	// so its handshake cannot complete. Loopback keeps the test
	// independent of external routing, firewalls and CI networks.
	sink, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("net.ListenUDP: %v", err)
	}
	defer func() {
		if err := sink.Close(); err != nil {
			t.Errorf("close sink: %v", err)
		}
	}()
	host := sink.LocalAddr().String()

	cfg := validConfig(t, dir)
	cfg.Peers = []PeerConfig{
		{Host: host, Fingerprint: ""},
	}

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(cfg) returned error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- tr.Run(ctx)
	}()

	// Poll for the peer goroutine to be inside the dialer. peerStateDialing
	// is set before dialer.Dial is called and held for the whole
	// handshake, so observing it proves a dial is in flight — a fixed
	// sleep would not, and the test's bound is only meaningful when the
	// dial is actually running.
	deadline := time.Now().Add(1 * time.Second)
	var p *Peer
	for time.Now().Before(deadline) {
		tr.rosterMu.RLock()
		p = tr.roster[host]
		tr.rosterMu.RUnlock()
		if p != nil && p.State() == peerStateDialing {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if p == nil || p.State() != peerStateDialing {
		cancel()
		<-runDone
		t.Fatal("peer goroutine did not reach a dial within 1s — nothing to prove")
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("Run returned %v on cancel; expected nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return within 2s of ctx cancel while a dial was in flight")
	}

	// The dial must have been ended by cancellation, which means the
	// peer goroutine had already returned when Run returned — otherwise
	// the join in the deferred shutdown block is still waiting on it.
	peerExited := make(chan struct{})
	go func() {
		tr.peerWG.Wait()
		close(peerExited)
	}()
	select {
	case <-peerExited:
		t.Log("peer goroutine exited on ctx cancel, before Run returned")
	case <-time.After(200 * time.Millisecond):
		t.Fatal("Run returned while the in-flight dial was still running")
	}
}

// TestNewTransportHasNilRoster verifies the B0 zero-value contract: a
// freshly constructed Transport (before Run is ever called) has a nil
// roster map. This is the property SendToPeer relies on to distinguish
// "never started" (nil map -> ErrTransportNotRunning) from "started but
// this host is not configured" (non-nil map, missing key ->
// ErrUnknownPeer).
func TestNewTransportHasNilRoster(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)

	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New(validConfig) returned error: %v", err)
	}

	tr.rosterMu.RLock()
	roster := tr.roster
	tr.rosterMu.RUnlock()

	if roster != nil {
		t.Errorf("New(...).roster = %v, want nil (populated only by Run)", roster)
	}
}

// TestSendJobRoundTrip is the B0 struct sanity test: a sendJob's ackCh
// is buffered (capacity 1) so a send to it never blocks even if nobody
// is reading yet — the property sendLoop's error-reporting path relies
// on when SendToPeer's caller has already returned via ctx cancellation.
func TestSendJobRoundTrip(t *testing.T) {
	job := sendJob{
		frame: &pb.Frame{ProtocolVersion: CurrentProtocolVersion},
		ackCh: make(chan error, 1),
	}

	// Non-blocking send: if ackCh were unbuffered this would
	// deadlock the test (nobody is reading concurrently).
	job.ackCh <- ErrPeerUnavailable

	select {
	case err := <-job.ackCh:
		if !errors.Is(err, ErrPeerUnavailable) {
			t.Errorf("job.ackCh delivered %v, want ErrPeerUnavailable", err)
		}
	default:
		t.Fatal("job.ackCh did not deliver the buffered send")
	}
}

// TestSendHalfSentinelErrors pins the exact error strings of the Flow
// 004 send-half sentinel errors so a future accidental rewording is
// caught by a test diff instead of silently breaking any
// errors.Is-based caller logic (which does not care about the string,
// but operators grepping logs do).
func TestSendHalfSentinelErrors(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{ErrTransportNotRunning, "transport: SendToPeer: transport is not running"},
		{ErrUnknownPeer, "transport: SendToPeer: unknown peer host"},
		{ErrPeerUnavailable, "transport: SendToPeer: peer is not connected"},
		{ErrPeerBufferFull, "transport: SendToPeer: peer send buffer is full"},
	}
	for _, c := range cases {
		if c.err.Error() != c.want {
			t.Errorf("error string = %q, want %q", c.err.Error(), c.want)
		}
	}
}

// TestSendToPeerNotRunning is the B5 case (a): calling SendToPeer
// before Run has ever populated the roster returns
// ErrTransportNotRunning, not a nil-map lookup miss.
func TestSendToPeerNotRunning(t *testing.T) {
	dir := t.TempDir()
	tr, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = tr.SendToPeer(context.Background(), "peer-a.example:4097", &pb.Frame{})
	if !errors.Is(err, ErrTransportNotRunning) {
		t.Errorf("SendToPeer before Run = %v, want ErrTransportNotRunning", err)
	}
}

// TestSendToPeerUnknownHost is the B5 case (b): a roster that IS
// populated (Run has started) but does not contain peerHost returns
// ErrUnknownPeer. The test injects the roster map directly (same-
// package field access) rather than starting a real Run, since B5's
// contract at this layer is "roster lookup", independent of how the
// roster got populated (B1's job).
func TestSendToPeerUnknownHost(t *testing.T) {
	dir := t.TempDir()
	tr, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{
		"known.example:4097": NewPeer(PeerConfig{Host: "known.example:4097"}),
	}
	tr.rosterMu.Unlock()

	err = tr.SendToPeer(context.Background(), "unknown.example:4097", &pb.Frame{})
	if !errors.Is(err, ErrUnknownPeer) {
		t.Errorf("SendToPeer(unknown host) = %v, want ErrUnknownPeer", err)
	}
}

// TestSendToPeerBackoffUnavailable is the B5 case (c): a peer present
// in the roster but with a nil sendCh (idle / dialing / backing off —
// peer.run has not published a live conn) returns ErrPeerUnavailable.
func TestSendToPeerBackoffUnavailable(t *testing.T) {
	dir := t.TempDir()
	tr, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	p := NewPeer(PeerConfig{Host: "backoff.example:4097"})
	// p.lanes is nil by construction (NewPeer's zero value) — this
	// is exactly the "idle/backoff" state B5 must reject.
	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{"backoff.example:4097": p}
	tr.rosterMu.Unlock()

	err = tr.SendToPeer(context.Background(), "backoff.example:4097", &pb.Frame{})
	if !errors.Is(err, ErrPeerUnavailable) {
		t.Errorf("SendToPeer(nil lanes) = %v, want ErrPeerUnavailable", err)
	}
}

// TestSendToPeerBufferFull is the B5 case (d): a peer whose lane is
// connected but saturated (sendBufferSize jobs already queued, nobody
// draining) returns ErrPeerBufferFull rather than blocking. The test
// constructs the "" lane directly (capacity sendBufferSize, matching
// laneKeyForFrame's default for a frame with no EventForward body) and
// fills it without a real sendLaneLoop goroutine — B5's contract is
// "the channel send is non-blocking with a default case", independent
// of whether something is on the other end draining it (that is B4's
// job).
func TestSendToPeerBufferFull(t *testing.T) {
	dir := t.TempDir()
	tr, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	p := NewPeer(PeerConfig{Host: "full.example:4097"})
	ch := make(chan sendJob, sendBufferSize)
	for i := 0; i < sendBufferSize; i++ {
		ch <- sendJob{frame: &pb.Frame{}, ackCh: make(chan error, 1)}
	}
	p.sendMu.Lock()
	p.lanes = map[string]chan sendJob{"": ch}
	p.sendMu.Unlock()

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{"full.example:4097": p}
	tr.rosterMu.Unlock()

	err = tr.SendToPeer(context.Background(), "full.example:4097", &pb.Frame{})
	if !errors.Is(err, ErrPeerBufferFull) {
		t.Errorf("SendToPeer(full buffer) = %v, want ErrPeerBufferFull", err)
	}
}

// TestSendToPeerLaneIsolation is the per-queue_name isolation fix's
// core proof (post-Group-B review): two TransportQueue-style streams
// with different queue_names targeting the SAME peer no longer share
// one buffer. Saturating "q1"'s lane (pre-filled, no goroutine
// draining it — a deliberately "orphaned" lane, distinct from q2's
// which gets a real, working sendLaneLoop over a real loopback conn)
// must NOT prevent a send on "q2" from succeeding — before this fix,
// both streams funnelled through one shared 100-slot channel and q1's
// saturation would have made q2's SendToPeer return ErrPeerBufferFull
// too, even though q2's own traffic was light.
//
// Uses a real loopback conn (not a nil placeholder) for q2's lane
// because laneFor spawns sendLaneLoop unconditionally on first use —
// a nil conn would nil-deref inside that goroutine the moment q2's
// frame is delivered to it, which is not a scenario production code
// can reach (peer.run always publishes conn/lanes/connCtx/connDbg
// together in one critical section) and would just be a test-harness
// bug, not a real finding.
func TestSendToPeerLaneIsolation(t *testing.T) {
	clientConn, _, cleanup := setupSendHalfLoopback(t)
	defer cleanup()

	dir := t.TempDir()
	tr, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	p := NewPeer(PeerConfig{Host: "shared.example:4097"})
	q1Ch := make(chan sendJob, sendBufferSize)
	for i := 0; i < sendBufferSize; i++ {
		q1Ch <- sendJob{frame: &pb.Frame{}, ackCh: make(chan error, 1)}
	}
	connCtx, connCancel := context.WithCancel(context.Background())
	defer connCancel()
	p.sendMu.Lock()
	p.conn = clientConn
	p.connCtx = connCtx
	p.connDbg = discardPeerDebugLogger{}
	// "q1" is pre-saturated with no drain goroutine (isolated failure
	// mode under test — orphaned on purpose). "q2" is deliberately
	// ABSENT from the map: laneFor must be able to create it lazily,
	// with its own real sendLaneLoop, even though another lane on
	// the same Peer is already full, proving the two lanes do not
	// share capacity or a creation-time lock that a stuck lane could
	// hold.
	p.lanes = map[string]chan sendJob{"q1": q1Ch}
	p.sendMu.Unlock()

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{"shared.example:4097": p}
	tr.rosterMu.Unlock()

	q1Frame := &pb.Frame{Body: &pb.Frame_EventForward{EventForward: &pb.EventForward{QueueName: "q1"}}}
	if err := tr.SendToPeer(context.Background(), "shared.example:4097", q1Frame); !errors.Is(err, ErrPeerBufferFull) {
		t.Fatalf("SendToPeer(q1, saturated) = %v, want ErrPeerBufferFull (test setup invariant)", err)
	}

	// q2 gets a real, working sendLaneLoop (real conn) — its frame
	// should be accepted onto its own fresh lane and actually
	// delivered, unaffected by q1's saturation.
	q2Frame := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body:            &pb.Frame_EventForward{EventForward: &pb.EventForward{QueueName: "q2", Payload: []byte("isolated")}},
	}
	if err := tr.SendToPeer(context.Background(), "shared.example:4097", q2Frame); err != nil {
		t.Fatalf("SendToPeer(q2) = %v, want nil (q1's saturation must not leak into q2's lane)", err)
	}

	// Confirm q2 really did get its OWN lane, distinct from q1's.
	p.sendMu.Lock()
	q2Ch, ok := p.lanes["q2"]
	q1ChAfter := p.lanes["q1"]
	p.sendMu.Unlock()
	if !ok {
		t.Fatal("laneFor did not create a \"q2\" lane")
	}
	if q2Ch == q1ChAfter {
		t.Fatal("\"q1\" and \"q2\" resolved to the SAME channel — isolation is broken")
	}
	if len(q1ChAfter) != sendBufferSize {
		t.Errorf("q1 lane len = %d, want unchanged at %d (q2 traffic must not drain q1's lane)", len(q1ChAfter), sendBufferSize)
	}
}

// TestSendToPeerCtxCancel is the B5 case (f): if ctx is cancelled
// while SendToPeer is waiting on job.ackCh (the job was accepted onto
// its lane but nothing ever acks it — simulating a sendLaneLoop that
// is stuck or simply has not gotten to this job yet), SendToPeer
// returns ctx.Err() rather than blocking forever.
func TestSendToPeerCtxCancel(t *testing.T) {
	dir := t.TempDir()
	tr, err := New(validConfig(t, dir))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	p := NewPeer(PeerConfig{Host: "stuck.example:4097"})
	// Capacity 1, nobody draining — SendToPeer's own send onto the
	// "" lane succeeds (buffer has room), but nothing ever writes to
	// job.ackCh, so the ctx-cancel branch is what must fire.
	p.sendMu.Lock()
	p.lanes = map[string]chan sendJob{"": make(chan sendJob, 1)}
	p.sendMu.Unlock()

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{"stuck.example:4097": p}
	tr.rosterMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- tr.SendToPeer(ctx, "stuck.example:4097", &pb.Frame{})
	}()

	// Give SendToPeer a moment to reach the ackCh select before
	// cancelling — a race where cancel fires before SendToPeer
	// even starts is still correct (ctx.Err() is set immediately),
	// so this is a robustness sleep, not a correctness dependency.
	time.Sleep(10 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("SendToPeer after ctx cancel = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SendToPeer did not return within 2s of ctx cancel")
	}
}

// TestSendToPeerEndToEndLoopback is the B5 case (e): the full happy
// path over a real loopback QUIC connection, exercising SendToPeer ->
// sendLaneLoop -> OpenUniStreamSync -> wire -> the peer's
// AcceptUniStream, with the roster populated exactly as Run would
// (rather than direct field injection, unlike the error-path tests
// above — this is the one test that proves B1+B2+B3+B4+B5 compose
// correctly end to end).
func TestSendToPeerEndToEndLoopback(t *testing.T) {
	clientConn, serverConn, cleanup := setupSendHalfLoopback(t)
	defer cleanup()

	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	p := NewPeer(PeerConfig{Host: "loopback-peer"})
	connCtx, connCancel := context.WithCancel(context.Background())
	defer connCancel()
	p.sendMu.Lock()
	p.conn = clientConn
	// Empty, ready-to-populate lanes map — matching what peer.run
	// publishes right after a successful dial. laneFor (invoked by
	// SendToPeer below) lazily creates the actual lane channel AND
	// spawns its sendLaneLoop goroutine on first use, exactly as
	// production does; this test does not need to pre-create or
	// hand-spawn anything.
	p.lanes = make(map[string]chan sendJob)
	p.connCtx = connCtx
	p.connDbg = discardPeerDebugLogger{}
	p.sendMu.Unlock()

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{"loopback-peer": p}
	tr.rosterMu.Unlock()

	frame := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_EventForward{
			EventForward: &pb.EventForward{
				QueueName: "edge-raw",
				EventKind: pb.EventKind_RAW_LINE,
				Payload:   []byte("end-to-end via SendToPeer"),
			},
		},
	}

	if err := tr.SendToPeer(context.Background(), "loopback-peer", frame); err != nil {
		t.Fatalf("SendToPeer: %v", err)
	}

	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer acceptCancel()
	stream, err := serverConn.AcceptUniStream(acceptCtx)
	if err != nil {
		t.Fatalf("serverConn.AcceptUniStream: %v", err)
	}
	raw, err := readFrame(stream)
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	decoded, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	ef, ok := decoded.Body.(*pb.Frame_EventForward)
	if !ok {
		t.Fatalf("decoded.Body = %T, want *pb.Frame_EventForward", decoded.Body)
	}
	if string(ef.EventForward.Payload) != "end-to-end via SendToPeer" {
		t.Errorf("EventForward.Payload = %q, want %q", ef.EventForward.Payload, "end-to-end via SendToPeer")
	}
}

// ========================== Flow 004 Group C — receive router ====

// captureInboundHandler is a C1 test double: records every frame it
// receives so a test can assert exactly what the router delivered.
type captureInboundHandler struct {
	mu     sync.Mutex
	frames []*pb.Frame
}

func (h *captureInboundHandler) HandleInbound(frame *pb.Frame) error {
	h.mu.Lock()
	h.frames = append(h.frames, frame)
	h.mu.Unlock()
	return nil
}

func (h *captureInboundHandler) received() []*pb.Frame {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*pb.Frame, len(h.frames))
	copy(out, h.frames)
	return out
}

// TestRegisterInboundQueueRoundTrip is the C1 happy path: register
// then lookupInbound returns the same handler.
func TestRegisterInboundQueueRoundTrip(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := &captureInboundHandler{}

	if err := tr.RegisterInboundQueue("edge-raw", h); err != nil {
		t.Fatalf("RegisterInboundQueue: %v", err)
	}
	got := tr.lookupInbound("edge-raw")
	if got != InboundHandler(h) {
		t.Errorf("lookupInbound(%q) = %v, want %v", "edge-raw", got, h)
	}
}

// TestRegisterInboundQueueDuplicateErrors is the C1 duplicate-name
// case: a second registration under the same name is rejected rather
// than silently overwriting the first (which would make frames meant
// for the first registrant vanish into the second).
func TestRegisterInboundQueueDuplicateErrors(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := tr.RegisterInboundQueue("edge-raw", &captureInboundHandler{}); err != nil {
		t.Fatalf("first RegisterInboundQueue: %v", err)
	}
	err = tr.RegisterInboundQueue("edge-raw", &captureInboundHandler{})
	if !errors.Is(err, ErrAlreadyRegistered) {
		t.Errorf("second RegisterInboundQueue = %v, want ErrAlreadyRegistered", err)
	}
}

// TestDeregisterInboundQueueRemovesHandler is the C1 teardown path:
// after DeregisterInboundQueue, lookupInbound returns nil for that
// name. DeregisterInboundQueue on a never-registered name is a no-op
// (idempotent teardown).
func TestDeregisterInboundQueueRemovesHandler(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := tr.RegisterInboundQueue("edge-raw", &captureInboundHandler{}); err != nil {
		t.Fatalf("RegisterInboundQueue: %v", err)
	}

	tr.DeregisterInboundQueue("edge-raw")
	if got := tr.lookupInbound("edge-raw"); got != nil {
		t.Errorf("lookupInbound after Deregister = %v, want nil", got)
	}

	// Idempotent: deregistering an unknown name must not panic.
	tr.DeregisterInboundQueue("never-registered")
}

// TestLookupInboundBeforeAnyRegistration is the C1 lazy-init edge:
// lookupInbound on a fresh Transport (inbound map still nil) returns
// nil rather than panicking on a nil-map read.
func TestLookupInboundBeforeAnyRegistration(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := tr.lookupInbound("anything"); got != nil {
		t.Errorf("lookupInbound before any registration = %v, want nil", got)
	}
}

// TestRegisterInboundQueueWorksBeforeRun is the C1 lifecycle-
// independence contract: unlike roster (Run-scoped), inbound
// registration works whether or not Run has ever been called — a
// TransportQueue may be constructed by the product bootstrap before
// or after transport.Run starts.
func TestRegisterInboundQueueWorksBeforeRun(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// No Run call at all — roster stays nil (SendToPeer would
	// reject), but RegisterInboundQueue must still succeed.
	if err := tr.RegisterInboundQueue("edge-raw", &captureInboundHandler{}); err != nil {
		t.Errorf("RegisterInboundQueue before Run = %v, want nil", err)
	}
}

// TestInboundRouterConcurrentAccess is the C1 race-free contract:
// concurrent RegisterInboundQueue (distinct names), lookupInbound, and
// DeregisterInboundQueue calls do not race. Run under -race.
func TestInboundRouterConcurrentAccess(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("queue-%d", i)
			_ = tr.RegisterInboundQueue(name, &captureInboundHandler{})
			_ = tr.lookupInbound(name)
			tr.DeregisterInboundQueue(name)
		}()
	}
	wg.Wait()
}

// TestRecordUnknownQueueDropCountsAndRateLimitsWarn is the C1a
// contract: every call increments the per-name counter, but the WARN
// log is emitted at most once per unknownQueueWarnInterval — verified
// here by monkey-patching the interval down to something a test can
// wait out without a real 30s sleep... actually, we drive the rate
// limit via the recorded unknownQueueWarnAt timestamp directly
// (same-package field access) rather than sleeping, so the test stays
// fast and deterministic.
func TestRecordUnknownQueueDropCountsAndRateLimitsWarn(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	log := &captureLogger{}
	tr = tr.WithLogger(log)

	for i := 0; i < 5; i++ {
		tr.recordUnknownQueueDrop("typo")
	}

	drops := tr.UnknownQueueDrops()
	if drops["typo"] != 5 {
		t.Errorf("UnknownQueueDrops()[%q] = %d, want 5", "typo", drops["typo"])
	}
	if len(log.warnings) != 1 {
		t.Fatalf("len(log.warnings) = %d, want exactly 1 (rate-limited)", len(log.warnings))
	}

	// Rewind the rate-limit clock past the interval (same-package
	// field access — the deterministic alternative to a real sleep)
	// and confirm the 6th call emits a second WARN.
	tr.inboundMu.Lock()
	tr.unknownQueueWarnAt["typo"] = time.Now().Add(-unknownQueueWarnInterval - time.Second)
	tr.inboundMu.Unlock()

	tr.recordUnknownQueueDrop("typo")
	drops = tr.UnknownQueueDrops()
	if drops["typo"] != 6 {
		t.Errorf("UnknownQueueDrops()[%q] = %d, want 6", "typo", drops["typo"])
	}
	if len(log.warnings) != 2 {
		t.Errorf("len(log.warnings) = %d, want 2 after rate-limit window elapsed", len(log.warnings))
	}
}

// ========================== Flow 004 Group D — heartbeat sender ====

// TestHeartbeatLoopSendsFrames is the D5 happy path: heartbeatLoop
// sends a Heartbeat frame to every peer in its roster on each tick.
// The test shrinks the package-level heartbeatInterval var (the
// established same-package test-injection pattern peer.go's backoff
// fields already use) so it does not need to wait out the real 10s
// production interval. Verification reads the raw wire frame directly
// (no router involved — routerTelemetryHandler intentionally has no
// consumer for Heartbeat, see its type doc) via AcceptUniStream, the
// same primitive TestSendLoopDeliversFrame (B4) uses.
func TestHeartbeatLoopSendsFrames(t *testing.T) {
	clientConn, serverConn, cleanup := setupSendHalfLoopback(t)
	defer cleanup()

	original := heartbeatInterval
	heartbeatInterval = 20 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = original })

	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	p := NewPeer(PeerConfig{Host: "loopback-peer"})
	connCtx, connCancel := context.WithCancel(context.Background())
	defer connCancel()
	p.sendMu.Lock()
	p.conn = clientConn
	// Empty, ready-to-populate lanes map, matching peer.run's post-
	// dial publish. Heartbeat frames have no EventForward body, so
	// laneKeyForFrame routes them to the "" lane, which laneFor (via
	// heartbeatLoop -> SendToPeer) creates lazily on first use — no
	// manual channel or goroutine needed here.
	p.lanes = make(map[string]chan sendJob)
	p.connCtx = connCtx
	p.connDbg = discardPeerDebugLogger{}
	p.sendMu.Unlock()

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{"loopback-peer": p}
	tr.rosterMu.Unlock()

	heartbeatCtx, heartbeatCancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	go func() {
		tr.heartbeatLoop(heartbeatCtx)
		close(loopDone)
	}()

	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer acceptCancel()
	stream, err := serverConn.AcceptUniStream(acceptCtx)
	if err != nil {
		t.Fatalf("serverConn.AcceptUniStream: %v", err)
	}
	raw, err := readFrame(stream)
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	decoded, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	hb, ok := decoded.Body.(*pb.Frame_Heartbeat)
	if !ok {
		t.Fatalf("decoded.Body = %T, want *pb.Frame_Heartbeat", decoded.Body)
	}
	if hb.Heartbeat.SenderNodeId != tr.Identity().Fingerprint() {
		t.Errorf("Heartbeat.SenderNodeId = %q, want %q", hb.Heartbeat.SenderNodeId, tr.Identity().Fingerprint())
	}
	if decoded.ProtocolVersion != CurrentProtocolVersion {
		t.Errorf("Heartbeat frame ProtocolVersion = %d, want %d", decoded.ProtocolVersion, CurrentProtocolVersion)
	}

	// ctx cancel stops the ticker; the goroutine must return
	// (leak-free), verified by waiting on loopDone rather than just
	// trusting the cancel call.
	heartbeatCancel()
	select {
	case <-loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeatLoop did not return within 2s of ctx cancel (goroutine leak)")
	}
}

// TestHeartbeatLoopSkipsUnavailablePeerSilently is the D5 "best
// effort" contract: a peer with no live sendCh (idle/backoff — the
// same state TestSendToPeerBackoffUnavailable exercises directly on
// SendToPeer) does not make heartbeatLoop panic, error, or block; the
// tick is simply skipped for that peer and the loop continues.
func TestHeartbeatLoopSkipsUnavailablePeerSilently(t *testing.T) {
	original := heartbeatInterval
	heartbeatInterval = 20 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = original })

	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// p.lanes is nil by construction — SendToPeer will return
	// ErrPeerUnavailable for every tick. The peer is published through the
	// live roster map (HP-B2: heartbeatLoop reads t.roster on each tick,
	// it no longer takes a snapshot argument).
	p := NewPeer(PeerConfig{Host: "offline-peer"})

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{"offline-peer": p}
	tr.rosterMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	go func() {
		tr.heartbeatLoop(ctx)
		close(loopDone)
	}()

	// Let a few ticks elapse — the goroutine must survive them
	// without panicking (the only real assertion here: no crash,
	// no deadlock).
	time.Sleep(80 * time.Millisecond)

	cancel()
	select {
	case <-loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeatLoop did not return within 2s of ctx cancel (goroutine leak)")
	}
}

// TestHeartbeatSeesPeerAddedAfterStart is the HP-B2 live-roster gate.
// It uses the existing wire-observation mechanism, not a send-counter:
// start heartbeatLoop while the roster is empty, add the test peer
// afterwards under rosterMu.Lock, then observe the first Heartbeat
// frame on the real loopback QUIC stream through AcceptUniStream and
// readFrame. This is the observable proof that heartbeatLoop does not
// freeze the roster at startup.
func TestHeartbeatSeesPeerAddedAfterStart(t *testing.T) {
	clientConn, serverConn, cleanup := setupSendHalfLoopback(t)
	defer cleanup()

	original := heartbeatInterval
	heartbeatInterval = 20 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = original })

	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	p := NewPeer(PeerConfig{Host: "added-after-start"})
	connCtx, connCancel := context.WithCancel(context.Background())
	defer connCancel()
	p.sendMu.Lock()
	p.conn = clientConn
	// Keep the same lane shape as the existing heartbeat test: laneFor
	// creates the Heartbeat lane lazily and sendLaneLoop writes one
	// length-prefixed wire frame. No artificial send counter is needed.
	p.lanes = make(map[string]chan sendJob)
	p.connCtx = connCtx
	p.connDbg = discardPeerDebugLogger{}
	p.sendMu.Unlock()

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{}
	tr.rosterMu.Unlock()

	heartbeatCtx, heartbeatCancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	started := make(chan struct{})
	go func() {
		close(started)
		tr.heartbeatLoop(heartbeatCtx)
		close(loopDone)
	}()

	select {
	case <-started:
	case <-time.After(1 * time.Second):
		t.Fatal("heartbeatLoop did not start within 1s")
	}

	tr.rosterMu.Lock()
	tr.roster[p.Host()] = p
	tr.rosterMu.Unlock()

	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer acceptCancel()
	stream, err := serverConn.AcceptUniStream(acceptCtx)
	if err != nil {
		heartbeatCancel()
		select {
		case <-loopDone:
		case <-time.After(2 * time.Second):
			t.Fatal("heartbeatLoop did not return within 2s after AcceptUniStream failure")
		}
		t.Fatalf("serverConn.AcceptUniStream: %v", err)
	}

	raw, err := readFrame(stream)
	heartbeatCancel()
	select {
	case <-loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeatLoop did not return within 2s of ctx cancel (goroutine leak)")
	}
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}

	decoded, err := DecodeFrame(raw)
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	hb, ok := decoded.Body.(*pb.Frame_Heartbeat)
	if !ok {
		t.Fatalf("decoded.Body = %T, want *pb.Frame_Heartbeat", decoded.Body)
	}
	if hb.Heartbeat.SenderNodeId != tr.Identity().Fingerprint() {
		t.Errorf("Heartbeat.SenderNodeId = %q, want %q", hb.Heartbeat.SenderNodeId, tr.Identity().Fingerprint())
	}
	if decoded.ProtocolVersion != CurrentProtocolVersion {
		t.Errorf("Heartbeat frame ProtocolVersion = %d, want %d", decoded.ProtocolVersion, CurrentProtocolVersion)
	}
}

// TestHeartbeatNoDeadlockWithConcurrentRosterWrites proves Decision 11
// of Flow 004 by exercising the actual lock-order invariant: heartbeatLoop
// must release rosterMu.RLock before any peer send path can need the
// same mutex. If the outer RLock were held across SendToPeer, a writer
// waiting for Lock() would wedge the loop, and this test would hit the
// bounded timeout instead of completing normally.
func TestHeartbeatNoDeadlockWithConcurrentRosterWrites(t *testing.T) {
	original := heartbeatInterval
	heartbeatInterval = 5 * time.Millisecond
	t.Cleanup(func() { heartbeatInterval = original })

	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	p := NewPeer(PeerConfig{Host: "race-peer"})

	tr.rosterMu.Lock()
	tr.roster = map[string]*Peer{"race-peer": p}
	tr.rosterMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	loopDone := make(chan struct{})
	go func() {
		tr.heartbeatLoop(ctx)
		close(loopDone)
	}()

	writerDone := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			tr.rosterMu.Lock()
			if tr.roster == nil {
				tr.roster = make(map[string]*Peer)
			}
			tr.roster["race-peer"] = p
			tr.rosterMu.Unlock()

			select {
			case <-ctx.Done():
				close(writerDone)
				return
			case <-time.After(time.Millisecond):
			}
		}
		close(writerDone)
	}()

	select {
	case <-writerDone:
		cancel()
		select {
		case <-loopDone:
		case <-time.After(2 * time.Second):
			t.Fatal("heartbeatLoop did not return within 2s after concurrent roster writes")
		}
	case <-time.After(5 * time.Second):
		cancel()
		select {
		case <-loopDone:
		case <-time.After(2 * time.Second):
			t.Fatal("heartbeatLoop did not return after deadlock timeout")
		}
		t.Fatal("concurrent roster writers deadlocked against heartbeatLoop")
	}
}

// TestHandleAcceptedConnRoutesEventForward is the C3 end-to-end
// integration test: a REAL server Transport.Listen (not bypassed, so
// handleAcceptedConn's rewritten dispatch is actually exercised) plus
// a real client SendToPeer delivers an EventForward frame to the
// server-side registered InboundHandler. This is the test that proves
// B (send-half) + C1/C1a (router storage) + C2 (dispatch logic) + C3
// (listener wiring) compose correctly — R3's listener-side follow-up,
// closed.
//
// A second frame for an unregistered queue_name is also sent, proving
// the unknown-queue path (C1a) is reachable through the same real
// listener path, not just through routerTelemetryHandler called
// directly (as TestRouterTelemetryHandlerUnregisteredQueueRecordsDrop
// already covers in isolation).
func TestHandleAcceptedConnRoutesEventForward(t *testing.T) {
	serverDir := t.TempDir()
	clientDir := t.TempDir()

	serverTr, err := New(validConfig(t, serverDir))
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	clientTr, err := New(validConfig(t, clientDir))
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	// Register the InboundHandler BEFORE any frame can possibly
	// arrive (Dial has not even started yet) — this keeps the test
	// deterministic rather than racing registration against
	// delivery.
	h := &captureInboundHandler{}
	if err := serverTr.RegisterInboundQueue("edge-raw", h); err != nil {
		t.Fatalf("RegisterInboundQueue: %v", err)
	}

	// NOTE: unlike the other Listen-based tests in this file, this test's
	// OWN body already cancels listenCtx and drains listenErrCh at the
	// very end (its explicit "Listen returns cleanly on cancel"
	// assertion — see below) — listenErrCh is a capacity-1 channel with
	// exactly one send, so t.Cleanup must NOT also wait on it here: a
	// second receive after the test body already drained the single
	// value would block forever. This is exactly the deadlock the
	// identical-looking fix in the OTHER Listen-based tests does not
	// have (they have no such explicit end-of-body drain).
	listenCtx, cancelListen := context.WithCancel(context.Background())
	listenErrCh := make(chan error, 1)
	go func() {
		listenErrCh <- serverTr.Listen(listenCtx)
	}()
	t.Cleanup(cancelListen)

	// Poll for the listener to bind (same pattern as
	// TestListenDialLoopbackHandshake).
	deadline := time.Now().Add(2 * time.Second)
	var addr *net.UDPAddr
	for time.Now().Before(deadline) {
		serverTr.listenerMu.Lock()
		ln := serverTr.listener
		serverTr.listenerMu.Unlock()
		if ln != nil {
			udp, ok := ln.Addr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("listener.Addr() is %T, want *net.UDPAddr", ln.Addr())
			}
			addr = udp
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if addr == nil {
		t.Fatal("server listener did not bind within 2s")
	}
	target := addr.String()

	clientConn, err := clientTr.Dial(context.Background(), PeerConfig{Host: target})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.CloseWithError(0, "test cleanup") })

	// Wire the client side's send-half by hand (same pattern as
	// TestSendToPeerEndToEndLoopback) — this test's focus is the
	// SERVER side's C3 wiring, so the client side is set up as
	// minimally as possible rather than running a full peer.run.
	// This test sends frames under two different queue_names below
	// ("edge-raw" and "no-such-queue"), so lanes must be created
	// lazily per frame (laneFor) rather than pre-wired to one fixed
	// channel/goroutine.
	p := NewPeer(PeerConfig{Host: target})
	connCtx, connCancel := context.WithCancel(context.Background())
	t.Cleanup(connCancel)
	p.sendMu.Lock()
	p.conn = clientConn
	p.lanes = make(map[string]chan sendJob)
	p.connCtx = connCtx
	p.connDbg = discardPeerDebugLogger{}
	p.sendMu.Unlock()

	clientTr.rosterMu.Lock()
	clientTr.roster = map[string]*Peer{target: p}
	clientTr.rosterMu.Unlock()

	// Registered-queue frame: must reach h.
	okFrame := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_EventForward{
			EventForward: &pb.EventForward{QueueName: "edge-raw", Payload: []byte("routed via C3")},
		},
	}
	if err := clientTr.SendToPeer(context.Background(), target, okFrame); err != nil {
		t.Fatalf("SendToPeer(registered queue): %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(h.received()) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	got := h.received()
	if len(got) != 1 {
		t.Fatalf("handler received %d frames within 5s, want 1", len(got))
	}
	ef, ok := got[0].Body.(*pb.Frame_EventForward)
	if !ok {
		t.Fatalf("received frame Body = %T, want *pb.Frame_EventForward", got[0].Body)
	}
	if string(ef.EventForward.Payload) != "routed via C3" {
		t.Errorf("payload = %q, want %q", ef.EventForward.Payload, "routed via C3")
	}

	// Unregistered-queue frame: must NOT reach h, and must bump the
	// server's unknown-queue drop counter — reachable through the
	// real listener path, not just a direct routerTelemetryHandler
	// call.
	badFrame := &pb.Frame{
		ProtocolVersion: CurrentProtocolVersion,
		Body: &pb.Frame_EventForward{
			EventForward: &pb.EventForward{QueueName: "no-such-queue", Payload: []byte("should drop")},
		},
	}
	if err := clientTr.SendToPeer(context.Background(), target, badFrame); err != nil {
		t.Fatalf("SendToPeer(unregistered queue): %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if serverTr.UnknownQueueDrops()["no-such-queue"] > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if drops := serverTr.UnknownQueueDrops()["no-such-queue"]; drops != 1 {
		t.Errorf("server UnknownQueueDrops()[%q] = %d, want 1", "no-such-queue", drops)
	}
	if got := h.received(); len(got) != 1 {
		t.Errorf("handler received %d frames after the unregistered-queue send, want still 1 (unaffected)", len(got))
	}

	// Teardown: cancel the listen ctx and confirm Listen returns
	// cleanly (goroutine leak-free — handleAcceptedConn's DispatchConn
	// call must observe ctx cancellation and exit, not hang).
	cancelListen()
	select {
	case err := <-listenErrCh:
		if err != nil {
			t.Errorf("Listen returned %v on cancel; want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Listen did not return within 2s of ctx cancel")
	}
}

// TestUnknownQueueDropsSnapshotIsACopy is the C1a isolation contract:
// UnknownQueueDrops returns independent int64 values, not shared
// pointers — mutating the returned map must not affect the transport's
// internal counters (or a future call's snapshot).
func TestUnknownQueueDropsSnapshotIsACopy(t *testing.T) {
	tr, err := New(validConfig(t, t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tr.recordUnknownQueueDrop("q1")

	snap := tr.UnknownQueueDrops()
	snap["q1"] = 9999
	snap["q2"] = 42

	fresh := tr.UnknownQueueDrops()
	if fresh["q1"] != 1 {
		t.Errorf("mutating a snapshot affected internal state: fresh[q1] = %d, want 1", fresh["q1"])
	}
	if _, ok := fresh["q2"]; ok {
		t.Error("mutating a snapshot injected a new key into internal state")
	}
}

// runtimeNumGoroutine returns runtime.NumGoroutine().
//
// The function is a thin indirection so a future test
// that needs to swap in a fake counter (e.g. for
// reproducible benchmarking) has a single point of
// override. The K2 goroutine-count tests call it via
// the wrapper rather than reaching into runtime
// directly, which keeps the test code uniform.
func runtimeNumGoroutine() int {
	return runtime.NumGoroutine()
}

// runtimeGosched yields the processor to allow other
// goroutines to run. The K2 goroutine-count tests call
// it before snapshotting runtime.NumGoroutine so the
// scheduler has a chance to reach a steady state. The
// call is intentionally NOT a sleep: a sleep would
// add flakiness on slow machines, whereas a single
// Gosched is a no-op on a quiet runtime and a useful
// "let the scheduler catch up" on a busy one.
func runtimeGosched() {
	runtime.Gosched()
}

// TestPeersReturnsIndependentCopy verifies Decision 13: Peers()
// returns a snapshot copy, not the internal slice. Mutating the
// returned slice must not affect Transport's internal state, and
// a later call must not reflect that mutation.
func TestPeersReturnsIndependentCopy(t *testing.T) {
	peers := []PeerConfig{
		{Host: "a"},
		{Host: "b"},
		{Host: "c"},
	}
	tr := &Transport{peers: peers}

	first := tr.Peers()
	if len(first) != len(peers) {
		t.Fatalf("Peers() returned %d peers, want %d", len(first), len(peers))
	}

	// Mutate the returned slice in place.
	first[0] = PeerConfig{Host: "mutated"}

	// A fresh call must return an independent snapshot: the
	// mutation above must not be visible, and the length must be
	// unchanged.
	second := tr.Peers()
	if len(second) != len(peers) {
		t.Fatalf("Peers() (2nd) returned %d peers, want %d", len(second), len(peers))
	}
	if second[0].Host == "mutated" {
		t.Errorf("Peers() (2nd) reflects the mutation of the 1st result — the slice is not independent")
	}
	if second[0].Host != peers[0].Host {
		t.Errorf("Peers() (2nd)[0].Host = %q, want %q (internal state untouched)", second[0].Host, peers[0].Host)
	}

	// The internal slice itself must be untouched too — Peers()
	// must not alias the backing array.
	if tr.peers[0].Host != peers[0].Host {
		t.Errorf("internal tr.peers[0].Host = %q, want %q — Peers() aliased the backing array", tr.peers[0].Host, peers[0].Host)
	}
}

// TestPeersConcurrentWithRosterLockNoRace exercises Peers()
// concurrently with a writer that rewrites t.peers under
// rosterMu (simulating the future AddPeer/RemovePeer path, which
// the brief models as a direct slice replacement). Run under
// -race: it must report no data race.
func TestPeersConcurrentWithRosterLockNoRace(t *testing.T) {
	tr := &Transport{peers: []PeerConfig{{Host: "a"}}}

	const (
		iterations = 500
		peersPer   = 4
	)

	// writer simulates AddPeer/RemovePeer: replace t.peers with a
	// fresh slice under rosterMu.Lock, exactly as the future
	// methods will.
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := 0; i < iterations; i++ {
			newSlice := make([]PeerConfig, peersPer)
			for j := range newSlice {
				newSlice[j] = PeerConfig{Host: fmt.Sprintf("p%d-%d", i, j)}
			}
			tr.rosterMu.Lock()
			tr.peers = newSlice
			tr.rosterMu.Unlock()
		}
	}()

	// reader calls Peers() in a tight loop.
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for i := 0; i < iterations; i++ {
			_ = tr.Peers()
		}
	}()

	// Bound the whole thing so a hang surfaces as a timeout, not
	// a silent pass.
	select {
	case <-writerDone:
	case <-time.After(30 * time.Second):
		t.Fatal("writer goroutine timed out — possible deadlock under rosterMu")
	}
	select {
	case <-readerDone:
	case <-time.After(30 * time.Second):
		t.Fatal("reader goroutine timed out — possible deadlock in Peers()")
	}
}

// TestPinnedPeerExemptFromTier2 is EV4 (Decision S8): a peer whose
// fingerprint is already pinned in the server's known-nodes store must not
// be put in the Tier 2 cooldown on reconnect. Tier 2 protects the challenge
// and dispatch path from sources that have no trusted identity, so counting
// a reconnect from an already-trusted fingerprint is wasted cost — the pin
// already proves the source.
//
// Setup: MaxAttemptsPerWindow = 1. The first completed handshake is within
// the threshold, every later one from the same source is over it. Before EV4
// the second dial would have been closed as "source in cooldown"; after EV4
// the pinned fingerprint is checked first, so the cooldown counter is never
// consulted for that peer.
//
// The pin must come from the server side (the accept loop), not the client
// side, so the test polls for it before the repeat dials — without that the
// test could pass by accident if the server had pinned nothing.
//
// Run (not Listen) is what the test drives: Tier 2 is wired into acceptLoop,
// which Run owns, while Listen's own accept loop does not call checkCooldown.
func TestPinnedPeerExemptFromTier2(t *testing.T) {
	serverDir, clientDir := t.TempDir(), t.TempDir()

	serverCfg := validConfig(t, serverDir)
	serverCfg.RateLimit = RateLimitConfig{
		MaxAttemptsPerWindow: 1,
		Window:               time.Second,
		CooldownDuration:     5 * time.Second,
	}

	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	clientTr, err := New(validConfig(t, clientDir))
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = serverTr.Run(runCtx)
	}()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})
	target := waitForListenerBind(t, serverTr, 2*time.Second).String()

	// Handshake 1 — within the threshold, so it is accepted normally and the
	// mutual challenge pins the client on the server. This is the prerequisite
	// the exemption depends on: no pin means no exemption.
	conn, err := clientTr.Dial(context.Background(), PeerConfig{Host: target})
	if err != nil {
		t.Fatalf("first handshake must be accepted: %v", err)
	}
	_ = conn.CloseWithError(0, "test cleanup")

	clientFP := clientTr.Identity().Fingerprint()

	// The server-side pin happens on the handleAcceptedConn goroutine, so it
	// is polled rather than assumed. If this loop times out the test has not
	// established the condition it is claiming to test.
	pinDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(pinDeadline) {
		if findHostPinnedTo(t, serverTr.KnownNodes(), clientFP) != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if findHostPinnedTo(t, serverTr.KnownNodes(), clientFP) == "" {
		t.Fatal("server did not pin the client fingerprint within 2s — exemption premise not established")
	}

	// Three repeat connections from the same source, all over the Tier 2
	// threshold. Pre-EV4 the first of these was closed by checkCooldown.
	// Their content is not asserted — the assertion is that the dial
	// succeeded, which means the source was not put in cooldown.
	for i := 0; i < 3; i++ {
		conn, err := clientTr.Dial(context.Background(), PeerConfig{Host: target})
		if err != nil {
			t.Fatalf("repeat dial %d for a pinned peer: %v (want success; pinned peers must skip Tier 2)", i+1, err)
		}
		_ = conn.CloseWithError(0, "test cleanup")
	}
}

// TestUnpinnedSourceStillLimitedByTier2 is the negative half of EV4: the
// exemption is conditional on the fingerprint, not on the source. A
// fingerprint that is not in the store still goes through the ordinary Tier 2
// path, so an attacker cannot gain the exemption by connecting through an
// already-pinned source.
//
// Both clients dial the same server. Peer A pins its own fingerprint; peer B
// (different identity, same source IP) is unpinned, so its connection must
// still hit the cooldown. If the check had been written as "any connection
// from a source that has any pinned peer is exempt", this test would fail —
// that is exactly the difference it is guarding.
func TestUnpinnedSourceStillLimitedByTier2(t *testing.T) {
	serverDir, pinnedDir, unpinnedDir := t.TempDir(), t.TempDir(), t.TempDir()

	serverCfg := validConfig(t, serverDir)
	serverCfg.RateLimit = RateLimitConfig{
		MaxAttemptsPerWindow: 1,
		Window:               time.Second,
		CooldownDuration:     5 * time.Second,
	}

	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New server: %v", err)
	}

	pinnedTr, err := New(validConfig(t, pinnedDir))
	if err != nil {
		t.Fatalf("New pinned client: %v", err)
	}
	unpinnedTr, err := New(validConfig(t, unpinnedDir))
	if err != nil {
		t.Fatalf("New unpinned client: %v", err)
	}
	if pinnedTr.Identity().Fingerprint() == unpinnedTr.Identity().Fingerprint() {
		t.Fatal("the two clients share an identity fingerprint — the negative test needs distinct peers")
	}

	runCtx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = serverTr.Run(runCtx)
	}()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})
	target := waitForListenerBind(t, serverTr, 2*time.Second).String()

	// Connection 1: establishes the pin the negative test is contrasted
	// against. Without it the test would only prove that some source is
	// rejected, not that a pinned source is not the reason.
	conn, err := pinnedTr.Dial(context.Background(), PeerConfig{Host: target})
	if err != nil {
		t.Fatalf("first handshake must be accepted: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(0, "test cleanup") })

	pinnedFP := pinnedTr.Identity().Fingerprint()
	pinDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(pinDeadline) {
		if findHostPinnedTo(t, serverTr.KnownNodes(), pinnedFP) != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if findHostPinnedTo(t, serverTr.KnownNodes(), pinnedFP) == "" {
		t.Fatal("server did not pin the first client — the negative test needs a pin to contrast against")
	}

	// Connection 2: same source IP, unpinned fingerprint, over the threshold.
	// Tier 2 must still reject it, and the rejection is what the client sees.
	_, err = unpinnedTr.Dial(context.Background(), PeerConfig{Host: target})
	if err == nil {
		t.Fatal("unpinned peer was accepted; EV4 must not exempt a fingerprint the store has never seen")
	}
	if !strings.Contains(err.Error(), "source in cooldown") {
		t.Fatalf("unpinned peer error = %v, want the Tier 2 cooldown close", err)
	}
}

// TestV1ALPNClientRejectedAtTLS is the negative test for the v1 → v2 ALPN break
// (Task P3, Decision S1 of Flow 004).
//
// Setup: a server Transport through the normal production path (it advertises
// "arx-core/2"), and a client whose TLS config is built by hand with the pre-P3
// token "arx-core/1". The client's config is not hand-written from scratch: it
// is production's buildTLSConfig with only NextProtos overridden, so the single
// thing the test changes is the version a v1 peer would have offered.
//
// Expectation: quic.DialAddr returns an error and no connection is established.
// ALPN is negotiated inside the TLS handshake, before any challenge stream
// exists, so the failure lands below the protocol layer — a v1 peer never
// reaches the code that would have computed a different transcript. This is the
// mechanism that makes v1 and v2 mutually exclusive instead of
// backward-compatible: the mismatch is caught at the earliest point where it can
// be caught, so the mesh cannot be upgraded half at a time.
//
// The error text is deliberately not asserted: it comes from the TLS library and
// its wording varies between versions. The security property under test is that
// the connection cannot be established at all, not how the rejection is phrased.
func TestV1ALPNClientRejectedAtTLS(t *testing.T) {
	serverDir := t.TempDir()
	clientDir := t.TempDir()

	serverCfg := validConfig(t, serverDir)
	serverCfg.Listen = "127.0.0.1:0"
	serverTr, err := New(serverCfg)
	if err != nil {
		t.Fatalf("New(server): %v", err)
	}

	clientTr, err := New(validConfig(t, clientDir))
	if err != nil {
		t.Fatalf("New(client): %v", err)
	}

	// Guard the premise of the test. If buildTLSConfig ever regressed back to
	// advertising v1, the override below would no longer be a v1 peer — it would
	// match production and the test would pass for the wrong reason.
	if got := clientTr.buildTLSConfig("test-host").NextProtos; len(got) != 1 || got[0] != alpnArxCoreV2 {
		t.Fatalf("premise broken: buildTLSConfig advertises %v, want [%s]", got, alpnArxCoreV2)
	}

	listener, err := quic.ListenAddr(serverCfg.Listen, serverTr.buildTLSConfig(""), serverTr.buildQUICConfig())
	if err != nil {
		t.Fatalf("quic.ListenAddr: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	// The v1 client: production's config with the ALPN token replaced.
	v1TLS := clientTr.buildTLSConfig("test-host")
	v1TLS.NextProtos = []string{"arx-core/1"}

	// ctx with a short deadline: an ALPN mismatch must fail fast, not hang until
	// the handshake timeout. A hang here would mean the server accepted the v1
	// offer and the test would be measuring a timeout rather than a rejection.
	dialCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := quic.DialAddr(dialCtx, listener.Addr().String(), v1TLS, clientTr.buildQUICConfig())
	if err == nil {
		_ = conn.CloseWithError(0, "test cleanup")
		t.Fatalf("v1 ALPN client was accepted by a v2 server; ALPN mismatch must reject at the TLS layer (error path expected, got a live conn to %s)", listener.Addr())
	}
}

func TestConfiguredPeerByFingerprintFound(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.Peers = []PeerConfig{{Host: "peerA:4433", Fingerprint: "sha256:aaaa"}}
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, ok := tr.configuredPeerByFingerprint("sha256:aaaa")
	if !ok {
		t.Fatal("expected a match, got none")
	}
	if got.Host != "peerA:4433" {
		t.Errorf("got Host %q, want %q", got.Host, "peerA:4433")
	}
}

func TestConfiguredPeerByFingerprintNotFound(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.Peers = []PeerConfig{{Host: "peerA:4433", Fingerprint: "sha256:aaaa"}}
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, ok := tr.configuredPeerByFingerprint("sha256:bbbb"); ok {
		t.Fatal("expected no match for an unconfigured fingerprint")
	}
}

func TestConfiguredPeerByFingerprintIgnoresEmptyFingerprint(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.Peers = []PeerConfig{{Host: "peerA:4433", Fingerprint: ""}}
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, ok := tr.configuredPeerByFingerprint(""); ok {
		t.Fatal("an empty Fingerprint entry must never match, even a lookup for an empty string — TOFU peers are not a lookup target")
	}
}

func TestConfiguredPeerByFingerprintConcurrentWithRosterWriteNoRace(t *testing.T) {
	dir := t.TempDir()
	cfg := validConfig(t, dir)
	cfg.Peers = []PeerConfig{{Host: "peerA:4433", Fingerprint: "sha256:aaaa"}}
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			tr.rosterMu.Lock()
			tr.peers = append(tr.peers, PeerConfig{Host: "x", Fingerprint: "sha256:x"})
			tr.rosterMu.Unlock()
		}
	}()
	for i := 0; i < 200; i++ {
		tr.configuredPeerByFingerprint("sha256:aaaa")
	}
	<-done
}
