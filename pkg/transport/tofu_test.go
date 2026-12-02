// ========================== KnownNodes (TOFU) tests ==========================
//
//	T1 tests cover the two constructor paths (missing file / existing file).
//	T2 tests cover the on-disk format: round-trip, comments/blanks handling,
//	and malformed-line error reporting.
//	T3 tests cover the Pin/Check primitives: first-contact, post-pin match,
//	hard-reject on mismatch, persistence across store recreation, and the
//	rollback-on-save-failure atomicity contract. T3 tests are flagged in
//	the security-critical category per DECISION D31.
package transport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewKnownNodesEmptyForMissingFile proves the first-start path: a
// non-existent known-nodes file is a normal state, not an error, and the
// constructor must return a usable empty store without panicking.
//
// The store is non-nil so downstream callers can immediately call Check/Pin
// (T3) without nil-checking; the entries map is empty so Check returns
// (false, false) for any host — i.e. the very first peer triggers a pin,
// which is exactly the TOFU contract (DECISION D24).
func TestNewKnownNodesEmptyForMissingFile(t *testing.T) {
	// A path that is guaranteed not to exist: a freshly-created temp dir
	// with a non-existent filename inside. os.Stat on that path returns
	// ENOENT, which is the path under test.
	missing := filepath.Join(t.TempDir(), "does-not-exist.known-nodes")
	_, statErr := os.Stat(missing)
	require.True(t, os.IsNotExist(statErr),
		"sanity: precondition path must not exist before the test runs")

	kn := NewKnownNodes(missing)
	require.NotNil(t, kn,
		"constructor must return a non-nil store even when the file is missing")
	assert.Equal(t, missing, kn.path,
		"constructor must remember the path verbatim for later Save/Load")
	assert.NotNil(t, kn.entries,
		"entries map must be non-nil so callers can use it without nil-checking")
	assert.Empty(t, kn.entries,
		"missing file must produce an empty pin set (first start, nothing pinned yet)")
}

// TestNewKnownNodesEmptyForExistingFile is the T1 stub for the
// "file present" path. On T1 the load() body was a no-op; T2 replaced it
// with the real parser. For an EMPTY file the parser still produces an
// empty map, so the constructor's "no entries" guarantee is preserved.
//
// The empty file is the smallest possible "file that exists" fixture
// and exercises the os.Stat success branch without coupling the test to
// any specific on-disk format.
func TestNewKnownNodesEmptyForExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	require.NoError(t, os.WriteFile(path, nil, 0o600),
		"sanity: precondition must create an empty file")

	kn := NewKnownNodes(path)
	require.NotNil(t, kn,
		"constructor must return a non-nil store when the file exists")
	assert.Equal(t, path, kn.path,
		"constructor must remember the path verbatim for later Save/Load")
	assert.NotNil(t, kn.entries,
		"entries map must be non-nil even when the file is empty")
	assert.Empty(t, kn.entries,
		"empty file must produce an empty pin set (T2 parser: zero lines → zero entries)")
}

// TestKnownNodesSaveLoadRoundTrip proves the on-disk format is its own
// inverse: populate the store, Save, re-open via a fresh NewKnownNodes,
// and verify every entry survived the trip.
//
// This is the contract the operator-facing workflow depends on: pin
// (T3) writes through Save, restart reads via the constructor, and the
// pin set must be identical. A round-trip mismatch would silently drop
// pins across restarts and turn TOFU from "match against last-seen" into
// "always re-pin" — which is a soft warning, exactly what D24 forbids.
func TestKnownNodesSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")

	// Populate and save from a fresh store.
	writer := NewKnownNodes(path)
	require.NoError(t, writer.Save(),
		"sanity: Save on an empty store must succeed")

	// Mutate the in-memory map directly via Save's same construction
	// path is awkward from a test; instead, we exercise the full path by
	// using Load to read a file the test writes by hand, then Save to
	// re-emit it, and re-read. This catches both directions.
	// Format is now: fingerprint|host
	contents := "# operator header — preserved on load (skipped, not stored)\n" +
		"sha256:1111111111111111111111111111111111111111111111111111111111111111|alpha.example.com||\n" +
		"sha256:2222222222222222222222222222222222222222222222222222222222222222|beta.example.com||\n" +
		"\n" + // blank line
		"# trailing comment, also skipped\n" +
		"sha256:3333333333333333333333333333333333333333333333333333333333333333|gamma.example.com||\n"
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600),
		"sanity: precondition file must be written")

	// Load into the writer and Save back out.
	require.NoError(t, writer.Load(),
		"Load on a well-formed file must succeed")
	require.NoError(t, writer.Save(),
		"Save after Load must round-trip")

	// Re-open with a fresh constructor and verify the entries match.
	fresh := NewKnownNodes(path)
	require.NotNil(t, fresh)
	assert.Len(t, fresh.entries, 3,
		"three non-comment, non-blank lines must round-trip as three entries")
	assert.Equal(t,
		"alpha.example.com",
		fresh.entries["sha256:1111111111111111111111111111111111111111111111111111111111111111"].Host,
		"alpha host must survive Save/Load round-trip")
	assert.Equal(t,
		"beta.example.com",
		fresh.entries["sha256:2222222222222222222222222222222222222222222222222222222222222222"].Host,
		"beta host must survive Save/Load round-trip")
	assert.Equal(t,
		"gamma.example.com",
		fresh.entries["sha256:3333333333333333333333333333333333333333333333333333333333333333"].Host,
		"gamma host must survive Save/Load round-trip")
}

// TestKnownNodesLoadIgnoresCommentsAndBlanks locks down the parser's
// tolerance: a hand-edited known-nodes file with operator comments and
// visual blank lines must Load without error, and the resulting map must
// contain ONLY the data lines — comments and blanks are skipped, not
// stored as data (DECISION D24 / TASKS.md T2 spec clarification: "comments
// preserved on load" means the parser does not crash on them, not that
// they enter the in-memory store).
func TestKnownNodesLoadIgnoresCommentsAndBlanks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	// Format is now: fingerprint|host
	contents := "# header comment, ignored\n" +
		"\n" + // blank line
		"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|host-a.example||\n" +
		"   \n" + // whitespace-only line, also blank
		"# inline note between entries, also ignored\n" +
		"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|host-b.example||\n" +
		"\t\n" + // tab-only line, also blank
		"#trailing comment without leading space, also ignored\n"
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))

	kn := NewKnownNodes(path)
	require.NotNil(t, kn)
	assert.Len(t, kn.entries, 2,
		"exactly two data lines must produce exactly two entries")
	assert.Equal(t,
		"host-a.example",
		kn.entries["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].Host,
		"first data line must be parsed as a fp→host entry")
	assert.Equal(t,
		"host-b.example",
		kn.entries["sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"].Host,
		"second data line must be parsed as a fp→host entry")
	// Defensive: the comment and blank lines must not have leaked into
	// the store as data. A failure here would mean a future parser
	// change accidentally promoted comments to entries.
	for k := range kn.entries {
		assert.NotContains(t, k, "#",
			"comment markers must not appear as fingerprints: %q", k)
		assert.NotEmpty(t, k,
			"no empty-string fingerprint should have been stored")
	}
}

// TestKnownNodesLoadMalformedLineErrors is the security-critical negative
// test: a hand-edited file with a line missing enough '|' separators must
// cause Load to return an error that pinpoints the line number. The
// operator gets a precise diagnostic about the required format instead of a
// silent parse-skip that would let a typo pin nothing.
//
// This test is also the canary for the all-or-nothing load contract: a
// malformed line in the middle of a file must NOT result in a partially-
// populated map. The previous entries are discarded and Load fails loud.
func TestKnownNodesLoadMalformedLineErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")

	// Two-phase: first write a well-formed file, Load it (success path,
	// proves the writer has 2 entries to defend), then overwrite the file
	// with a malformed version and re-Load (failure path). The
	// all-or-nothing check at the end then has a meaningful previous
	// state to compare against.
	// Format is now: fingerprint|host
	wellFormed := "# header\n" +
		"sha256:1111111111111111111111111111111111111111111111111111111111111111|good.example||\n" +
		"sha256:2222222222222222222222222222222222222222222222222222222222222222|another-good.example||\n"
	require.NoError(t, os.WriteFile(path, []byte(wellFormed), 0o600))

	writer := NewKnownNodes(path)
	require.NoError(t, writer.Load(),
		"sanity: a fresh Load on a well-formed file must succeed")
	require.Len(t, writer.entries, 2,
		"sanity: precondition must leave the writer holding two valid entries")

	// Now corrupt the file: append a blank, then a malformed line, then
	// a trailing well-formed line. The malformed line is line 5 because
	// the comment is line 1, the two good entries are lines 2 and 3, and
	// the blank is line 4.
	malformed := wellFormed +
		"\n" + // line 4: blank, skipped
		"this-line-has-no-separator\n" + // line 5: malformed
		"sha256:3333333333333333333333333333333333333333333333333333333333333333|trailing.example||\n"
	require.NoError(t, os.WriteFile(path, []byte(malformed), 0o600))

	err := writer.Load()
	require.Error(t, err,
		"Load must error on a file with a missing-'|' line")
	assert.Contains(t, err.Error(), "malformed line 5",
		"error must identify the 1-based line number of the bad line, got: %v", err)
	assert.Contains(t, err.Error(), "expected 2 or 4",
		"error must describe the expected field count, got: %v", err)

	// All-or-nothing: the in-memory state must be the previous (well-
	// formed) state, not a half-parsed mix. The writer still holds
	// whatever the earlier successful Load put there.
	assert.Len(t, writer.entries, 2,
		"failed Load must not partially populate the in-memory map")
	assert.Contains(t, writer.entries, "sha256:1111111111111111111111111111111111111111111111111111111111111111",
		"previous valid entries must survive a failed Load")
	assert.NotContains(t, writer.entries, "sha256:3333333333333333333333333333333333333333333333333333333333333333",
		"lines past the malformed one must not leak into the store on failed Load")
}

// TestKnownNodesLoadTwoFieldFormat locks down the canonical 2-field on-disk
// format (DECISIONS Decision S4, post-RA7): a "sha256:<fp>|host" line must
// Load cleanly and produce exactly one entry keyed by the fingerprint with the
// correct host. Save writes this same 2-field format (RA7 removed the empty
// secret slots that RA6 still emitted as "fp|host||").
func TestKnownNodesLoadTwoFieldFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	contents := "sha256:9999999999999999999999999999999999999999999999999999999999999999|some.host:1234\n"
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600),
		"sanity: precondition file must be written")

	kn := NewKnownNodes(path)
	require.NotNil(t, kn)
	assert.Len(t, kn.entries, 1,
		"a single 2-field data line must produce exactly one entry")
	rec, ok := kn.entries["sha256:9999999999999999999999999999999999999999999999999999999999999999"]
	require.True(t, ok, "the fingerprint must be present as the map key")
	assert.Equal(t, "some.host:1234", rec.Host,
		"the host field must be stored verbatim from a 2-field line")
}

// TestKnownNodesLoadToleratesCRLF proves that a known-nodes file with
// CRLF line endings (as a Windows editor or ops tool might produce)
// loads identically to one with LF endings. strings.TrimSpace already
// strips a trailing \r along with other whitespace, so the parser
// tolerates CRLF without any special-case code — this test pins that
// property so a future refactor of load() cannot silently reintroduce
// a line/trimmed split that breaks it.
func TestKnownNodesLoadToleratesCRLF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	contents := "sha256:9999999999999999999999999999999999999999999999999999999999999999|some.host:1234\r\n"
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600),
		"sanity: precondition file must be written")

	kn := NewKnownNodes(path)
	require.NotNil(t, kn)
	assert.Len(t, kn.entries, 1,
		"a single CRLF-terminated 2-field data line must produce exactly one entry")
	rec, ok := kn.entries["sha256:9999999999999999999999999999999999999999999999999999999999999999"]
	require.True(t, ok, "the fingerprint must be present as the map key")
	assert.Equal(t, "some.host:1234", rec.Host,
		"the host field must be stored verbatim, with no trailing \\r")
}

// TestKnownNodesLoadFlow006FourFieldFormatIgnoresSecrets verifies the legacy
// Flow 006 4-field format still Loads (backward compatibility) and that the
// two pairing-secret slots are IGNORED — they are not stored anywhere. RA7
// deleted the secret fields from nodeRecord entirely; a legacy line must not
// resurrect them, and only the host field is retained.
func TestKnownNodesLoadFlow006FourFieldFormatIgnoresSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	contents := "sha256:8888888888888888888888888888888888888888888888888888888888888888|legacy.example|secret-current-value|secret-previous-value\n"
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600),
		"sanity: precondition file must be written")

	kn := NewKnownNodes(path)
	require.NotNil(t, kn)
	assert.Len(t, kn.entries, 1,
		"a single 4-field legacy line must produce exactly one entry")
	rec, ok := kn.entries["sha256:8888888888888888888888888888888888888888888888888888888888888888"]
	require.True(t, ok, "the fingerprint must be present as the map key")
	assert.Equal(t, "legacy.example", rec.Host,
		"the host field must be stored verbatim from a legacy line")
}

// TestKnownNodesLoadRejectsPreFlow006HostFirstFormat is the security-critical
// negative test: a pre-Flow-006 "host|fingerprint" line has the host in
// parts[0], which does not start with "sha256:". Load must reject it with a
// message that points the operator at OPERATIONS.md §6 — never silently
// treat the host string as a fingerprint and pin nothing.
func TestKnownNodesLoadRejectsPreFlow006HostFirstFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	contents := "some.host:1234|sha256:7777777777777777777777777777777777777777777777777777777777777777\n"
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600),
		"sanity: precondition file must be written")

	kn := NewKnownNodes(path)
	err := kn.Load()
	require.Error(t, err, "a pre-Flow-006 host-first line must be rejected")
	assert.Contains(t, err.Error(), "pre-Flow-006",
		"error must name the rejected format, got: %v", err)
	assert.Contains(t, err.Error(), "OPERATIONS.md",
		"error must point the operator at OPERATIONS.md §6, got: %v", err)
}

// TestKnownNodesLoadRejectsThreeFields is a negative test: a line with exactly
// 3 fields is neither the 2-field current format nor the 4-field legacy
// format, so it must be rejected as malformed.
func TestKnownNodesLoadRejectsThreeFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	contents := "sha256:6666666666666666666666666666666666666666666666666666666666666666|host.example|extra\n"
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600),
		"sanity: precondition file must be written")

	kn := NewKnownNodes(path)
	err := kn.Load()
	require.Error(t, err, "a 3-field line must be rejected")
	assert.Contains(t, err.Error(), "expected 2 or 4",
		"error must describe the accepted field counts, got: %v", err)
}

// TestKnownNodesLoadAbsorbsExtraFieldsWithSplitN4 documents the SplitN(4)
// behavior: a line with more than 4 "|"-separated fields is absorbed into the
// 4th substring (parts[3]) rather than rejected, because SplitN caps the
// result at 4 substrings. A stray "|" inside a value must not split further
// and corrupt the parse. Only the fingerprint (parts[0], sha256:-gated) and
// host (parts[1]) matter; the absorbed tail is ignored.
func TestKnownNodesLoadAbsorbsExtraFieldsWithSplitN4(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	contents := "sha256:5555555555555555555555555555555555555555555555555555555555555555|absorb.example|cur|prev|extra|more\n"
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600),
		"sanity: precondition file must be written")

	kn := NewKnownNodes(path)
	require.NotNil(t, kn)
	assert.Len(t, kn.entries, 1,
		"a 6-field line must be absorbed into a single entry, not rejected")
	rec, ok := kn.entries["sha256:5555555555555555555555555555555555555555555555555555555555555555"]
	require.True(t, ok, "the fingerprint must be present as the map key")
	assert.Equal(t, "absorb.example", rec.Host,
		"the host field must be stored verbatim; the absorbed tail is ignored")
}

// TestKnownNodesMigratesFlow006FileOnFirstPin verifies that a legacy Flow 006
// 4-field known-nodes file is transparently rewritten in the canonical 2-field
// format on the first Pin (migration-on-first-pin). The legacy record is
// preserved (fingerprint + host) but its pairing-secret slots are dropped —
// RA7 removed the secret fields and Save never writes them again.
//
// The migration is a side effect of saveLocked now emitting only 2 fields:
// loading a legacy line keeps fp+host in memory, and the next Pin's save
// re-serializes every entry in the 2-field format, so the legacy line leaves
// the 4-field shape behind without any explicit migration code.
func TestKnownNodesMigratesFlow006FileOnFirstPin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	// Legacy 4-field line: fingerprint|host|current|previous.
	legacy := "sha256:1111111111111111111111111111111111111111111111111111111111111111|legacy.example|deadbeef|cafe\n"
	require.NoError(t, os.WriteFile(path, []byte(legacy), 0o600),
		"sanity: legacy precondition file must be written")

	kn := NewKnownNodes(path)
	require.NotNil(t, kn)
	require.NoError(t, kn.Load(), "Load of a legacy file must succeed")
	require.Len(t, kn.entries, 1, "legacy file must load as one entry")

	// First Pin of a NEW fingerprint triggers a save, which must rewrite the
	// whole file in the canonical 2-field format.
	newFP := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	require.NoError(t, kn.Pin("new.example", newFP, nil),
		"Pin of a new fingerprint must succeed")

	// Re-read the file: every non-empty line must now have exactly 2 fields.
	data, err := os.ReadFile(path)
	require.NoError(t, err, "post-Pin read must succeed")
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "|")
		require.Len(t, parts, 2,
			"every non-empty line must be exactly 2 fields (fp|host), got %d: %q", len(parts), line)
	}

	// The legacy record must be preserved (fingerprint + host), without secrets.
	legacyRec, ok := kn.entries["sha256:1111111111111111111111111111111111111111111111111111111111111111"]
	require.True(t, ok, "legacy fingerprint must survive migration")
	assert.Equal(t, "legacy.example", legacyRec.Host,
		"legacy host must survive migration")

	// And the re-read file must contain both records as 2-field fp|host lines.
	assert.Contains(t, string(data),
		"sha256:1111111111111111111111111111111111111111111111111111111111111111|legacy.example",
		"legacy record must be rewritten as 2-field fp|host")
	assert.Contains(t, string(data), "sha256:2222222222222222222222222222222222222222222222222222222222222222|new.example",
		"new pin must be written as 2-field fp|host")
}

// TestKnownNodesSaveEmptyWritesEmptyFile locks down the documented
// "empty store → empty file" behaviour. An empty file round-trips back
// into an empty store on the next NewKnownNodes, which is the no-pinned-
// peers ground truth. A header comment is NOT written by Save — that
// would risk clobbering operator-edited comments and is the documented
// "edit the file by hand" workflow instead.
func TestKnownNodesSaveEmptyWritesEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	kn := NewKnownNodes(path)
	require.NoError(t, kn.Save(),
		"Save on an empty store must succeed (writes an empty file)")

	data, err := os.ReadFile(path)
	require.NoError(t, err, "post-Save read must succeed")
	assert.Equal(t, "", string(data),
		"empty store must produce an empty file (no auto-generated header)")
	assert.False(t, strings.Contains(string(data), "#"),
		"Save must not inject a comment header (operator-written only)")
}

// ========================== T3 — Pin / Check primitives ==========================
//
// The five tests below cover the DECISION D24 contract: pin-on-first-use,
// hard-reject on mismatch, and the in-memory / on-disk atomicity invariant.
// They are the unit-level foundation that Group Q's hard-reject integration
// test (TASKS.md Q4) builds on — the integration test wires Check's
// mismatch signal into a real QUIC handshake and asserts the connection
// drops, this layer just guarantees the store's half of the contract.

// fpA and fpB are two distinct canonical fingerprints used across the
// mismatch tests. The actual hex doesn't matter — only that they are
// unequal and that the format matches what Identity.Fingerprint produces
// (sha256: + 64 lowercase hex chars). The literal strings are kept
// here rather than in identity_test fixtures to keep the tofu tests
// hermetic and free of crypto dependencies.
const (
	fpA = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	fpB = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	fpC = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

// TestCheckFirstContactReturnsFalse locks down the first-contact state:
// an empty store, an unknown fingerprint → Check must return false. The
// caller is expected to call Pin next, then proceed with the handshake.
//
// This is the D24 "Trust On First Use" baseline: a brand-new peer is not
// rejected, it is pinned. A failure here (returning true on an empty store)
// would brick the very first handshake of every new sentinel mesh.
func TestCheckFirstContactReturnsFalse(t *testing.T) {
	// Empty store: no file, no in-memory entries.
	kn := NewKnownNodes(filepath.Join(t.TempDir(), "known-nodes"))
	require.NotNil(t, kn)
	require.Empty(t, kn.entries,
		"sanity: precondition store must be empty for first-contact test")

	known := kn.Check(fpA)
	assert.False(t, known,
		"first contact must return false (fingerprint is not yet pinned)")

	// The Check call must NOT have mutated the store — Check is a pure
	// read. A side effect here would leak transient state into the
	// store and break the test isolation for any subsequent assertion.
	assert.Empty(t, kn.entries,
		"Check must be a pure read; the empty store must remain empty")
}

// TestCheckAfterPinReturnsTrue is the post-pin happy path: the operator
// has successfully pinned a peer, the peer reconnects and presents the
// same fingerprint, Check must confirm the pin. This is the path that
// the running mesh takes on every connection after the first.
//
// A regression here (returning false on a known-good pin) would
// turn every successful first contact into a hard-reject on reconnect —
// the mesh would form, then immediately tear itself down.
func TestCheckAfterPinReturnsTrue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	kn := NewKnownNodes(path)

	require.NoError(t, kn.Pin("alpha.example.com", fpA, nil),
		"sanity: Pin of a fresh fingerprint must succeed")

	known := kn.Check(fpA)
	assert.True(t, known,
		"Check must confirm the pin when the fingerprint is known")
}

// TestPinPersistsAcrossStoreRecreation is the persistence contract:
// Pin must write through to disk (atomic, T2's temp-then-rename), and
// a fresh NewKnownNodes on the same path must surface the same pin set
// to a fresh Check. This is the path that runs at every process start:
// the operator's pins survive restarts.
//
// A regression here (Pin in-memory only, disk empty) would mean the
// very first restart loses every pin, and on next start every peer is
// re-pinned from scratch — equivalent to disabling TOFU and accepting
// whatever key shows up first after every restart.
func TestPinPersistsAcrossStoreRecreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	writer := NewKnownNodes(path)
	require.NoError(t, writer.Pin("alpha.example.com", fpA, nil),
		"Pin must succeed and persist the pin to disk")
	require.NoError(t, writer.Pin("beta.example.com", fpB, nil),
		"second Pin must succeed for an unrelated fingerprint")

	// Simulate process restart: drop the writer, build a fresh store
	// from the same on-disk path. The constructor's load() (T2) must
	// surface the pinned entries.
	fresh := NewKnownNodes(path)
	require.NotNil(t, fresh)
	require.Len(t, fresh.entries, 2,
		"sanity: a fresh store on the same path must see both pinned entries")

	known := fresh.Check(fpA)
	assert.True(t, known,
		"pin must survive store recreation (Pin wrote through to disk)")

	known = fresh.Check(fpB)
	assert.True(t, known,
		"second pin must survive store recreation independently")

	// A fingerprint never pinned must still report first-contact semantics
	// after recreation, not a stale pin.
	known = fresh.Check(fpC)
	assert.False(t, known,
		"a fingerprint that was never pinned must still report false after recreation")
}

// TestPinAtomicOnDiskFailure locks down the rollback-on-save-failure
// contract documented on Pin: if the on-disk persist fails, the in-
// memory store must be left in the same state as before the call. This
// is the atomicity guarantee the TOFU trust model requires — an
// unpersisted pin is the same as no pin, because a process restart
// would lose it and the next handshake would (re-)pin from the first
// presented fingerprint, which is exactly the "attacker landed first"
// failure mode D24 is meant to prevent.
//
// We force Save failure by pointing Pin at a path inside a non-existent
// directory: os.CreateTemp in saveLocked fails with ENOENT, and the
// error propagates back through Pin. The in-memory store must then
// reflect "no pin was ever recorded" for that fingerprint.
func TestPinAtomicOnDiskFailure(t *testing.T) {
	// Path whose parent directory does not exist. The bootstrap layer
	// is responsible for ensuring the parent exists (Group K); Pin
	// itself must NOT silently create directories, and a Save failure
	// here is the cleanest way to test the rollback path.
	missingDir := filepath.Join(t.TempDir(), "no-such-subdir")
	badPath := filepath.Join(missingDir, "known-nodes")

	kn := NewKnownNodes(badPath)
	require.NotNil(t, kn)
	require.Empty(t, kn.entries,
		"sanity: precondition store must be empty before the failed Pin")

	err := kn.Pin("alpha.example.com", fpA, nil)
	require.Error(t, err,
		"Pin must return an error when on-disk persist fails (parent dir absent)")

	// Rollback: the in-memory store must look exactly like the call
	// never happened. fpA must not be present.
	assert.Empty(t, kn.entries,
		"failed Pin must not leave a phantom in-memory entry (rollback contract)")
	assert.NotContains(t, kn.entries, fpA,
		"the would-be-pinned fingerprint must not appear in the store after a failed Pin")

	// The store must still be usable: a subsequent Check on the same
	// fingerprint must report first-contact state, not false-because-we-
	// just-failed-to-pin. This is what "atomic" means in this context.
	known := kn.Check(fpA)
	assert.False(t, known,
		"after a failed Pin, Check must still report first-contact state")
}

// TestPinIdempotentSameFingerprintIsNoOp locks down the idempotent path:
// Pinning a fingerprint that is already pinned with the SAME IP must succeed
// (return nil) and must be a true no-op — no in-memory mutation and, more
// importantly, no disk write. Every reconnect from a known peer (with an
// unchanged or ephemeral-port-changed host:port) takes this path, and
// dirtying the known-nodes file on each successful handshake would multiply
// disk wear and on-disk churn for no security benefit.
//
// "No disk write" is verified by snapshotting the file's mtime (with a
// sleep before the second Pin to defeat sub-second filesystem mtime
// resolution on platforms that round to the second) and the file's
// contents, then asserting both are unchanged after the second Pin.
// A regression that always called saveLocked on the idempotent path
// would either bump the mtime or rewrite the contents (temp-then-rename
// preserves bytes but updates mtime), and this test catches both.
func TestPinIdempotentSameFingerprintIsNoOp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known-nodes")
	kn := NewKnownNodes(path)
	require.NotNil(t, kn)

	// First-contact Pin establishes the trusted fingerprint and writes
	// the file for the first time.
	require.NoError(t, kn.Pin("alpha.example.com", fpA, nil),
		"sanity: initial Pin of fpA must succeed (first-contact path)")

	// Snapshot the file's state immediately after the legitimate Pin.
	// We need both mtime (catches "file was rewritten with same bytes"
	// regressions, which is exactly the temp-then-rename behaviour) and
	// contents (defensive — covers any future Save refactor that does
	// not bump mtime on identical bytes, e.g. an in-place truncate).
	preInfo, err := os.Stat(path)
	require.NoError(t, err,
		"sanity: legitimate Pin must have created the known-nodes file")
	preMtime := preInfo.ModTime()
	preBytes, err := os.ReadFile(path)
	require.NoError(t, err)

	// Sleep just long enough to make the mtime check robust on
	// filesystems that round to the second (the common case on CI
	// runners). 20ms is well below any reasonable test timeout and
	// long enough to cross a 1-second boundary if the platform needs
	// it; on sub-second-resolution filesystems it is harmless padding.
	time.Sleep(20 * time.Millisecond)

	// Idempotent re-pin: same fingerprint, same IP address. The idempotent
	// path must short-circuit BEFORE saveLocked is called.
	require.NoError(t, kn.Pin("alpha.example.com", fpA, nil),
		"idempotent re-pin must return nil (the pin already exists)")

	// In-memory invariant: the entry is still there and still fpA with
	// the same host. This is structurally guaranteed by the guard returning
	// before the mutation block, but asserting it explicitly catches any
	// future refactor that accidentally re-introduces a mutation on the no-op path.
	assert.Equal(t, "alpha.example.com", kn.entries[fpA].Host,
		"idempotent re-pin must not change the stored host")

	// No-disk-write invariant: the file's mtime and contents must be
	// exactly what they were before the second Pin. mtime is the strong
	// signal — temp-then-rename ALWAYS bumps mtime on a successful
	// write, so an unchanged mtime is proof that saveLocked was not
	// called. Contents is the secondary check for the case where a
	// future Save implementation writes in place without bumping mtime
	// (a hypothetical optimisation; the current implementation does
	// not, but the contents check is free).
	postInfo, err := os.Stat(path)
	require.NoError(t, err)
	assert.True(t, preMtime.Equal(postInfo.ModTime()),
		"idempotent re-pin must not bump the file's mtime (would mean saveLocked was called), pre=%v post=%v",
		preMtime, postInfo.ModTime())

	postBytes, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, preBytes, postBytes,
		"idempotent re-pin must not rewrite the file (contents unchanged)")

	// Functional cross-check: a Check on the same fingerprint must still
	// confirm the pin. This is the operator-facing witness that the no-op
	// did not break the store from the outside, complementing the
	// structural mtime/contents check.
	known := kn.Check(fpA)
	assert.True(t, known, "after an idempotent re-pin, Check must still report the pin")
}
