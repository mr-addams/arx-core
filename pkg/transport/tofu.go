// Package transport (tofu.go): trust-on-first-use (TOFU) known-nodes store.
//
// Implements the fingerprint pin/check side of the handshake (DECISION D24,
// revised by Flow 006 Decision 1): each peer's Ed25519 fingerprint is the
// store's primary key, with a per-fingerprint record carrying only the
// last-seen network address (diagnostic only).
//
// Flow 006 Decision 1 migrated this store from host-keyed to fingerprint-
// keyed. The original design keyed by host string on the theory that "host →
// fingerprint, and a fingerprint change under a known host is an
// impersonation attempt" (the classic TOFU hard-reject). That theory broke
// down for the accept (server) side: quic.DialAddr opens a fresh ephemeral
// UDP source port on every dial, so RemoteAddr().String() churns on every
// reconnect from the same physical peer — inbound TOFU pinning was close to
// non-functional. Fingerprint is the actual identity (D22: "a node's
// identity IS its Ed25519 public key") and is stable across reconnects by
// construction, since runMutualChallenge already proves possession of the
// private key matching the presented fingerprint before Pin is ever called.
//
// One consequence: the OLD "TOFU mismatch" concept (same host, different
// fingerprint → hard-reject) is structurally impossible once keyed by
// fingerprint — a map lookup by fingerprint cannot return a stored value
// that differs from the key you looked it up by. That attack class is now
// superseded by the Flow 006 pairing-secret gate (Decision 2): an
// unrecognised fingerprint must prove knowledge of the mesh pairing secret
// before it is ever pinned. (The Flow 006 Decision 3 ratchet and its
// persisted pairing-secret fields were removed in RA3-RA5 and RA7 — this
// known-nodes store now carries only the diagnostic host, no secrets.)
//
// The host field is kept as a NON-trust-affecting diagnostic: when a known
// fingerprint reconnects from a different IP than last recorded, Pin fires
// an informational SecurityCallbacks event (Decision 5) and updates the
// record — never a rejection. The comparison is IP-only (net.SplitHostPort),
// not the full host:port string, precisely because the port half is
// expected to change on every reconnect (see above) — comparing the full
// string would fire the informational event on every single reconnect,
// which is noise, not a signal.
package transport

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ========================== KnownNodes — TOFU store ==========================

// nodeRecord is the per-fingerprint record Flow 006 Decision 1 introduced.
//
// Host is the last-seen remote address (full host:port on the accept side,
// or the configured peer.Host on the dial side). It is diagnostic only —
// see the file header for why it must never gate a trust decision.
//
// The two Decision 3 ratchet slots were removed by RA7 — the known-nodes
// store now carries only the diagnostic host.
type nodeRecord struct {
	Host string
}

// KnownNodes is an in-memory map of fingerprint → nodeRecord, plus the path
// where the mapping is persisted on disk.
//
// Concurrency: a sync.RWMutex guards the entries map. Read paths (Check
// reads by fingerprint; Save's internal iteration under RLock) take RLock
// and can run in parallel with each other. Write paths (Load replaces the
// whole map; Pin mutates one entry under Lock-for-the-whole-op so that the
// in-memory update and the on-disk persist are a single atomic step) take
// the write lock. The map is never returned to callers — all access goes
// through methods that hold the lock — so no caller can bypass
// synchronization by holding a reference.
type KnownNodes struct {
	mu      sync.RWMutex
	entries map[string]nodeRecord
	path    string
}

// NewKnownNodes returns a ready-to-use KnownNodes bound to the given on-disk
// path.
//
// The constructor does NOT return an error: callers in Group Q build the
// transport eagerly during config load, and a missing-or-unreadable file
// at that point is a normal first-run state, not a fatal condition. If the
// file is absent (typical first start), an empty store is returned. If the
// file is present, an internal load() is invoked; a parse error from load
// (malformed line) is intentionally swallowed here — surfacing it as a
// constructor return value would force every caller to handle errors they
// would almost always ignore. Callers that must not silently lose existing
// pins call Load() immediately after construction (as New() now does,
// Decision H1 of Flow 004) to surface a malformed file at construction time.
//
// path may point to a file that does not exist yet; that is the first-run
// case and is the common path, not an error. path is stored verbatim for
// later Save/Load. NewKnownNodes does not validate the path's directory —
// that is the bootstrap layer's job (Group K).
func NewKnownNodes(path string) *KnownNodes {
	kn := &KnownNodes{
		entries: make(map[string]nodeRecord),
		path:    path,
	}

	// Best-effort: a missing file is a normal first-start condition, so we
	// treat os.Stat's not-exist as "nothing to load" and quietly return.
	// Any other stat error (perm denied, IO error) is also swallowed here
	// on purpose: surfacing it as a constructor return value would force
	// every caller to deal with errors that they would almost always
	// ignore anyway.
	if _, err := os.Stat(path); err != nil {
		return kn
	}

	// File exists — load it. A parse error here is dropped on the floor
	// per the contract above; Load() below is the surface callers use to
	// retry / handle parse failures.
	loaded, _ := kn.load()
	if loaded == nil {
		// Defensive: load() must always return a non-nil map. If it didn't
		// (e.g. nil literal slipped in during future edits), keep entries
		// non-nil so callers can use the store without nil-checking.
		loaded = make(map[string]nodeRecord)
	}
	kn.entries = loaded
	return kn
}

// load reads the on-disk known-nodes file at kn.path and returns the parsed
// mapping. The function does NOT mutate kn.entries — the constructor copies
// the result in under its own control, and the public Load() method below
// also does the mutation itself under Lock. Keeping load side-effect-free
// makes it easy to test in isolation.
//
// Two on-disk formats are accepted:
//
//	# comments start with '#' and are ignored
//	# blank lines are ignored
//	fingerprint|host                          // canonical format (2 fields)
//	fingerprint|host|current-secret|previous  // legacy Flow 006 (4 fields, read-only)
//
// The canonical format is 2 fields (DECISIONS Decision S4, post-RA7). The
// legacy Flow 006 4-field format is accepted on READ only, for backward
// compatibility with files written before RA7 deleted the pairing-secret
// fields; those two secret slots are ignored on read (the ratchet was
// removed in RA3-RA5, the fields in RA7). Only the host field (parts[1])
// is stored. A legacy file is transparently rewritten in the 2-field format
// on the next save (e.g. Pin's migration-on-first-pin).
//
// "fingerprint" is "sha256:" + lowercase hex and is the map key. "host" is a
// network identifier (diagnostic only — see the file header).
//
// Parsing order per data line:
//
//  1. SplitN(trimmed, "|", 4) — the field-count gate runs first.
//  2. Field count (len(parts)) must be 2 or 4; 1 or 3 is malformed. SplitN
//     caps len(parts) at 4, so a line with 5+ fields is absorbed into
//     parts[3] and accepted (the legacy secret slots are ignored on read).
//  3. parts[0] must start with "sha256:"; a pre-Flow-006 "host|fingerprint"
//     line (host in parts[0]) is rejected — see OPERATIONS.md §6.
//
// "|" is the separator; none of the fields can contain "|" in practice, but
// SplitN(4) is the conservative choice so a stray "|" in a value cannot
// silently corrupt the parse.
//
// A malformed line (bad field count, or a pre-Flow-006 host-first line)
// returns an error that includes the 1-based line number. On any error the
// partially-parsed map is discarded; Load is all-or-nothing.
func (kn *KnownNodes) load() (map[string]nodeRecord, error) {
	f, err := os.Open(kn.path)
	if err != nil {
		return nil, fmt.Errorf("open known-nodes file: %w", err)
	}
	// read-only file: a Close error after a successful read cannot change
	// the already-scanned bytes, so the error is discarded (errcheck-clean).
	defer func() { _ = f.Close() }()

	entries := make(map[string]nodeRecord)
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		// Use `trimmed` (not `line`) so the split operates on the
		// whitespace-stripped line — consistent with the blank/comment
		// check above. SplitN(4) keeps a stray "|" inside a value from
		// corrupting the parse.
		parts := strings.SplitN(trimmed, "|", 4)

		// Field-count gate runs first: only the current 2-field format and
		// the legacy Flow 006 4-field format are accepted. SplitN caps the
		// result at 4 substrings, so a stray "|" inside a value is absorbed
		// into parts[3] instead of splitting further; the only malformed
		// counts are 1 (no "|") and 3 (two "|").
		if len(parts) != 2 && len(parts) != 4 {
			return nil, fmt.Errorf("malformed line %d: expected 2 or 4 '|'-separated fields (fingerprint|host[|current|previous]), got %d", lineNum, len(parts))
		}

		// Fingerprint gate: parts[0] must be a post-Flow-006 fingerprint
		// ("sha256:" + hex). A pre-Flow-006 "host|fingerprint" line has the
		// host in parts[0] and is rejected outright — see OPERATIONS.md §6.
		if !strings.HasPrefix(parts[0], "sha256:") {
			return nil, fmt.Errorf("malformed line %d: pre-Flow-006 \"host|fingerprint\" format is not supported, see OPERATIONS.md §6", lineNum)
		}

		// Both accepted formats carry the host in parts[1]. The Flow 006
		// 4-field format also carries two pairing-secret slots; those are
		// ignored here (the ratchet is gone, RA3-RA5; RA7 deletes the
		// fields). The nodeRecord secret slots stay zero-value.
		entries[parts[0]] = nodeRecord{Host: parts[1]}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read known-nodes file: %w", err)
	}
	return entries, nil
}

// Load re-reads the on-disk known-nodes file into the store, replacing any
// in-memory entries. Used by operators who hand-edit the file outside the
// process (e.g. an ops script adding a pin, then sending SIGHUP — actual
// SIGHUP wiring is a later flow task; this is the underlying primitive).
//
// Load is safe to call concurrently with Check (which takes RLock): it
// holds the write lock for the duration of the parse+swap, so in-flight
// Check calls block briefly until Load completes and then see the new
// state.
//
// A missing file is NOT an error: the store is reset to empty, matching the
// first-start semantics of the constructor. An unreadable or malformed file
// IS an error and the in-memory state is left untouched.
func (kn *KnownNodes) Load() error {
	if _, err := os.Stat(kn.path); err != nil {
		if os.IsNotExist(err) {
			kn.mu.Lock()
			kn.entries = make(map[string]nodeRecord)
			kn.mu.Unlock()
			return nil
		}
		return fmt.Errorf("stat known-nodes file: %w", err)
	}

	parsed, err := kn.load()
	if err != nil {
		return err
	}

	kn.mu.Lock()
	kn.entries = parsed
	kn.mu.Unlock()
	return nil
}

// Save atomically writes the current entries map to kn.path.
//
// The on-disk format is the canonical 2-field line-oriented
// <fingerprint>|<host> that load() reads. Comments are NOT written by Save
// — same rationale as the pre-Flow-006 format: the in-memory store does not
// carry comments, and operators who want a header edit the file by hand
// after Save (OPERATIONS.md).
//
// Atomicity is the temp-file-then-rename pattern: a crash mid-write must
// not leave a half-written known-nodes file. 0600 matches the identity-file
// posture (DECISION D24 default for sensitive operational artefacts).
func (kn *KnownNodes) Save() error {
	kn.mu.RLock()
	defer kn.mu.RUnlock()
	return kn.saveLocked()
}

// Check reports whether fingerprint is already pinned (a returning peer
// whose identity the store already trusts).
//
// Flow 006 Decision 1 changed this from the pre-Flow-006 three-state
// contract (pin/mismatch/first-contact, keyed by host) to a simple boolean,
// keyed by fingerprint: a fingerprint cannot "mismatch itself" once it is
// the map key, so the old hard-reject-on-fingerprint-change case is
// structurally impossible here. That security property is now enforced one
// layer up:
//
//   - known == false (first contact): the caller MUST run the Decision 2
//     pairing-secret gate before calling Pin. An unrecognised fingerprint
//     with no valid pairing secret must be rejected without ever being
//     pinned.
//   - known == true (returning peer): the caller MUST verify the Decision 3
//     ratchet secret (current or previous slot) before treating the
//     session as trusted. A recognised fingerprint whose presented secret
//     matches neither slot is a ratchet-desync hard-reject — the new home
//     for the "something is wrong, alert the operator" signal the old
//     mismatch case used to carry.
//
// Check is a read-only operation: RLock only, safe for concurrent callers.
func (kn *KnownNodes) Check(fingerprint string) (known bool) {
	kn.mu.RLock()
	_, known = kn.entries[fingerprint]
	kn.mu.RUnlock()
	return known
}

// pin is Pin's locked core: it mutates kn.entries and persists, but never
// calls a callback — see Pin for why the callback must run after the lock
// is released. addrChanged reports whether the informational address-change
// path was taken, so the caller can decide whether to fire the callback.
//
// host is the peer's current network address — diagnostic only, per the file
// header; it never blocks a pin and never causes an error.
//
// Three cases:
//
//   - fingerprint is NOT in the store → first-contact pin. A fresh
//     nodeRecord is written (host only — RA7 removed the ratchet secret
//     slots). Persisted; return nil.
//   - fingerprint IS in the store and host's IP matches the recorded IP
//     (net.SplitHostPort; a parse failure falls back to comparing the raw
//     string) → idempotent no-op. No disk write — this is the common path
//     on every ordinary reconnect and must not dirty the file each time.
//   - fingerprint IS in the store and host's IP differs from the recorded
//     IP → the informational case (file header rationale: an address
//     change is not a trust decision, ephemeral source ports on the accept
//     side would make a full host:port comparison pure noise). Reports
//     addrChanged, updates the record's Host, and persists. Still returns
//     nil — this is never a rejection.
//
// Change (EV2, Decision S8): extracted from Pin, which now owns the
// callback. pin must stay callback-free: a product implementation of
// OnSecurityEvent that re-enters KnownNodes (calling Check to look up the
// fingerprint it was notified about is a natural pattern) would deadlock,
// because sync.RWMutex is not reentrant in either direction.
func (kn *KnownNodes) pin(host, fingerprint string) (addrChanged bool, err error) {
	kn.mu.Lock()
	defer kn.mu.Unlock()

	existing, ok := kn.entries[fingerprint]
	if !ok {
		// First-contact path.
		rec := nodeRecord{Host: host}
		kn.entries[fingerprint] = rec
		if err := kn.saveLocked(); err != nil {
			delete(kn.entries, fingerprint)
			return false, err
		}
		return false, nil
	}

	if sameIP(existing.Host, host) {
		// Idempotent re-pin: same peer, same address (port churn aside).
		// Do not write to disk, do not mutate the in-memory map.
		return false, nil
	}

	// Informational address-change path. Never a rejection.
	prior := existing
	existing.Host = host
	kn.entries[fingerprint] = existing
	if err := kn.saveLocked(); err != nil {
		kn.entries[fingerprint] = prior
		return false, err
	}
	return true, nil
}

// Pin records (or refreshes) a fingerprint's entry and persists it to disk
// atomically, then — OUTSIDE kn.mu — fires secCB if the informational
// address-change path was taken (Decision S8 of Flow 004: a callback that
// re-enters KnownNodes, e.g. calling Check, must not deadlock against Pin's
// own lock). See pin for the locked core logic; this wrapper's only job is
// the unlock-then-callback ordering.
//
// secCB may be nil (Transport with no SecurityCallbacks configured); Pin
// guards every call with a nil check.
//
// EV1 (Decision S8): this site calls the callback directly instead of going
// through Transport.emitSecurityEvent, because Pin is a method of
// *KnownNodes and has no Transport receiver to reach the single emission
// point. The recover guard is not needed here — it is added only in
// emitSecurityEvent (EV1 scope). Argument is SecurityEvent (EV1).
//
// Change (EV2, Decision S8): the callback moved out of the locked section —
// it now runs only after a successful persist, so a failed save no longer
// reports an event for a change that was rolled back.
func (kn *KnownNodes) Pin(host, fingerprint string, secCB *SecurityCallbacks) error {
	addrChanged, err := kn.pin(host, fingerprint)
	if err != nil {
		return err
	}
	if addrChanged && secCB != nil && secCB.OnSecurityEvent != nil {
		secCB.OnSecurityEvent(SecurityEvent{
			SourceAddr:  host,
			Fingerprint: fingerprint,
			Reason:      SecurityEventPeerAddressChanged,
		})
	}
	return nil
}

// sameIP reports whether a and b share the same IP address, ignoring the
// port. Both are typically "ip:port" (the accept side's RemoteAddr, or a
// configured "host:port" peer target); net.SplitHostPort extracts the IP
// half. If either string fails to parse as host:port (e.g. a bare
// hostname with no port, a configuration edge case on the dial side), the
// comparison falls back to a raw string compare — a false "changed" signal
// in that fallback case is acceptable (it only affects the informational
// callback, never a trust decision), a false "unchanged" is not expected
// to occur since both strings would fail to parse identically.
func sameIP(a, b string) bool {
	aHost, _, aErr := net.SplitHostPort(a)
	bHost, _, bErr := net.SplitHostPort(b)
	if aErr != nil || bErr != nil {
		return a == b
	}
	return aHost == bHost
}

// saveLocked is the on-disk persistence primitive used by Save and pin.
// It must be called with mu already held: by RLock from Save (read-locked
// iterators are safe because nothing mutates the map during the call), and
// by Lock from pin (which mutates the map under the write lock, and the
// persist step is part of the same atomic operation). Pin itself does not
// hold kn.mu — since EV2 (Decision S8) the lock is held only inside pin, so
// the persist step and the map mutation stay in one atomic locked section.
//
// Writes the canonical 2-field format: <fingerprint>|<host>\n. The legacy
// Flow 006 4-field format is never written by saveLocked (RA7 removed the
// secret fields); a legacy file is rewritten in this format on the next save.
func (kn *KnownNodes) saveLocked() error {
	var buf bytes.Buffer
	for fp, rec := range kn.entries {
		buf.WriteString(fp)
		buf.WriteByte('|')
		buf.WriteString(rec.Host)
		buf.WriteByte('\n')
	}

	dir := filepath.Dir(kn.path)
	tmp, err := os.CreateTemp(dir, "known-nodes.tmp.*")
	if err != nil {
		return fmt.Errorf("create temp known-nodes file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp known-nodes file: %w", err)
	}

	if _, err := io.Copy(tmp, &buf); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write known-nodes file: %w", err)
	}
	// fsync the known-nodes bytes before closing so a power loss right after
	// saveLocked returns cannot lose the freshly written file.
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp known-nodes file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp known-nodes file: %w", err)
	}

	if err := os.Rename(tmpPath, kn.path); err != nil {
		return fmt.Errorf("rename temp known-nodes file into place: %w", err)
	}
	// fsync the directory so the rename's new directory entry is durable. A
	// rename is only durable once the directory entry pointing at the new file
	// has itself been synced; without this, a crash right after a "successful"
	// rename can still lose the directory entry on some filesystems.
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync known-nodes directory: %w", err)
	}
	return nil
}
