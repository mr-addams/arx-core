// Package transport (pairing_ratchet.go): pairing-secret rotation
// (Flow 006 Decision 3).
//
// After every successful session with a peer, both sides derive the next
// pairing secret from the current one via HKDF-SHA256 and persist it,
// narrowing the blast radius of a stale leaked config copy (see
// DECISIONS.md Decision 3 for the honest scope statement — this does NOT
// protect against a live config read, only a historical one).
package transport

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"

	"golang.org/x/crypto/hkdf"
)

// pairingRatchetInfo is the fixed HKDF "info" context string. Versioned so a
// future protocol revision can derive a disjoint keyspace without any risk
// of colliding with v1's derived values.
const pairingRatchetInfo = "arx-core/pairing-rotate/v1"

// nextPairingSecret derives the next pairing secret from current, salted by
// the sorted pair of both peers' fingerprints so the two sides (who each
// call this independently) derive the IDENTICAL next value without needing
// to exchange it — RFC 5869 HKDF-SHA256, hex-encoded output (safe for the
// known-nodes "|"-separated on-disk format, tofu.go).
//
// Salting by BOTH fingerprints (not just one) means the same current
// secret used for two different peer relationships (which should not
// happen in practice — Decision 2's PairingSecret is mesh-wide only for
// FIRST contact, not for the ratchet — but is a cheap defense-in-depth
// against a future misuse) still derives distinct next values per pair.
func nextPairingSecret(current, fingerprintA, fingerprintB string) string {
	salt := sortedPairSalt(fingerprintA, fingerprintB)
	r := hkdf.New(sha256.New, []byte(current), salt, []byte(pairingRatchetInfo))
	out := make([]byte, sha256.Size)
	// hkdf.Expand/New's Reader only fails if the requested length exceeds
	// the algorithm's maximum output (255 * hash size for SHA-256, i.e.
	// far more than the 32 bytes requested here) — io.ReadFull cannot
	// observe a short read from this Reader in practice for this fixed,
	// well-under-the-limit size, so an error here would indicate a
	// standard-library contract violation, not an operational condition
	// this function needs to recover from.
	if _, err := io.ReadFull(r, out); err != nil {
		panic(fmt.Sprintf("transport: nextPairingSecret: hkdf.Expand: %v", err))
	}
	return hex.EncodeToString(out)
}

// sortedPairSalt returns a deterministic salt for a pair of fingerprints,
// independent of which side calls it first (sorted, not positional) — both
// peers in a session must derive the SAME salt regardless of which one is
// "A" and which is "B" from their own local perspective.
func sortedPairSalt(fingerprintA, fingerprintB string) []byte {
	pair := []string{fingerprintA, fingerprintB}
	sort.Strings(pair)
	return []byte(pair[0] + "|" + pair[1])
}

// pairingHMAC computes the wire tag a peer sends to prove knowledge of
// secret without revealing it: HMAC-SHA256(secret, nonce). Used on both the
// mesh-wide bootstrap secret (Decision 2, first contact) and the per-
// fingerprint ratchet secrets (Decision 3, returning peer) — the caller
// decides which secret(s) to try.
func pairingHMAC(secret string, nonce []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(nonce)
	return mac.Sum(nil)
}

// RotatePairingSecret commits next as fingerprint's new
// PairingSecretCurrent, moving the prior current into
// PairingSecretPrevious. Must only be called after a session's full
// challenge (signature + pairing HMAC, Decision 2/3) has already
// succeeded — this method does not itself verify anything, it only
// persists the already-agreed-upon rotation.
//
// Same Lock-for-whole-op + rollback-on-save-failure pattern as Pin: an
// unpersisted rotation is the same as no rotation, so a Save failure
// restores the prior in-memory state before returning the error.
func (kn *KnownNodes) RotatePairingSecret(fingerprint, next string) error {
	kn.mu.Lock()
	defer kn.mu.Unlock()

	rec, ok := kn.entries[fingerprint]
	if !ok {
		return fmt.Errorf("transport: RotatePairingSecret: fingerprint %s has no pinned record", fingerprint)
	}

	prior := rec
	rec.PairingSecretPrevious = rec.PairingSecretCurrent
	rec.PairingSecretCurrent = next
	kn.entries[fingerprint] = rec

	if err := kn.saveLocked(); err != nil {
		kn.entries[fingerprint] = prior
		return err
	}
	return nil
}
