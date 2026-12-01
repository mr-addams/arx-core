// ========================== Module: TestPairingHMACDeterministicAndKeyed ======
//   Properties of HMAC for the first-contact pairing admission gate
//   (Decision S3 of Flow 004): determinism over (secret, nonce) and
//   sensitivity to each argument.
//
//   WHAT IS HERE:
//     - one test covering all three properties in a single run.
//
//   Change (Task RA4): new file after extracting pairingHMAC into
//   pairing.go.
// ========================== ===================================================

package transport

import (
	"bytes"
	"testing"
)

// TestPairingHMACDeterministicAndKeyed verifies that pairingHMAC:
//   - is deterministic: the same (secret, nonce) yields the same tag;
//   - is keyed: a different secret with the same nonce yields a different tag;
//   - is nonce-bound: a different nonce with the same secret yields a different tag.
func TestPairingHMACDeterministicAndKeyed(t *testing.T) {
	const secret = "bootstrap-pairing-secret"
	nonce := []byte("first-contact-nonce")

	first := pairingHMAC(secret, nonce)
	second := pairingHMAC(secret, nonce)

	// Determinism: the same (secret, nonce) produces the same tag.
	if !bytes.Equal(first, second) {
		t.Fatalf("pairingHMAC is not deterministic: first=%x second=%x", first, second)
	}

	// Keyed: a different secret with the same nonce yields a different tag.
	otherSecret := pairingHMAC("different-secret", nonce)
	if bytes.Equal(first, otherSecret) {
		t.Fatalf("pairingHMAC ignores the secret: secrets %q and %q produced the same tag %x", secret, "different-secret", first)
	}

	// Nonce-bound: a different nonce with the same secret yields a different tag.
	otherNonce := pairingHMAC(secret, []byte("another-nonce"))
	if bytes.Equal(first, otherNonce) {
		t.Fatalf("pairingHMAC ignores the nonce: nonces %q and %q produced the same tag %x", nonce, "another-nonce", first)
	}
}
