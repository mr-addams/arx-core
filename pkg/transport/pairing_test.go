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
	"crypto/hmac"
	"crypto/sha256"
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

// TestChallengeTranscriptDeterministic verifies that two calls with the same
// arguments produce the same bytes. This is the property the verifier depends
// on: it must rebuild byte-for-byte the exact transcript the prover signed,
// otherwise an Ed25519 signature over T cannot be checked at all.
func TestChallengeTranscriptDeterministic(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x01}, challengeNonceSize)
	exporter := bytes.Repeat([]byte{0x02}, challengeNonceSize)

	first := challengeTranscript(roleClient, "fpA", "fpB", nonce, exporter)
	second := challengeTranscript(roleClient, "fpA", "fpB", nonce, exporter)

	if !bytes.Equal(first, second) {
		t.Fatalf("challengeTranscript is not deterministic: first=%x second=%x", first, second)
	}
}

// TestChallengeTranscriptEachFieldChangesOutput verifies that every field of T
// is bound into the output independently. If any field could be dropped or
// swapped without changing T, an attacker could tamper with it silently — the
// signature would still verify. One row per field.
func TestChallengeTranscriptEachFieldChangesOutput(t *testing.T) {
	const (
		baseRole     = roleClient
		baseProver   = "fpA"
		baseVerifier = "fpB"
	)
	baseNonce := bytes.Repeat([]byte{0x01}, challengeNonceSize)
	baseExporter := bytes.Repeat([]byte{0x02}, challengeNonceSize)

	base := challengeTranscript(baseRole, baseProver, baseVerifier, baseNonce, baseExporter)

	tests := []struct {
		name       string
		role       byte
		fpProver   string
		fpVerifier string
		nonce      []byte
		exporter   []byte
	}{
		// Only the role changes: the reflection attack depends on it.
		{"role", roleServer, baseProver, baseVerifier, baseNonce, baseExporter},
		{"fingerprint_prover", baseRole, "fpX", baseVerifier, baseNonce, baseExporter},
		{"fingerprint_verifier", baseRole, baseProver, "fpY", baseNonce, baseExporter},
		{"nonce", baseRole, baseProver, baseVerifier, bytes.Repeat([]byte{0x03}, challengeNonceSize), baseExporter},
		{"exporter", baseRole, baseProver, baseVerifier, baseNonce, bytes.Repeat([]byte{0x04}, challengeNonceSize)},
	}

	for _, tc := range tests {
		got := challengeTranscript(tc.role, tc.fpProver, tc.fpVerifier, tc.nonce, tc.exporter)
		if bytes.Equal(got, base) {
			t.Fatalf("field %q is not bound into the transcript: variant %q equals base %q", tc.name, got, base)
		}
	}
}

// TestChallengeTranscriptLengthPrefixPreventsAmbiguity demonstrates why every
// variable-length field carries a len16 prefix. Without the prefix these two
// inputs concatenate to the same bytes: "ab"+"c" and "a"+"bc". With the prefix
// the lengths differ, so the transcripts differ — a transcript built from an
// attacker's chosen split of the fingerprints can never collide with a genuine
// one.
func TestChallengeTranscriptLengthPrefixPreventsAmbiguity(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x01}, challengeNonceSize)
	exporter := bytes.Repeat([]byte{0x02}, challengeNonceSize)

	// With the len16 prefix the two field splits are distinct byte strings.
	prefixedLeft := challengeTranscript(roleClient, "ab", "c", nonce, exporter)
	prefixedRight := challengeTranscript(roleClient, "a", "bc", nonce, exporter)

	if bytes.Equal(prefixedLeft, prefixedRight) {
		t.Fatalf("len16 prefix does not remove ambiguity: %x and %x are the same", prefixedLeft, prefixedRight)
	}

	// Premise of the test: without the len16 prefix the two transcripts really
	// do collide. If this stops holding, the check above proves nothing about
	// the prefix — it would only show that two different inputs differ.
	prefixless := func(fpProver, fpVerifier string) []byte {
		out := append([]byte(challengeDomainV2), 0x00, roleClient)
		out = append(out, fpProver...)
		out = append(out, fpVerifier...)
		return out
	}
	if !bytes.Equal(prefixless("ab", "c"), prefixless("a", "bc")) {
		t.Fatalf("test premise broken: unprefixed field sequences must still collide")
	}
}

// TestPairingTagV2DiffersFromRawHMAC proves that the domain prefix is actually
// part of the hashed input, not just a decorative string in the code. The tag
// is computed over pairingDomainV2 || 0x00 || transcript, so a raw
// HMAC-SHA256(secret, transcript) — computed here by hand, without calling
// pairingTagV2 — must produce a different value. If they matched, the domain
// separation the whole "signature oracle" defense (Decision S1) rests on would
// not exist in the output.
func TestPairingTagV2DiffersFromRawHMAC(t *testing.T) {
	const secret = "bootstrap-pairing-secret"
	transcript := challengeTranscript(roleClient, "fpA", "fpB",
		bytes.Repeat([]byte{0x01}, challengeNonceSize),
		bytes.Repeat([]byte{0x02}, challengeNonceSize))

	tagged := pairingTagV2(secret, transcript)

	// Raw HMAC over the transcript alone, no domain prefix — the value a
	// caller who ignores domain separation would get.
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(transcript)
	raw := mac.Sum(nil)

	if bytes.Equal(tagged, raw) {
		t.Fatalf("domain prefix is not hashed into the tag: pairingTagV2 %x equals raw HMAC %x", tagged, raw)
	}
}

// TestPairingTagV2KeyedBySecret verifies that the tag is keyed: the same
// transcript under two different pairing secrets must produce two different
// tags. Without this, an attacker who knows one peer's secret could forge the
// admission tag of another peer over the same transcript.
func TestPairingTagV2KeyedBySecret(t *testing.T) {
	transcript := challengeTranscript(roleServer, "fpA", "fpB",
		bytes.Repeat([]byte{0x01}, challengeNonceSize),
		bytes.Repeat([]byte{0x02}, challengeNonceSize))

	first := pairingTagV2("secret-alpha", transcript)
	second := pairingTagV2("secret-beta", transcript)

	if bytes.Equal(first, second) {
		t.Fatalf("pairingTagV2 ignores the secret: secrets %q and %q produced the same tag over the same transcript", "secret-alpha", "secret-beta")
	}
}
