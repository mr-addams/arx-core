// ========================== Module: pairingHMAC ==============================
//   Cryptographic primitive for the first-contact pairing-secret admission
//   gate (Decision S3 of Flow 004).
//
//   WHAT IS HERE:
//     - pairingHMAC — HMAC-SHA256(secret, nonce) wire tag a peer uses to
//       prove knowledge of a pairing secret without revealing it.
//     - challengeTranscript — the v2 handshake transcript T the signature and
//       the pairing tag are computed over (Decision S1 of Flow 004).
//     - pairingTagV2 — the v2 pairing-secret admission tag, HMAC-SHA256 over
//       the domain prefix plus the transcript (Decision S1 of Flow 004, Task P2).
//
//   WHAT IS NOT HERE:
//     - No ratchet logic (pairing-secret rotation) — that lives in
//       pairing_ratchet.go. This file holds only the admission-gate primitive.
//     - sessionExporter — that lives in quic_helpers.go (Task P2).
//
//   Change (Task RA4): pairingHMAC moved here from pairing_ratchet.go; the
//   ratchet code in that file is not involved.
//
//   Change (Task P1): added challengeTranscript and appendLen16Prefixed plus
//   the v2 domain/role constants (Decision S1). pairingHMAC is left untouched
//   here on purpose — P3 removes it once it is replaced by pairingTagV2.
//
//   Change (Task P2): added pairingTagV2 (Decision S1). Not wired into the
//   handshake yet — that is P3.
// ========================== ===================================================

package transport

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// pairingHMAC computes the wire tag a peer sends to prove knowledge of a
// pairing secret without revealing it: HMAC-SHA256(secret, nonce). Used by
// the first-contact admission gate (Decision S3 of Flow 004) — see
// runChallengeOutbound/runChallengeInbound in quic.go.
func pairingHMAC(secret string, nonce []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(nonce)
	return mac.Sum(nil)
}

// pairingTagV2 computes the v2 pairing-secret admission tag:
// HMAC-SHA256(secret, pairingDomainV2 || 0x00 || transcript)
// (Decision S1 of Flow 004). Domain-separating the HMAC from the
// Ed25519 signature (which is computed directly over transcript,
// no domain prefix of its own beyond challengeDomainV2 baked into
// the transcript itself) closes the "signature oracle" concern:
// a tag computed under pairingDomainV2 can never collide with a
// value meaningful under a different HMAC key or a different
// domain, even if two callers happened to sign/tag the exact same
// transcript bytes for different reasons.
func pairingTagV2(secret string, transcript []byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(pairingDomainV2))
	mac.Write([]byte{0x00})
	mac.Write(transcript)
	return mac.Sum(nil)
}

// challengeDomainV2 and pairingDomainV2 are the domain-separation
// prefixes for the v2 handshake transcript (Decision S1 of Flow
// 004). Each closes the signature oracle: without a domain prefix,
// a signature or HMAC tag produced for one purpose could be reused
// for another (e.g. a signed transcript being replayable as a
// "raw nonce signature" elsewhere). Changing either string is a
// wire-breaking change — every v2 peer must agree on the exact
// byte sequence.
const (
	challengeDomainV2 = "arx-core/challenge/v2"
	pairingDomainV2   = "arx-core/pairing/v2"
)

// roleClient and roleServer are the single-byte role markers baked
// into the v2 transcript (Decision S1). Binding the prover's role
// into T is what closes the reflection attack: a transcript signed
// as the client cannot be replayed back as a valid server
// transcript, even though the nonce, fingerprints and exporter
// could otherwise coincide across two attacker-controlled
// connections.
const (
	roleClient byte = 'c'
	roleServer byte = 's'
)

// challengeTranscript builds the v2 handshake transcript T that
// both the Ed25519 signature and the pairing HMAC tag are computed
// over (Decision S1 of Flow 004). roleProver is the role of the
// side PROVING possession of its private key with this transcript
// ('c' if the prover is the client, 's' if the prover is the
// server) — not necessarily "our own role": a verifier computes
// the SAME transcript the prover signed, so it passes the prover's
// role, not its own, when checking the prover's signature.
//
// fpProver and fpVerifier are the two sides' Ed25519 public-key
// fingerprints. nonce is the verifier's freshly generated
// challenge; exporter is the per-connection TLS exporter value
// (sessionExporter, P2) binding the transcript to this specific
// QUIC/TLS session so it cannot be replayed on a different
// connection (closes the relay attack across sessions).
//
// Each field is length-prefixed with len16 (a 2-byte big-endian
// uint16, binary.BigEndian.PutUint16) where its length is not
// fixed (fpProver, fpVerifier) — without the prefix, concatenation
// is ambiguous: "ab"+"c" and "a"+"bc" produce the same bytes.
// nonce and exporter are fixed-size (32 bytes each, see
// challengeNonceSize) and carry no prefix.
func challengeTranscript(roleProver byte, fpProver, fpVerifier string, nonce, exporter []byte) []byte {
	buf := make([]byte, 0, len(challengeDomainV2)+1+1+2+len(fpProver)+2+len(fpVerifier)+len(nonce)+len(exporter))
	buf = append(buf, challengeDomainV2...)
	buf = append(buf, 0x00)
	buf = append(buf, roleProver)
	buf = appendLen16Prefixed(buf, fpProver)
	buf = appendLen16Prefixed(buf, fpVerifier)
	buf = append(buf, nonce...)
	buf = append(buf, exporter...)
	return buf
}

// appendLen16Prefixed appends s to buf preceded by its length as a
// 2-byte big-endian uint16 (len16 in Decision S1's notation). s is
// always an Ed25519 fingerprint in this package — well under the
// 65535-byte range a uint16 covers, so no length check is needed
// here; a future caller passing something longer would silently
// truncate the prefix, which is a contract this helper does not
// currently defend against because no such caller exists.
func appendLen16Prefixed(buf []byte, s string) []byte {
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(s)))
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, s...)
	return buf
}
