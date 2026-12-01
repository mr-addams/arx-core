// ========================== Module: pairingHMAC ==============================
//   Cryptographic primitive for the first-contact pairing-secret admission
//   gate (Decision S3 of Flow 004).
//
//   WHAT IS HERE:
//     - pairingHMAC — HMAC-SHA256(secret, nonce) wire tag a peer uses to
//       prove knowledge of a pairing secret without revealing it.
//
//   WHAT IS NOT HERE:
//     - No ratchet logic (pairing-secret rotation) — that lives in
//       pairing_ratchet.go. This file holds only the admission-gate primitive.
//
//   Change (Task RA4): pairingHMAC moved here from pairing_ratchet.go; the
//   ratchet code in that file is not involved.
// ========================== ===================================================

package transport

import (
	"crypto/hmac"
	"crypto/sha256"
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
