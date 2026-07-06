// ========================== Module pkg/codec/plain =====================================
//   Plain codec — passthrough opaque-bytes codec. Decode returns the input
//   verbatim, Encode returns its argument (typed as []byte) verbatim.
//
//   Why have an explicit "no transformation" codec?
//     - The default codec in per-topic routing (Decision 11) is "plain":
//       a topic that has no explicit codec mapping and no codecDefault
//       configured gets its raw bytes propagated unchanged. Using a named
//       codec instead of a nil/identity check keeps the routing code
//       uniform: every topic resolves to a registered codec.
//     - Operators can write per-topic rules like:
//         sensors/+: json
//         logs/+/raw: plain
//       and the decode-processor never has to branch on "is this
//       topic's codec a special identity case?".
//
//   Decode(nil) is allowed: the returned value aliases the input and
//   may be nil. Callers that need a non-nil zero-length slice must
//   construct it themselves; Plain does not allocate one. A nil slice
//   and a zero-length []byte are equivalent for length checks but not
//   for pointer identity — downstream code that does a type assertion
//   like `b := v.([]byte); b[0]` on a nil input will panic, so callers
//   that retain the value across events must guard explicitly.
//
//   Self-registration: this file's init() calls codec.Register("plain", Plain{}).

package codec

// Plain is a Codec implementation that does not transform bytes. Useful
// for transports whose application-layer payload is already in the
// desired shape (e.g. raw text telemetry, base64-encoded binary,
// pre-decoded sensor frames).
type Plain struct{}

// Compile-time interface check: Plain must satisfy Codec.
var _ Codec = Plain{}

// Decode returns raw verbatim. The returned []byte aliases the input
// slice (no copy) — callers that need to retain the bytes beyond the
// next Decode call must copy them. The decode-processor in
// pkg/processor/mqttdecode is the canonical caller; it propagates the
// value into a new Event and does not retain it across events.
func (Plain) Decode(raw []byte) (any, error) {
	return raw, nil
}

// Encode returns payload as []byte. Asserts payload's dynamic type
// is []byte; returns an error otherwise. (This asymmetry is the one
// place Plain is not a pure identity function: it has to bridge the
// "any" payload type and the []byte wire format.)
func (Plain) Encode(payload any) ([]byte, error) {
	b, ok := payload.([]byte)
	if !ok {
		return nil, &plainTypeError{dynamic: payload}
	}
	return b, nil
}

// plainTypeError signals that Encode received a non-[]byte payload.
// Implements error; uses an unexported type so callers detect it via
// errors.As or via the message string (matching the convention of
// encoding/json's *TypeError / *UnsupportedTypeError).
type plainTypeError struct {
	dynamic any
}

func (e *plainTypeError) Error() string {
	return "pkg/codec: plain codec: expected []byte payload"
}

// init registers the Plain codec under the name "plain".
func init() {
	Register("plain", Plain{})
}
