// ========================== Module pkg/codec/codec ======================================
//   Transport-neutral codec layer for Family A transports (HTTP/WS/MQTT — byte
//   payload into a decoder, then a decode-processor turns the opaque bytes
//   into structured data). See Flow 008 / Decision 12 for the rationale.
//
//   WHAT IS HERE:
//     - Decoder  — turns raw bytes into a Go value of any kind.
//     - Encoder  — turns a Go value back into raw bytes.
//     - Codec    — a convenience interface that pairs a Decoder and an Encoder
//                  under a single name. Most named codecs in the registry
//                  implement Codec (json, plain, future protobuf, ...).
//
//   WHAT IS NOT HERE:
//     - Concrete codecs (json, plain) — they live in their own files and
//       self-register via init().
//     - Plugin/transport plumbing (sources, sinks, line processors) — those
//       live in their own packages. The decode-processor that calls
//       Decoder.Decode on incoming events is pkg/processor/mqttdecode.
//
//   DEPENDENCY RULE:
//     pkg/codec → stdlib only. NO import of pkg/plugin, pkg/processor,
//     pkg/runtime, or anything from internal/. The codec layer is the
//     foundation; everything else depends on it, not the other way around.

package codec

// Decoder turns raw transport bytes into a Go value.
//
// Implementations must be safe to call concurrently: the registry hands
// the same Decoder instance to every event handler. Documented on a
// per-codec basis when this contract is relaxed.
//
// The "any" return type is intentional: different codecs produce
// different shapes (json → map[string]any, plain → []byte, future
// protobuf → *Struct). The owning plugin (decode-processor) is the only
// party that type-asserts the result.
type Decoder interface {
	// Decode parses raw and returns the decoded value.
	// Returns an error on malformed input; the caller decides whether
	// to drop the event (typical) or fall back to a default codec.
	Decode(raw []byte) (any, error)
}

// Encoder turns a Go value back into transport bytes.
//
// Implementations must be safe to call concurrently for the same reason
// as Decoder.
type Encoder interface {
	// Encode serialises payload. Returns an error if payload's dynamic
	// type is not supported (e.g. encoding/json trying to encode a chan).
	Encode(payload any) ([]byte, error)
}

// Codec pairs a Decoder and Encoder under a single named registration.
//
// Most named codecs in the registry (json, plain, ...) implement Codec.
// A future codec that is decode-only or encode-only may implement just
// one of the two interfaces and rely on the registry / caller's runtime
// checks to enforce symmetry — there is no language-level requirement
// for symmetry here.
type Codec interface {
	Decoder
	Encoder
}
