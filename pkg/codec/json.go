// ========================== Module pkg/codec/json ======================================
//   JSON codec — generic JSON decoder/encoder built on encoding/json.
//
//   Decode returns map[string]any for objects, []any for arrays, and the
//   underlying scalar for primitives (string, float64, bool, nil). This
//   matches the behaviour of encoding/json's Unmarshal into an any.
//
//   Encode accepts any value that encoding/json can marshal. Unsupported
//   dynamic types (channels, functions, complex numbers) bubble up as
//   *json.UnsupportedTypeError, which the caller (e.g. an encode-sink)
//   can detect and wrap.
//
//   Self-registration: this file's init() calls codec.Register("json", JSON{}).
//   Hosts that want JSON must import this package with a blank import
//   (or import the parent pkg/codec and rely on a re-export package) to
//   trigger init() — see pkg/codec/README.md for the wiring recipe.

package codec

import "encoding/json"

// JSON is a Codec implementation that round-trips Go values through
// encoding/json. Stateless and safe for concurrent use.
type JSON struct{}

// Compile-time interface check: JSON must satisfy Codec.
var _ Codec = JSON{}

// Decode parses raw JSON into a Go value. Returns the result of
// json.Unmarshal into an any — i.e. map[string]any for objects,
// []any for arrays, and the underlying scalar for primitives.
func (JSON) Decode(raw []byte) (any, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return v, nil
}

// Encode serialises payload via json.Marshal. Returns *json.UnsupportedTypeError
// when payload's dynamic type is not supported.
func (JSON) Encode(payload any) ([]byte, error) {
	return json.Marshal(payload)
}

// init registers the JSON codec under the name "json". Hosts that want
// to use it must blank-import this package so init() runs at startup.
func init() {
	Register("json", JSON{})
}
