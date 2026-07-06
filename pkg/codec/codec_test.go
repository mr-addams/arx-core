// ========================== pkg/codec — tests ==========================================
//   Tests cover the JSON and Plain codec round-trips, the registry
//   behaviour (Names, Build, Has, unknown-name error), and the
//   unregister helper used by the package-level test for clean teardown.
//
//   Test-package convention follows pkg/processor/registry_test.go: the
//   test file lives in `package codec` (white-box) so it can call
//   unregister() directly. Each test cleans up the singleton via
//   t.Cleanup so `go test -count>1` is idempotent.

package codec

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// unregisterForTest deletes every supplied codec name from the singleton.
// Counterpart of pkg/processor/registry_test.go's helper.
func unregisterForTest(names ...string) {
	for _, n := range names {
		unregister(n)
	}
}

// ── JSON codec tests ────────────────────────────────────────────────────────────────

func TestJSON_Decode_Object(t *testing.T) {
	got, err := JSON{}.Decode([]byte(`{"a":1,"b":"two"}`))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	m, ok := got.(map[string]any)
	if !ok {
		t.Fatalf("Decode returned %T, want map[string]any", got)
	}
	if m["a"] != float64(1) {
		t.Errorf("m[a] = %v, want 1 (json numbers decode to float64)", m["a"])
	}
	if m["b"] != "two" {
		t.Errorf("m[b] = %v, want \"two\"", m["b"])
	}
}

func TestJSON_Decode_Array(t *testing.T) {
	got, err := JSON{}.Decode([]byte(`[1, 2, 3]`))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	a, ok := got.([]any)
	if !ok {
		t.Fatalf("Decode returned %T, want []any", got)
	}
	if len(a) != 3 {
		t.Errorf("len(a) = %d, want 3", len(a))
	}
}

func TestJSON_Decode_MalformedReturnsError(t *testing.T) {
	_, err := JSON{}.Decode([]byte(`{not-json`))
	if err == nil {
		t.Fatal("Decode(malformed) = nil error, want error")
	}
}

func TestJSON_Encode_RoundTrip(t *testing.T) {
	// Use a stable input: a struct, not a map, so the JSON output is
	// field-order-deterministic. We avoid maps here because
	// encoding/json sorts map keys, but we want to assert byte equality
	// with a hand-written expected value.
	type payload struct {
		A int    `json:"a"`
		B string `json:"b"`
	}
	in := payload{A: 7, B: "hello"}

	enc, err := JSON{}.Encode(in)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	expected := `{"a":7,"b":"hello"}`
	if !bytes.Equal(enc, []byte(expected)) {
		t.Errorf("Encode output = %s, want %s", enc, expected)
	}

	// Now decode it back through the same codec. The round-trip
	// exercises both halves of the Codec contract.
	dec, err := JSON{}.Decode(enc)
	if err != nil {
		t.Fatalf("Decode(encoded): %v", err)
	}
	m, ok := dec.(map[string]any)
	if !ok {
		t.Fatalf("Decode returned %T, want map[string]any", dec)
	}
	if m["a"] != float64(7) {
		t.Errorf("round-trip m[a] = %v, want 7", m["a"])
	}
	if m["b"] != "hello" {
		t.Errorf("round-trip m[b] = %v, want \"hello\"", m["b"])
	}
}

func TestJSON_Encode_UnsupportedTypeReturnsError(t *testing.T) {
	// Channels are not marshalable by encoding/json.
	_, err := JSON{}.Encode(make(chan int))
	if err == nil {
		t.Fatal("Encode(chan) = nil error, want *json.UnsupportedTypeError")
	}
}

// ── Plain codec tests ──────────────────────────────────────────────────────────────

func TestPlain_Decode_ReturnsInputVerbatim(t *testing.T) {
	in := []byte("hello world")
	got, err := Plain{}.Decode(in)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	b, ok := got.([]byte)
	if !ok {
		t.Fatalf("Decode returned %T, want []byte", got)
	}
	// bytes.Equal, not pointer-equal: the contract says "verbatim",
	// not "the same backing array". A copy is allowed.
	if !bytes.Equal(b, in) {
		t.Errorf("Decode output = %q, want %q", b, in)
	}
}

func TestPlain_Decode_EmptyInput(t *testing.T) {
	got, err := Plain{}.Decode([]byte{})
	if err != nil {
		t.Fatalf("Decode(empty): %v", err)
	}
	b, ok := got.([]byte)
	if !ok {
		t.Fatalf("Decode returned %T, want []byte", got)
	}
	if len(b) != 0 {
		t.Errorf("Decode(empty) returned %d bytes, want 0", len(b))
	}
}

func TestPlain_Decode_NilInput(t *testing.T) {
	got, err := Plain{}.Decode(nil)
	if err != nil {
		t.Fatalf("Decode(nil): %v", err)
	}
	b, ok := got.([]byte)
	if !ok {
		t.Fatalf("Decode returned %T, want []byte", got)
	}
	if b == nil {
		// This is fine — identity-preservation is allowed. The
		// downstream caller treats nil and zero-length []byte the
		// same way.
		return
	}
	if len(b) != 0 {
		t.Errorf("Decode(nil) returned %d bytes, want 0", len(b))
	}
}

func TestPlain_Encode_RoundTrip(t *testing.T) {
	in := []byte("payload bytes \x00\x01\x02 binary safe")
	enc, err := Plain{}.Encode(in)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.Equal(enc, in) {
		t.Errorf("Encode output = %q, want %q", enc, in)
	}

	// Round-trip back through Decode.
	dec, err := Plain{}.Decode(enc)
	if err != nil {
		t.Fatalf("Decode(encoded): %v", err)
	}
	out, ok := dec.([]byte)
	if !ok {
		t.Fatalf("Decode returned %T, want []byte", dec)
	}
	if !bytes.Equal(out, in) {
		t.Errorf("round-trip out = %q, want %q", out, in)
	}
}

func TestPlain_Encode_NonBytesReturnsError(t *testing.T) {
	_, err := Plain{}.Encode("not bytes")
	if err == nil {
		t.Fatal("Encode(string) = nil error, want error")
	}
	// We expose the error type only via its message string, not a
	// sentinel value — match by substring to keep the contract loose.
	if !strings.Contains(err.Error(), "[]byte") {
		t.Errorf("error message %q does not mention []byte", err.Error())
	}
}

// ── Registry tests ────────────────────────────────────────────────────────────────

// testCodec is a stub codec for registry tests. We do NOT use JSON{} or
// Plain{} for these because they self-register in init() and we want
// the registry tests to be independent of the production codec set.
type testCodec struct {
	marker string
}

func (testCodec) Decode(raw []byte) (any, error) { return string(raw), nil }
func (testCodec) Encode(payload any) ([]byte, error) {
	if s, ok := payload.(string); ok {
		return []byte(s), nil
	}
	return nil, errors.New("testCodec: not a string")
}

func TestRegistry_BuildAndHas(t *testing.T) {
	name := "test-codec-build-" + t.Name()
	Register(name, testCodec{marker: name})
	t.Cleanup(func() { unregisterForTest(name) })

	if !Has(name) {
		t.Fatalf("Has(%q) = false, want true", name)
	}

	c, err := Build(name)
	if err != nil {
		t.Fatalf("Build(%q): %v", name, err)
	}
	if c == nil {
		t.Fatal("Build returned nil codec")
	}

	// Exercise the codec through the Codec interface (Decode + Encode).
	enc, err := c.Encode("payload")
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	dec, err := c.Decode(enc)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if dec != "payload" {
		t.Errorf("round-trip = %q, want \"payload\"", dec)
	}
}

func TestRegistry_Build_UnknownReturnsError(t *testing.T) {
	unknownName := "this-codec-does-not-exist-" + t.Name()
	c, err := Build(unknownName)
	if err == nil {
		t.Fatal("Build(unknown) = nil error, want error")
	}
	if c != nil {
		t.Errorf("Build(unknown) returned non-nil %v, want nil", c)
	}
	if !strings.Contains(err.Error(), unknownName) {
		t.Errorf("error message %q does not mention unknown name %q", err.Error(), unknownName)
	}
}

func TestRegistry_Names(t *testing.T) {
	// Snapshot the names that exist before we register ours, then check
	// ours are added and the result is sorted.
	before := Names()

	names := []string{
		"test-names-zzz-" + t.Name(),
		"test-names-aaa-" + t.Name(),
	}
	for _, n := range names {
		Register(n, testCodec{})
	}
	t.Cleanup(func() { unregisterForTest(names...) })

	after := Names()
	for _, n := range names {
		if !slices.Contains(after, n) {
			t.Errorf("Names() missing registered name %q", n)
		}
	}
	if slices.Contains(before, names[0]) {
		// Sanity: our test names are unique to this test. If we ever
		// collide, the test framework's per-name uniqueness guarantee
		// has broken.
		t.Errorf("test name %q leaked from a previous run", names[0])
	}

	// Sorted-order guarantee — the generic core delegates to sort.Strings.
	sorted := slices.Clone(after)
	slices.Sort(sorted)
	if !slices.Equal(after, sorted) {
		t.Errorf("Names() is not sorted: got %v", after)
	}
}

func TestRegistry_Register_DuplicatePanics(t *testing.T) {
	duplicateName := "test-codec-dup-" + t.Name()
	Register(duplicateName, testCodec{})
	t.Cleanup(func() { unregisterForTest(duplicateName) })

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("Register should panic on duplicate name; got no panic")
		}
	}()

	Register(duplicateName, testCodec{})
}

// TestRegistry_BuiltinCodecsPresent — the JSON and Plain codecs register
// themselves via init() at package load. This test verifies they are
// resolvable by name without a blank import (i.e. they are in-package
// and init() has run by the time tests execute).
func TestRegistry_BuiltinCodecsPresent(t *testing.T) {
	for _, name := range []string{"json", "plain"} {
		if !Has(name) {
			t.Errorf("Has(%q) = false; the built-in codec should self-register via init()", name)
		}
		c, err := Build(name)
		if err != nil {
			t.Errorf("Build(%q): %v", name, err)
		}
		if c == nil {
			t.Errorf("Build(%q) returned nil codec", name)
		}
	}
}
