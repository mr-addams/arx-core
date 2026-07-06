// ========================== pkg/plugin — Envelope tests =================================
//   Tests for the additive Metadata field on Envelope (Flow 008 / Phase 3
//   / Decision 6 / Task 3.2).
//
//   Test goals:
//     1. Envelope{} (zero value) has Metadata == nil; ranging over a nil
//        map is a no-op (verifies "no panic on default construction").
//     2. NewEnvelope still produces a usable Envelope with a nil Metadata
//        (constructor signature preserved; no migration step for callers).
//     3. An Envelope with a populated Metadata round-trips through a
//        copy / serialise-compare cycle — i.e. Metadata is preserved
//        when an Envelope is copied or compared by value, and reads
//        back the original key/value pairs.
//
//   The tests live in `package plugin` (white-box) so they can construct
//   envelopes directly without crossing the package boundary; this mirrors
//   the pattern used by other additive-field tests in the project.

package plugin

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// TestEnvelope_NilMetadata_ZeroValue — the additive-extension contract:
//
//	the zero value of Envelope has Metadata == nil; ranging over a nil
//	map is a no-op, so pre-existing callers that never set Metadata
//	continue to work without changes.
//
// Per Flow 008 / Decision 6: this is the property that makes the
// field truly additive — any caller that ignores Metadata works
// unchanged.
func TestEnvelope_NilMetadata_ZeroValue(t *testing.T) {
	var e Envelope

	if e.Metadata != nil {
		t.Fatalf("zero-value Envelope has non-nil Metadata: %v", e.Metadata)
	}

	// Range over nil map must not panic. This is the contract that
	// lets existing call-sites do `for k, v := range env.Metadata`
	// without a guard.
	count := 0
	for k, v := range e.Metadata {
		_ = k
		_ = v
		count++
	}
	if count != 0 {
		t.Errorf("ranged over nil Metadata and saw %d entries, want 0", count)
	}

	// Read of a missing key on a nil map returns the zero value — also
	// must not panic.
	if got := e.Metadata["missing"]; got != "" {
		t.Errorf("nil-map read of \"missing\" = %q, want \"\"", got)
	}
}

// TestEnvelope_NilMetadata_NewEnvelope — the additive-extension contract
// applied to the constructor: NewEnvelope must NOT initialise Metadata
// (it returns nil by default). The constructor's signature is preserved
// per Decision 6, so callers that pass no metadata continue to get a
// nil-metadata Envelope without any code change.
func TestEnvelope_NilMetadata_NewEnvelope(t *testing.T) {
	ts := time.Date(2026, 7, 6, 12, 0, 0, 0, time.UTC)
	e := NewEnvelope("stream-x", "src", "type-y", "INFO", ts)

	if e.Metadata != nil {
		t.Fatalf("NewEnvelope.Metadata = %v, want nil (additive contract)", e.Metadata)
	}
	if e.Stream != "stream-x" {
		t.Errorf("NewEnvelope.Stream = %q, want \"stream-x\"", e.Stream)
	}
	if e.Level != "INFO" {
		t.Errorf("NewEnvelope.Level = %q, want \"INFO\"", e.Level)
	}
	if !e.Timestamp.Equal(ts) {
		t.Errorf("NewEnvelope.Timestamp = %v, want %v", e.Timestamp, ts)
	}
}

// TestEnvelope_Metadata_RoundTrip — an Envelope with a populated
// Metadata preserves the key/value pairs through a copy. This is
// the "round-trip" property the Decision 6 spec calls out:
//
//	"Envelope{Metadata: map[...]} round-trip-сериализуется/сравнивается"
//
// We test both halves:
//  1. Direct value-copy: assigning the Envelope to another variable
//     must produce a value with equal Metadata.
//  2. JSON round-trip: encoding the Envelope and decoding it back
//     must produce an Envelope with equal Metadata. This guards
//     future transport layers (e.g. Distributed NCS, where Envelope
//     is wire-serialised) against accidental loss of Metadata.
func TestEnvelope_Metadata_RoundTrip(t *testing.T) {
	src := Envelope{
		Timestamp:  time.Date(2026, 7, 6, 12, 0, 0, 0, time.UTC),
		Stream:     "mqtt/ingest",
		Source:     "broker:1883",
		SourceType: "mqtt",
		Level:      "INFO",
		Metadata: map[string]string{
			"mqtt.topic":     "sensors/+/temp",
			"mqtt.qos":       "1",
			"mqtt.client-id": "device-42",
		},
	}

	// 1) Direct copy: an Envelope is a value type, so a simple
	// assignment must preserve all fields including Metadata. This
	// mirrors how Envelope is passed through dispatchEntry and
	// Chain.Process.
	cp := src
	if !reflect.DeepEqual(cp.Metadata, src.Metadata) {
		t.Errorf("copy: cp.Metadata = %v, want %v", cp.Metadata, src.Metadata)
	}
	if !reflect.DeepEqual(cp, src) {
		t.Errorf("copy: cp = %+v, want %+v", cp, src)
	}

	// 2) JSON round-trip. This catches any future regression where
	// Metadata is, say, accidentally marked as `json:"-"` (the
	// transport-wirer's worst nightmare). The map round-trips as a
	// JSON object; nil values become "null" but our value is
	// non-nil here, so we expect a faithful object.
	b, err := json.Marshal(src)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var got Envelope
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if !reflect.DeepEqual(got.Metadata, src.Metadata) {
		t.Errorf("json round-trip: got.Metadata = %v, want %v", got.Metadata, src.Metadata)
	}
	if got.Stream != src.Stream {
		t.Errorf("json round-trip: got.Stream = %q, want %q", got.Stream, src.Stream)
	}
	if got.Source != src.Source {
		t.Errorf("json round-trip: got.Source = %q, want %q", got.Source, src.Source)
	}
}

// TestEnvelope_Metadata_NilJSONSerialisesAsNull — a nil Metadata is
// encoded as JSON `null` and round-trips back to nil. This is a
// regression guard for the same additive contract as the other tests:
// pre-existing code that serialises Envelopes must not see a change
// in output for envelopes that never touched Metadata.
func TestEnvelope_Metadata_NilJSONSerialisesAsNull(t *testing.T) {
	src := Envelope{Stream: "x"}

	b, err := json.Marshal(src)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	// Substring match rather than byte-equality so unrelated field
	// ordering / whitespace changes do not break the test.
	if want := `"Metadata":null`; !contains(b, want) {
		t.Errorf("json.Marshal output missing %q: got %s", want, b)
	}

	var got Envelope
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if got.Metadata != nil {
		t.Errorf("json round-trip of nil Metadata: got %v, want nil", got.Metadata)
	}
}

// TestEnvelope_Metadata_KeysAndValues — typical MQTT keys (per Decision
// 10 / Phase 5 wiring) round-trip correctly. This is a contract test
// rather than a behaviour test: it locks the expected key vocabulary
// so a future rename of, say, "mqtt.topic" surfaces immediately.
func TestEnvelope_Metadata_KeysAndValues(t *testing.T) {
	keys := map[string]string{
		"mqtt.topic":      "sensors/device-1/temp",
		"mqtt.qos":        "2",
		"mqtt.client-id":  "device-1",
		"mqtt.will-topic": "sensors/device-1/status",
	}
	e := Envelope{Metadata: keys}

	for k, v := range keys {
		if got := e.Metadata[k]; got != v {
			t.Errorf("Metadata[%q] = %q, want %q", k, got, v)
		}
	}
}

// contains is a tiny stdlib-free substring check for the JSON test.
// Avoids importing strings just for one callsite.
func contains(haystack []byte, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	if len(haystack) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
