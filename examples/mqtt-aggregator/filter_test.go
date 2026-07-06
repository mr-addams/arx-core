// Unit tests for the SourceClassifier (filter.go) and the underlying
// classifyTopic / buildReading helpers. These tests cover the routing
// rules documented in T14.2 (the "sensors/th*/temp" prefix table) and
// the pass-through behaviour for unknown topics / non-JSON payloads.
//
// Tests are pure stdlib (no testify, no go-coder-navi helpers) to keep
// the example's dependency closure minimal — `go test ./...` inside
// examples/mqtt-aggregator/ should work without any extra modules.
package main

import (
	"context"
	"testing"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/runtime"
)

// TestClassifyTopic covers each rule in the prefix table plus the
// unknown-topic fall-through. A topic that hits a rule returns the
// matching Type; a topic that hits no rule returns "" (Process
// pass-throughs the event with Type == ""; the sink then drops it).
func TestClassifyTopic(t *testing.T) {
	cases := []struct {
		name  string
		topic string
		want  string
	}{
		// Per-rule matches — the brief's prefix table verbatim.
		{"temperature-th-1", "sensors/th-1/temp", "temperature"},
		{"temperature-th-kitchen", "sensors/th-kitchen/temp", "temperature"},
		{"temperature-bare-th", "sensors/th/temp", "temperature"},
		{"humidity-th-1", "sensors/th-1/humidity", "humidity"},
		{"humidity-th-2", "sensors/th-2/humidity", "humidity"},
		{"co-bare", "sensors/co", "co"},
		{"co-1", "sensors/co-1", "co"},
		{"co-warehouse", "sensors/co-warehouse", "co"},
		{"lux-bare", "sensors/lux", "illuminance"},
		{"lux-kitchen", "sensors/lux-kitchen", "illuminance"},

		// Negative cases — topics that look similar but miss the rule.
		{"unknown-prefix", "other/th-1/temp", ""},
		{"unknown-metric", "sensors/th-1/pressure", ""},
		{"empty", "", ""},
		{"root-only", "sensors", ""},
		{"two-segments", "sensors/x", ""},
		{"non-matching-co", "sensors/cos-1", ""}, // "cos-1" does not have the "co" device prefix
		{"non-matching-lux", "sensors/luxometer", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := classifyTopic(c.topic)
			if got != c.want {
				t.Errorf("classifyTopic(%q) = %q, want %q", c.topic, got, c.want)
			}
		})
	}
}

// TestProcess_TypedPayload verifies the happy path: a decoded JSON
// payload (map[string]any) plus a topic in Metadata produce a
// *SensorReading with Type set and the source topic echoed.
func TestProcess_TypedPayload(t *testing.T) {
	c := &SourceClassifier{}
	entry := &plugin.Event{
		Envelope: plugin.Envelope{
			Metadata: map[string]string{"mqtt.topic": "sensors/th-1/temp"},
		},
		Payload: map[string]any{
			"value":  21.5,
			"unit":   "C",
			"device": "th-1",
		},
	}
	action := c.Process(context.Background(), entry, nil, runtime.EventContext{})
	if action.Skip {
		t.Fatalf("Process returned Skip=true on a well-formed entry")
	}
	if action.Payload == nil {
		t.Fatalf("Process returned a nil Payload on a well-formed entry")
	}
	r, ok := action.Payload.Payload.(*SensorReading)
	if !ok {
		t.Fatalf("Process returned Payload of type %T, want *SensorReading", action.Payload.Payload)
	}
	if r.Type != "temperature" {
		t.Errorf("Type = %q, want %q", r.Type, "temperature")
	}
	if r.Value != 21.5 {
		t.Errorf("Value = %v, want 21.5", r.Value)
	}
	if r.Unit != "C" {
		t.Errorf("Unit = %q, want %q", r.Unit, "C")
	}
	if r.Device != "th-1" {
		t.Errorf("Device = %q, want %q", r.Device, "th-1")
	}
	if r.SourceTopic != "sensors/th-1/temp" {
		t.Errorf("SourceTopic = %q, want %q", r.SourceTopic, "sensors/th-1/temp")
	}
}

// TestProcess_UnknownTopicPassThrough verifies the brief's pass-through
// rule for unknown topics: the entry is forwarded with the original
// payload and Type == "". This is a demo, not a security gate (T14.2
// brief: "unknown-topic — pass-through (not Skip, not drop)").
func TestProcess_UnknownTopicPassThrough(t *testing.T) {
	c := &SourceClassifier{}
	rawPayload := map[string]any{"value": 99.0, "unit": "x"}
	entry := &plugin.Event{
		Envelope: plugin.Envelope{
			Metadata: map[string]string{"mqtt.topic": "other/th-1/temp"},
		},
		Payload: rawPayload,
	}
	action := c.Process(context.Background(), entry, nil, runtime.EventContext{})
	if action.Skip {
		t.Fatalf("Process returned Skip=true on an unknown-topic pass-through")
	}
	r, ok := action.Payload.Payload.(*SensorReading)
	if !ok {
		t.Fatalf("Process Payload type = %T, want *SensorReading", action.Payload.Payload)
	}
	if r.Type != "" {
		t.Errorf("Type = %q, want \"\" (pass-through)", r.Type)
	}
	if r.Value != 99.0 {
		t.Errorf("Value = %v, want 99.0 (preserved from decoded payload)", r.Value)
	}
	if r.SourceTopic != "other/th-1/temp" {
		t.Errorf("SourceTopic = %q, want %q", r.SourceTopic, "other/th-1/temp")
	}
}

// TestProcess_NonJSONPayloadPassesThrough verifies the "previous step
// emitted something other than a map" path: the entry is forwarded
// with the original payload intact, not coerced into a SensorReading.
// This avoids silently dropping an event just because the chain
// upstream is misconfigured.
func TestProcess_NonJSONPayloadPassesThrough(t *testing.T) {
	c := &SourceClassifier{}
	original := []byte("not a map, this is raw bytes")
	entry := &plugin.Event{
		Envelope: plugin.Envelope{
			Metadata: map[string]string{"mqtt.topic": "sensors/th-1/temp"},
		},
		Payload: original,
	}
	action := c.Process(context.Background(), entry, nil, runtime.EventContext{})
	if action.Skip {
		t.Fatalf("Process returned Skip=true on a non-map payload")
	}
	if got, ok := action.Payload.Payload.([]byte); !ok || string(got) != "not a map, this is raw bytes" {
		t.Errorf("Process did not pass through the non-map payload verbatim, got %T %v", action.Payload.Payload, action.Payload.Payload)
	}
}

// TestProcess_NilEntry is a defensive guard: a nil entry must be a
// Skip rather than a nil-deref panic. The runtime never delivers a
// nil entry, but a misconfigured pipeline is easier to debug as a
// drop than a crash.
func TestProcess_NilEntry(t *testing.T) {
	c := &SourceClassifier{}
	action := c.Process(context.Background(), nil, nil, runtime.EventContext{})
	if !action.Skip {
		t.Errorf("Process(nil entry) = %+v, want Skip=true", action)
	}
}

// TestBuildReading_MissingFields verifies the helper tolerates
// missing fields: a map that only carries "value" still produces a
// *SensorReading with Type set and the rest as zero values.
func TestBuildReading_MissingFields(t *testing.T) {
	r := buildReading(map[string]any{"value": 42.0}, "sensors/co-1")
	if r.Type != "co" {
		t.Errorf("Type = %q, want co", r.Type)
	}
	if r.Value != 42.0 {
		t.Errorf("Value = %v, want 42.0", r.Value)
	}
	if r.Unit != "" {
		t.Errorf("Unit = %q, want \"\" (absent in input)", r.Unit)
	}
	if r.Device != "" {
		t.Errorf("Device = %q, want \"\" (absent in input)", r.Device)
	}
}

// TestBuildReading_RFC3339Timestamp verifies the timestamp helper
// accepts ISO-8601 strings (mqtt-simulator format) and rejects
// malformed values by leaving the field at its zero value.
func TestBuildReading_RFC3339Timestamp(t *testing.T) {
	r := buildReading(map[string]any{
		"value":     1.0,
		"timestamp": "2026-07-06T12:00:00Z",
	}, "sensors/lux-kitchen")
	if r.Timestamp.IsZero() {
		t.Errorf("Timestamp is zero; expected a parsed RFC3339 value")
	}
	if r.Type != "illuminance" {
		t.Errorf("Type = %q, want illuminance", r.Type)
	}

	// Malformed timestamp is tolerated, not fatal.
	r2 := buildReading(map[string]any{
		"value":     2.0,
		"timestamp": "not-a-real-timestamp",
	}, "sensors/lux")
	if !r2.Timestamp.IsZero() {
		t.Errorf("Timestamp = %v, want zero (unparseable input)", r2.Timestamp)
	}
}
