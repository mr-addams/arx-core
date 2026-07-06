package main

import (
	"context"
	"time"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/runtime"
)

// SourceClassifier is the second step in the mqtt-aggregator's processor
// chain. It runs AFTER the JSON decode-step (pkg/processor/mqttdecode
// inside pkg/processor.Chain) and turns the decoded map[string]any payload
// into a concrete *SensorReading with the routing Type set.
//
// Per Decision 26, the classifier is the EXAMPLE-OWNED routing primitive.
// pkg/* stays single-topic-per-instance; per-event topic routing lives here,
// in product code. This keeps arx-core generic and pushes the product
// decision (which topic prefix maps to which Type) into the demo that
// owns that decision.
//
// The classifier implements BOTH runtime.LineProcessor and
// runtime.LineProcessorFactory in one type — the engine does a type-assert
// on entry (engine.go ~line 84) and fails fast otherwise. The precedent
// is examples/logaggregator/filter.go and pkg/processor/mqttdecode
// (which also pair the two interfaces).
type SourceClassifier struct{}

// Compile-time interface checks — both must hold for runtime.Run to
// accept this value. Mirrors the pattern in pkg/processor/mqttdecode
// (the same package whose processor this one composes with).
var (
	_ runtime.LineProcessor        = (*SourceClassifier)(nil)
	_ runtime.LineProcessorFactory = (*SourceClassifier)(nil)
)

// Build implements runtime.LineProcessorFactory. The classifier is
// stateless, so we return nil state — the engine passes it through
// to Process on each call without inspecting it. Reload is a no-op
// for the same reason.
func (c *SourceClassifier) Build(streamName, pipeName string, pipeIdx int, shared runtime.SharedResources) (runtime.ProcessorState, error) {
	return nil, nil
}

// Reload implements runtime.LineProcessorFactory. Stateless — return
// the previous state unchanged, per the documented no-op pattern
// (see examples/logaggregator/filter.go and pkg/processor/mqttdecode
// for the same contract).
func (c *SourceClassifier) Reload(old runtime.ProcessorState, ctx context.Context) (runtime.ProcessorState, error) {
	return old, nil
}

// classifyTopic picks the Type discriminator for a given inbound mqtt.topic
// based on the prefix table documented in T14.2. The table is the EXAMPLE's
// product policy (which topic names belong to which sensor class); pkg/*
// does not know about it.
//
// The match is prefix-based: a topic like "sensors/th-1/temp" hits the
// "sensors/th*/temp" rule and returns "temperature". Unknown topics
// return "" — the Process method then pass-throughs the event without
// dropping it (this is a demo, not a security gate, per the T14.2 brief).
func classifyTopic(topic string) string {
	switch {
	case matchesTemp(topic):
		return "temperature"
	case matchesHumidity(topic):
		return "humidity"
	case matchesCo(topic):
		return "co"
	case matchesLux(topic):
		return "illuminance"
	default:
		return ""
	}
}

// matchesTemp / matchesHumidity / matchesCo / matchesLux are the
// per-rule matchers. The brief's prefix table (T14.2) is the source
// of truth — any change here MUST be reflected in T14.2 and the
// docker-compose sensor configs in sensors/*.json.
func matchesTemp(topic string) bool {
	segs := splitTopic(topic)
	return len(segs) == 3 && segs[0] == "sensors" && hasDevicePrefix(segs[1], "th") && segs[2] == "temp"
}

func matchesHumidity(topic string) bool {
	segs := splitTopic(topic)
	return len(segs) == 3 && segs[0] == "sensors" && hasDevicePrefix(segs[1], "th") && segs[2] == "humidity"
}

func matchesCo(topic string) bool {
	segs := splitTopic(topic)
	return len(segs) >= 2 && segs[0] == "sensors" && hasDevicePrefix(segs[1], "co")
}

func matchesLux(topic string) bool {
	segs := splitTopic(topic)
	return len(segs) >= 2 && segs[0] == "sensors" && hasDevicePrefix(segs[1], "lux")
}

// splitTopic is a tiny hand-rolled split — keeps the per-rule
// matchers free of the strings-import noise and the slice is
// short-lived (the per-rule functions read length and indexed
// segments only, then drop it).
//
// A leading '/' is trimmed defensively: mqtt-simulator's own README
// examples are inconsistent about whether PREFIX/LIST joins produce
// a leading slash, and we could not verify the exact join behaviour
// against the library source at review time. Stripping one leading
// separator costs nothing and removes the ambiguity either way.
func splitTopic(topic string) []string {
	if len(topic) > 0 && topic[0] == '/' {
		topic = topic[1:]
	}
	out := make([]string, 0, 4)
	start := 0
	for i := 0; i < len(topic); i++ {
		if topic[i] == '/' {
			out = append(out, topic[start:i])
			start = i + 1
		}
	}
	out = append(out, topic[start:])
	return out
}

// hasDevicePrefix matches the brief's "th*", "co*", "lux*" notation:
// the device segment is either exactly the prefix ("th", "co", "lux")
// or the prefix followed by '-' and any number of additional
// characters ("th-1", "th-kitchen", "co-2", "lux-lamp", ...).
func hasDevicePrefix(s, prefix string) bool {
	if s == prefix {
		return true
	}
	if len(s) > len(prefix) && s[:len(prefix)] == prefix && s[len(prefix)] == '-' {
		return true
	}
	return false
}

// Process implements runtime.LineProcessor. The decode-step has already
// replaced entry.Payload with a map[string]any (the json codec's output).
// We type-assert that shape, coerce the JSON fields into a SensorReading,
// tag it with the Type picked by classifyTopic, and return a new Event
// whose Payload is *SensorReading.
//
// Failure modes are pass-through (no drop, no Skip) for an unknown topic
// or a non-JSON-shaped payload — this is a demo, not a security pipeline,
// and the brief explicitly says "unknown-topic — pass-through (not Skip,
// not drop)". The downstream TypedSink then routes anything that carries
// a recognized Type; payloads with Type == "" are dropped at the sink
// boundary (unknown-type does not panic — see typed_sink.go for the
// drop-vs-error choice).
func (c *SourceClassifier) Process(ctx context.Context, entry *plugin.Event, state runtime.ProcessorState, evctx runtime.EventContext) runtime.Action {
	if entry == nil {
		// Defensive — runtime never delivers a nil entry, but a
		// misconfigured pipeline is easier to debug as a drop
		// than as a nil-deref panic.
		return runtime.Action{Skip: true}
	}

	topic := entry.Envelope.Metadata["mqtt.topic"]

	// Coerce decoded payload into *SensorReading. The decode-step
	// emitted a map[string]any (json codec); we read the fields the
	// mqtt-simulator configs publish and shape them into the
	// example-owned type.
	m, ok := entry.Payload.(map[string]any)
	if !ok {
		// Unexpected payload shape from a previous step. Pass-through
		// (no Skip) so a misconfiguration does not silently lose
		// events the demo is supposed to illustrate. The TypedSink
		// downstream will drop unknown-type events (Type == "").
		out := &plugin.Event{
			Envelope: entry.Envelope,
			Payload:  entry.Payload,
		}
		return runtime.Action{Payload: out}
	}

	reading := buildReading(m, topic)

	// Pass-through the original envelope — the engine reads
	// Envelope.Level for metrics; the classifier never sets Level
	// (the source populates it from MQTT QoS metadata upstream).
	out := &plugin.Event{
		Envelope: entry.Envelope,
		Payload:  reading,
	}
	return runtime.Action{Payload: out}
}

// buildReading turns the decoded map[string]any into a concrete
// *SensorReading. The map's keys are the JSON field names the
// mqtt-simulator configs publish; the JSON struct tags in payload.go
// pick them up on the sink's encode side.
//
// We tolerate missing fields: a mqtt-simulator that publishes a bare
// number still yields a SensorReading with Type and SourceTopic set
// and Value/Unit/Device as their zero values. The classifier
// pass-throughs (no drop) any payload that does not even produce a
// map — the type-assertion in Process handles that case separately.
func buildReading(m map[string]any, topic string) *SensorReading {
	r := &SensorReading{
		Type:        classifyTopic(topic),
		SourceTopic: topic,
	}
	if v, ok := m["value"]; ok {
		if f, ok := v.(float64); ok {
			r.Value = f
		}
	}
	if v, ok := m["unit"]; ok {
		if s, ok := v.(string); ok {
			r.Unit = s
		}
	}
	if v, ok := m["device"]; ok {
		if s, ok := v.(string); ok {
			r.Device = s
		}
	}
	if v, ok := m["timestamp"]; ok {
		// mqtt-simulator publishes ISO-8601 strings, but json
		// decoding into a map[string]any leaves strings as
		// strings; we accept both string and time.Time shapes
		// for resilience.
		switch tv := v.(type) {
		case string:
			if t, err := time.Parse(time.RFC3339, tv); err == nil {
				r.Timestamp = t
			}
		case time.Time:
			r.Timestamp = tv
		}
	}
	return r
}
