// Package main — the mqtt-aggregator example application.
//
// WHAT THIS FILE OWNS:
//   - SensorReading — the example-owned product payload. After the JSON
//     decode-processor (pkg/processor/mqttdecode) runs, the source-side
//     []byte payload becomes a map[string]any; the example's classifier
//     (filter.go) coerces the shape into a concrete *SensorReading and
//     tags it with the routing Type. TypedSink (typed_sink.go) then
//     dispatches on Type to the correct downstream topic.
//
// BOUNDARY PROOF:
//   - SensorReading is intentionally NOT exported from arx-core. The
//     arx-core contract says "Payload is plugin-owned" (pkg/plugin/event.go);
//     this file is the canonical example of that ownership for the MQTT
//     family.
//
// SHAPE NOTES:
//   - The fields mirror what the mqtt-simulator configs in sensors/*.json
//     publish, plus a Type discriminator and SourceTopic echo that the
//     classifier fills in. The HA Discovery payload (discovery.go) and
//     the file-consumer output both read the JSON shape with lower-case
//     keys, so the struct tags below are wire-stable — do not rename
//     them without updating docker-compose consumer expectations and the
//     HA sensor.mqtt value_template in discovery.go.
package main

import "time"

// SensorReading — the product-shaped payload that flows from the JSON
// decode step (map[string]any → *SensorReading inside the classifier) to
// the TypedSink router (typed_sink.go → pkg/sink/mqtt). The classifier
// populates Type from the inbound mqtt.topic (per the prefix table in
// filter.go); the value/units/source/device fields come straight from
// the decoded JSON.
//
// The struct is intentionally narrow: 4 logical channels (temperature,
// humidity, co, illuminance) share one type, distinguished by Type at
// the Sink boundary. A future per-sensor-type payload would split this
// into 4 structs; for the demo, a single struct with Type-tagged
// routing is the cleanest proof of the Sink-aggregation pattern
// (Decision 26).
type SensorReading struct {
	// Type is the routing discriminator, set by the classifier. It is
	// one of "temperature", "humidity", "co", "illuminance" — these
	// strings also appear as the output-topic suffix in TypedSink
	// (typed_sink.go) and as the HA object_id in DiscoveryPublisher
	// (discovery.go). Renaming any of these requires coordinated
	// changes in three files.
	Type string `json:"type"`

	// Value is the numeric reading. JSON numbers decode to float64,
	// which the underlying encoding/json package guarantees; we
	// re-encode without loss on the sink side.
	Value float64 `json:"value"`

	// Unit is the human-readable unit string ("C", "%", "ppm", "lx").
	// Forwarded to HA via the unit_of_measurement field in the
	// Discovery config payload.
	Unit string `json:"unit"`

	// Device is a stable per-emulator identifier (e.g. "th-1", "co-2").
	// The mqtt-simulator configs in sensors/*.json publish this; the
	// classifier passes it through unchanged. Useful as a HA
	// secondary_identifier in the future — not yet wired.
	Device string `json:"device"`

	// SourceTopic is the inbound mqtt.topic the classifier observed.
	// Echoed onto the payload so downstream consumers (file-log, HA
	// via JSON attributes if configured) can see the original source
	// even after Type-based routing.
	SourceTopic string `json:"source_topic"`

	// Timestamp is the wall-clock time the simulator attached. The
	// arx-core Envelope.Timestamp remains the canonical event time;
	// this field is product-side metadata and may be empty if the
	// upstream payload omits it.
	Timestamp time.Time `json:"timestamp"`
}
