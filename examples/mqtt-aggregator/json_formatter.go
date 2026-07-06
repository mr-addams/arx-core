// JSONFormatter — example-owned formatter that turns a *plugin.Event
// with *SensorReading payload into a single JSON object. Used by
// the four TypedSink routes to publish a uniform JSON shape on each
// of the out/<type> topics.
//
// The Formatter is the SINGLE place where the SensorReading wire
// shape is defined. TypedSink does not format; it dispatches and
// delegates. The discovery.go publisher's value_template reads
// {{ value_json.value }} — the "value" key below MUST match.
//
// This is a minimal JSON formatter; the example does not need
// envelope-mirroring (Stream, Source, SourceType) because the
// downstream consumer (a mosquitto_sub file-log) only cares about
// the SensorReading fields. A more elaborate product would mirror
// the envelope into a top-level "envelope" sub-object.
package main

import (
	"encoding/json"
	"fmt"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/sink/format"
)

// Compile-time check: JSONFormatter must satisfy format.Formatter.
var _ format.Formatter = (*JSONFormatter)(nil)

// JSONFormatter serialises a *plugin.Event with *SensorReading
// payload to a single JSON object. No trailing newline; the
// downstream mqtt sink appends the MQTT framing on its own.
type JSONFormatter struct{}

// Format implements format.Formatter. A nil event or a non-Sensor
// payload is a configuration error — fail loudly so a mis-wired
// chain surfaces at the first observation, not silently in the
// output file.
func (j *JSONFormatter) Format(event *plugin.Event) ([]byte, error) {
	if event == nil {
		return nil, fmt.Errorf("json formatter: nil event")
	}
	r, ok := event.Payload.(*SensorReading)
	if !ok {
		return nil, fmt.Errorf("json formatter: payload is %T, expected *SensorReading", event.Payload)
	}
	return json.Marshal(r)
}
