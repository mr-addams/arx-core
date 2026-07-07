// DiscoveryPublisher — example-owned Home Assistant MQTT Discovery
// publisher. It uses a SEPARATE paho client (not pkg/sink/mqtt) to
// publish 4 retained config messages to the embedded broker at
// startup, then disconnects. The downstream data-pipeline (source
// → decode → classify → TypedSink) starts after Discovery succeeds
// (or fails — see "graceful degradation" below).
//
// RATIONALE (Decision 25):
//
//	HA Discovery is a product-level mechanism — HA-specific JSON
//	shape, HA-specific topic convention homeassistant/.../config,
//	retained-payload pattern. Putting it inside pkg/sink/mqtt
//	would couple the generic sink to a specific consumer. The
//	alternative — using pkg/sink/mqtt.Write for the 4 discovery
//	payloads — would require wrapping them in plugin.Event, which
//	is artificial (Discovery is init-time, not part of the
//	data-flow). A direct paho client is the cleanest answer.
//
// GRACEFUL DEGRADATION:
//
//	If Publish returns an error (broker not yet up, network hiccup,
//	payload serialization fail), the publisher logs and returns the
//	error to the caller. main.go treats it as a warning: data
//	without discovery means HA does not auto-create entities, but
//	the data-pipeline still works. The example does not crash on
//	discovery failure — it is a demo, not a security gate.
//
// BUILD-TAG:
//
//	discovery.go does NOT carry with_mqtt_broker. The paho
//	client is a lightweight dependency (Decision 5), so the
//	publisher is compiled in by default. This is intentional:
//	discovery_test.go can run without the heavy broker tag — the
//	test does not perform a real network publish, it just
//	verifies the JSON shape that the publisher would emit.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/eclipse/paho.golang/paho"
)

// discoveryObject maps a single sensor type to its HA Discovery
// parameters. The four entries together produce 4 config messages
// (one per logical channel: temperature, humidity, co, illuminance).
//
// Fields are kept narrow on purpose: the value_template reads
// {{ value_json.value }} (the SensorReading's "value" field), and
// state_topic points at the TypedSink output (out/<type>) so HA
// subscribes to the same data the file-consumers do.
type discoveryObject struct {
	// objectID is the HA entity id suffix (homeassistant/sensor/<objectID>/config).
	// Must be globally unique per HA instance — we prefix "arx_" to avoid
	// collisions with any other MQTT-driven sensor in the same HA install.
	objectID string

	// name is the human-readable name HA shows in the UI. Matches the
	// objectID without the prefix and with a space between words.
	name string

	// stateTopic is the MQTT topic HA subscribes to. Mirrors the
	// TypedSink output topic for the same Type.
	stateTopic string

	// valueTemplate is a Jinja2 template that extracts the numeric
	// reading from the JSON payload. The example's SensorReading
	// serialises the value field with the json tag "value", so
	// {{ value_json.value }} resolves to the right scalar.
	valueTemplate string

	// unit matches the SensorReading's "unit" field for the
	// corresponding Type.
	unit string

	// deviceClass is the HA integration class
	// (https://www.home-assistant.io/integrations/sensor/#device-class).
	// It drives the UI icon and unit display. "co" uses "carbon_monoxide",
	// "illuminance" uses "illuminance", etc.
	deviceClass string

	// stateClass is the HA measurement classification
	// ("measurement" for instantaneous readings, "total_increasing"
	// for counters, etc.). The example publishes instantaneous
	// sensor readings, so "measurement" applies to all four.
	stateClass string
}

// discoveryObjects is the canonical list of 4 sensor channels.
// Keep in sync with the TypedSink routes (typed_sink.go) and the
// docker-compose consumer topics — the example is one pipeline
// end-to-end, the four object_ids / state_topics MUST agree.
var discoveryObjects = []discoveryObject{
	{
		objectID:      "arx_temperature",
		name:          "Arx Temperature",
		stateTopic:    "out/temperature",
		valueTemplate: "{{ value_json.value }}",
		unit:          "C",
		deviceClass:   "temperature",
		stateClass:    "measurement",
	},
	{
		objectID:      "arx_humidity",
		name:          "Arx Humidity",
		stateTopic:    "out/humidity",
		valueTemplate: "{{ value_json.value }}",
		unit:          "%",
		deviceClass:   "humidity",
		stateClass:    "measurement",
	},
	{
		objectID:      "arx_co",
		name:          "Arx CO",
		stateTopic:    "out/co",
		valueTemplate: "{{ value_json.value }}",
		unit:          "ppm",
		deviceClass:   "carbon_monoxide",
		stateClass:    "measurement",
	},
	{
		objectID:      "arx_lux",
		name:          "Arx Illuminance",
		stateTopic:    "out/illuminance",
		valueTemplate: "{{ value_json.value }}",
		unit:          "lx",
		deviceClass:   "illuminance",
		stateClass:    "measurement",
	},
}

// discoveryPayload is the wire shape of a single
// homeassistant/sensor/<objectID>/config message. Field names
// match the HA MQTT Discovery spec verbatim; do not rename.
//
// Reference: https://www.home-assistant.io/integrations/sensor.mqtt/
type discoveryPayload struct {
	Name              string `json:"name"`
	StateTopic        string `json:"state_topic"`
	ValueTemplate     string `json:"value_template"`
	UnitOfMeasurement string `json:"unit_of_measurement"`
	DeviceClass       string `json:"device_class"`
	StateClass        string `json:"state_class"`
	UniqueID          string `json:"unique_id"`
}

// buildDiscoveryPayload converts one discoveryObject into the JSON
// shape HA expects. UniqueID combines the objectID with a
// "mqtt-aggregator" prefix so the same example can run twice in
// different namespaces without colliding (the docker-compose runs
// a single instance, but a developer spinning up two stacks for
// testing would otherwise get duplicate-entity errors in HA).
func buildDiscoveryPayload(o discoveryObject) (discoveryPayload, error) {
	if o.objectID == "" || o.stateTopic == "" || o.valueTemplate == "" {
		return discoveryPayload{}, fmt.Errorf("discovery: objectID, stateTopic, valueTemplate must be non-empty (got %+v)", o)
	}
	return discoveryPayload{
		Name:              o.name,
		StateTopic:        o.stateTopic,
		ValueTemplate:     o.valueTemplate,
		UnitOfMeasurement: o.unit,
		DeviceClass:       o.deviceClass,
		StateClass:        o.stateClass,
		UniqueID:          "mqtt-aggregator_" + o.objectID,
	}, nil
}

// DiscoveryPublisher is the example-owned publisher. It opens a
// dedicated paho client (separate from the TypedSink's underlying
// sinks) at startup, publishes 4 retained config messages, and
// closes the connection. The lifecycle is short: open → publish 4
// → close. main.go calls Publish before runtime.Run, so a
// successful publish guarantees HA sees the entities before the
// first data event arrives.
type DiscoveryPublisher struct {
	// brokerURL is the broker the publisher connects to. Same
	// host:port as the TypedSink, but the publisher is a one-shot
	// client, not a long-lived sink.
	brokerURL string

	// clientID identifies the publisher's MQTT session. Empty
	// means broker-assigned. The example uses a stable name so
	// the broker's session list is easy to grep when debugging.
	clientID string

	// caCert is the path to a PEM CA bundle the publisher uses
	// to verify the broker's TLS certificate when brokerURL is
	// an ssl:// / tls:// / mqtts:// scheme. Empty means the
	// system trust store is used (works only for public CAs).
	// The demo's self-signed loopback certs require the operator
	// to pass the cert path; main.go passes the server cert
	// itself as the CA — see the comment in main.go for the
	// self-signed-reuse rationale.
	caCert string
}

// NewDiscoveryPublisher returns a publisher configured to talk to
// brokerURL. The actual connection happens inside Publish.
//
// caCert is the path to a PEM CA bundle used to verify the
// broker's TLS certificate when brokerURL uses an ssl:// / tls://
// / mqtts:// scheme. Pass "" to fall back to the system trust
// store (only valid for public CAs).
func NewDiscoveryPublisher(brokerURL, clientID, caCert string) *DiscoveryPublisher {
	return &DiscoveryPublisher{
		brokerURL: brokerURL,
		clientID:  clientID,
		caCert:    caCert,
	}
}

// Publish connects to the broker, publishes 4 retained config
// messages (one per logical channel), then disconnects. It is
// the only public method — there is no need to keep the
// connection open after Discovery is done.
//
// Each message is published with QoS=1 (at-least-once — required
// for retained-flagged config messages; a dropped config means
// HA never sees the entity). Retained=true (the paho default for
// a fresh Publish is non-retained; we set it explicitly so the
// intent is visible in code).
//
// Returns the first non-nil error encountered; subsequent
// publishes are NOT attempted. The brief's policy: if Discovery
// fails partway, do not publish a partial set — bail out and let
// main.go log the warning (the data-pipeline still works without
// Discovery).
func (d *DiscoveryPublisher) Publish(ctx context.Context) error {
	// Open a TCP connection to the broker. The paho ClientConfig
	// requires a live net.Conn at construction time (the same
	// pattern as pkg/sink/mqtt uses for its long-lived sinks).
	conn, host, err := dialDiscoveryBroker(d.brokerURL, d.caCert)
	if err != nil {
		return fmt.Errorf("discovery: dial %q: %w", d.brokerURL, err)
	}

	client := paho.NewClient(paho.ClientConfig{
		Conn:          conn,
		ClientID:      d.clientID,
		PacketTimeout: 5 * time.Second,
	})

	// Connect (CONNACK handshake).
	connectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	connack, err := client.Connect(connectCtx, &paho.Connect{
		ClientID:   d.clientID,
		KeepAlive:  30,
		CleanStart: true,
	})
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("discovery: connect %q: %w", host, err)
	}
	if connack != nil && connack.ReasonCode >= 0x80 {
		_ = conn.Close()
		return fmt.Errorf("discovery: connect refused, reason code 0x%02x", connack.ReasonCode)
	}

	// Publish 4 retained config messages. We deliberately stop on
	// the first error — partial Discovery is worse than no
	// Discovery (HA may pick up half the entities and silently
	// skip the rest, leaving a confused dashboard).
	for _, obj := range discoveryObjects {
		payload, err := buildDiscoveryPayload(obj)
		if err != nil {
			_ = client.Disconnect(&paho.Disconnect{ReasonCode: 0})
			_ = conn.Close()
			return fmt.Errorf("discovery: build payload for %q: %w", obj.objectID, err)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			_ = client.Disconnect(&paho.Disconnect{ReasonCode: 0})
			_ = conn.Close()
			return fmt.Errorf("discovery: marshal payload for %q: %w", obj.objectID, err)
		}
		topic := "homeassistant/sensor/" + obj.objectID + "/config"
		pubCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err = client.Publish(pubCtx, &paho.Publish{
			Topic:   topic,
			QoS:     1,
			Retain:  true,
			Payload: body,
		})
		cancel()
		if err != nil {
			_ = client.Disconnect(&paho.Disconnect{ReasonCode: 0})
			_ = conn.Close()
			return fmt.Errorf("discovery: publish %q: %w", topic, err)
		}
	}

	// Best-effort disconnect.
	_ = client.Disconnect(&paho.Disconnect{ReasonCode: 0})
	_ = conn.Close()
	return nil
}
