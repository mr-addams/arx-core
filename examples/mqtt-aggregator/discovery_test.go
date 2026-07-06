// Unit tests for the DiscoveryPublisher. Tests do NOT perform real
// network publishes — they verify the JSON shape the publisher WOULD
// emit, and the routing choices (4 object_ids, 4 state_topics,
// unique IDs).
//
// This mirrors the brief T14.5 ("unit-тест на JSON-shape каждого из
// 4 сообщений БЕЗ реального брокера — проверка сериализации
// payload'ов, не сетевого похода").
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestBuildDiscoveryPayload_OK verifies that a well-formed
// discoveryObject produces a JSON payload with all 4 required
// fields populated and a unique_id that combines the
// "mqtt-aggregator_" prefix with the objectID. Sub-tests cover
// each of the 4 logical channels.
func TestBuildDiscoveryPayload_OK(t *testing.T) {
	for _, obj := range discoveryObjects {
		t.Run(obj.objectID, func(t *testing.T) {
			p, err := buildDiscoveryPayload(obj)
			if err != nil {
				t.Fatalf("buildDiscoveryPayload: %v", err)
			}
			if p.Name == "" {
				t.Errorf("Name is empty")
			}
			if p.StateTopic == "" {
				t.Errorf("StateTopic is empty")
			}
			if p.ValueTemplate == "" {
				t.Errorf("ValueTemplate is empty")
			}
			if p.UniqueID == "" {
				t.Errorf("UniqueID is empty")
			}
			if !strings.HasPrefix(p.UniqueID, "mqtt-aggregator_") {
				t.Errorf("UniqueID %q does not start with the example prefix", p.UniqueID)
			}
			if !strings.HasSuffix(p.UniqueID, obj.objectID) {
				t.Errorf("UniqueID %q does not end with objectID %q", p.UniqueID, obj.objectID)
			}

			// The StateTopic should mirror the TypedSink output
			// pattern (out/<type>) so HA subscribes to the same
			// stream the file-consumers do.
			if !strings.HasPrefix(p.StateTopic, "out/") {
				t.Errorf("StateTopic %q should start with 'out/'", p.StateTopic)
			}
		})
	}
}

// TestBuildDiscoveryPayload_MarshalledFieldsAreHACompatible verifies
// that the marshalled JSON uses the field names HA expects. HA
// reads the config message at the
// homeassistant/sensor/<objectID>/config topic and looks for
// snake_case keys; a typo in the JSON tag would silently fail to
// register the entity.
func TestBuildDiscoveryPayload_MarshalledFieldsAreHACompatible(t *testing.T) {
	obj := discoveryObjects[0]
	p, err := buildDiscoveryPayload(obj)
	if err != nil {
		t.Fatalf("buildDiscoveryPayload: %v", err)
	}
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, key := range []string{
		`"name"`,
		`"state_topic"`,
		`"value_template"`,
		`"unit_of_measurement"`,
		`"device_class"`,
		`"state_class"`,
		`"unique_id"`,
	} {
		if !strings.Contains(string(body), key) {
			t.Errorf("marshalled JSON missing key %s; got %s", key, body)
		}
	}
}

// TestBuildDiscoveryPayload_RejectsEmpty verifies the validation
// guard: an object with empty objectID / stateTopic / valueTemplate
// is rejected. A misconfigured sensor that produced a half-filled
// config would fail silently on the HA side (HA logs a parse
// warning, no entity shows up); surfacing the error at startup is
// better than debugging it later.
func TestBuildDiscoveryPayload_RejectsEmpty(t *testing.T) {
	cases := []discoveryObject{
		{objectID: "", stateTopic: "out/x", valueTemplate: "{{ x }}"},
		{objectID: "arx_x", stateTopic: "", valueTemplate: "{{ x }}"},
		{objectID: "arx_x", stateTopic: "out/x", valueTemplate: ""},
	}
	for i, c := range cases {
		_, err := buildDiscoveryPayload(c)
		if err == nil {
			t.Errorf("case %d: expected error, got nil", i)
		}
	}
}

// TestDiscoveryObjects_AllFourChannels verifies the canonical list
// covers exactly the 4 logical channels and the object_ids match
// the TypedSink routes. If this test breaks, either the discovery
// list or the typed_sink routes drifted — fix one to match the
// other.
func TestDiscoveryObjects_AllFourChannels(t *testing.T) {
	if got, want := len(discoveryObjects), 4; got != want {
		t.Fatalf("discoveryObjects has %d entries, want %d", got, want)
	}
	wantIDs := map[string]string{
		"arx_temperature": "out/temperature",
		"arx_humidity":    "out/humidity",
		"arx_co":          "out/co",
		"arx_lux":         "out/illuminance",
	}
	got := map[string]string{}
	for _, o := range discoveryObjects {
		got[o.objectID] = o.stateTopic
	}
	for id, topic := range wantIDs {
		if got[id] != topic {
			t.Errorf("objectID %q: stateTopic = %q, want %q (typed_sink route must match)", id, got[id], topic)
		}
	}
	for id := range got {
		if _, ok := wantIDs[id]; !ok {
			t.Errorf("unexpected objectID %q in discoveryObjects", id)
		}
	}
}

// TestDiscoveryObjects_ValueTemplateReadsValueField verifies the
// value_template points at the SensorReading's "value" JSON
// field. If a future refactor renames the field, the template
// must be updated in lockstep — otherwise HA's {{ value_json.value }}
// resolves to nothing and the UI shows "unknown".
func TestDiscoveryObjects_ValueTemplateReadsValueField(t *testing.T) {
	for _, o := range discoveryObjects {
		if o.valueTemplate != "{{ value_json.value }}" {
			t.Errorf("objectID %q: valueTemplate = %q, want \"{{ value_json.value }}\"", o.objectID, o.valueTemplate)
		}
	}
}

// TestDiscoveryObjects_UniqueIDsAreUnique guards against an
// accidental duplicate that would confuse HA's "the unique_id
// already exists, dropping this entity" path.
func TestDiscoveryObjects_UniqueIDsAreUnique(t *testing.T) {
	seen := map[string]string{}
	for _, o := range discoveryObjects {
		uid := "mqtt-aggregator_" + o.objectID
		if other, ok := seen[uid]; ok {
			t.Errorf("duplicate unique_id %q for objectID %q (also used by %q)", uid, o.objectID, other)
		}
		seen[uid] = o.objectID
	}
}
