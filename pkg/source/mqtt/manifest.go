// ========================== Module: MQTT Manifest =========================================
//   Declares the static Manifest for the MQTT source plugin.
//
//   WHAT IS HERE:
//     Manifest() plugin.Manifest — describes the data contract of the MQTT
//     source regardless of mode (broker or client). The same PluginID is used
//     for both modes; runtime dispatch on Mode happens in Phase 5/7.
//
//   WHAT IS NOT HERE:
//     The actual Source implementation (Run/Close) and the Factory wiring
//     (Register/RegisterManifest via init). Those land in broker.go/client.go
//     in Phases 5/7 respectively.
//
//   DATA CONTRACT NOTES:
//     InputType is TypeNone because the MQTT source is a producer — it has no
//     upstream consumer of its own. OutputType is TypeRawLog: MQTT PUBLISH
//     payloads are raw bytes (post-decode work happens in a downstream
//     decode-processor, see Phase 8), and TypeRawLog is the closest existing
//     DataType for "raw bytes off the wire" (per Decision 16 / Phase 4 brief).
//
//     Produces includes Envelope.Metadata (Decision 6 / Phase 3) so downstream
//     decode-processors can declare Consumes{"Metadata"} and the field-level
//     validator will accept the wiring.

package mqtt

import (
	"github.com/mr-addams/arx-core/pkg/plugin"
)

// pluginVersion is the declared version of the MQTT source. Bumped in lockstep
// with Phase-level changes that alter the data contract; matches the versioning
// rule used by pkg/source/http.
const pluginVersion = "0.1.0"

// Manifest returns the static Manifest for the MQTT source.
//
// The Manifest is identical for broker and client modes — the runtime
// dispatches on cfg.MQTTMode at construction time, not at the Manifest level.
// Plugins that adopt this Manifest are declaring "raw bytes off the wire,
// tagged with Envelope.Metadata describing the transport context" — not
// a specific MQTT lifecycle posture.
func Manifest() plugin.Manifest {
	return plugin.Manifest{
		PluginID:      "mqtt",
		PluginVersion: pluginVersion,
		Role:          plugin.RoleSource,
		InputType:     plugin.TypeNone,
		OutputType:    plugin.TypeRawLog,
		Tags:          []string{"mqtt", "broker", "client", "iot", "telemetry"},
		// Produces declares the Envelope fields this source guarantees to populate.
		// Timestamp/Stream/Source/SourceType are filled by the engine from
		// EventContext + parsedConfig, mirroring the http source's contract
		// (pkg/source/http/source.go). Metadata is added per Decision 6 / Phase 3
		// so downstream decode-processors (Phase 8) can rely on the keys
		// "mqtt.topic", "mqtt.qos", "mqtt.client-id", etc.
		Produces: []plugin.FieldDecl{
			{Name: "Timestamp", Required: true},
			{Name: "Stream", Required: true},
			{Name: "Source", Required: true},
			{Name: "SourceType", Required: true},
			{Name: "Metadata", Required: true},
		},
	}
}
