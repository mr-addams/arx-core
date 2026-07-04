// ========================== pkg/source/sentinelraw — Manifest ============================
//   Plugin metadata for the sentinel-raw input source.
//   Declares plugin identity and data contract for the pipeline framework.

package sentinelraw

import "github.com/mr-addams/arx-core/pkg/plugin"

// Manifest returns the plugin metadata consumed by the pipeline framework.
//
// Data contract:
//
//	InputType  = TypeNone       — source reads from the NCS singleton, no
//	                             external input
//	OutputType = TypeStructured — source emits a decoded *parser.LogEntry
//	                             (via WrapLogEntry), ready for the
//	                             parser → processor chain → scoring
//
// Tags describe the use case: "sentinel-raw" (this source's identity),
// "ncs" (Named Channel Switch transport), "pipeline-bridge" (connects two
// pipelines across the NCS bus), "raw-forward" (the arxsentinel product
// pipeline that produces these records).
func (s *SentinelRawSource) Manifest() plugin.Manifest {
	return plugin.Manifest{
		PluginID:      "sentinel-raw",
		PluginVersion: "1.0.0",
		Role:          plugin.RoleSource,
		InputType:     plugin.TypeNone,
		OutputType:    plugin.TypeStructured,
		Tags:          []string{"sentinel-raw", "ncs", "pipeline-bridge", "raw-forward"},
		// Produces declares the Envelope fields this source guarantees to populate.
		// Payload fields (RemoteAddr, Status, ...) are filled by the JSON decoder
		// from the wire bytes and are NOT declared here — the source only owns the
		// transport Envelope (Flow 083 P1).
		// Stream is filled by the engine from EventContext before downstream
		// consumers observe the Event; Level is filled later by the downstream
		// scoring step, so neither is set at Wrap time but both are guaranteed
		// by the time the Event flows on.
		Produces: []plugin.FieldDecl{
			{Name: "Timestamp", Required: true},
			{Name: "Stream", Required: true},
			{Name: "Source", Required: true},
			{Name: "SourceType", Required: true},
		},
	}
}
