// ========================== pkg/plugin — Envelope transport metadata ======================
//   Envelope carries the transport-level metadata that the runtime engine is
//   allowed to inspect for routing, observability and metrics (per Flow 083
//   principle P1: "engine owns only what it processes"). It deliberately does
//   NOT carry plugin-owned data (scoring output, parser output, etc.) — those
//   live in the plugin-owned opaque Payload, never on Envelope.
//
//   WHAT IS HERE:
//     - Envelope — value struct of transport metadata (Timestamp/Stream/Source/
//       SourceType/Level/Metadata)
//     - NewEnvelope — constructor that timestamps the envelope at creation
//
//   WHAT IS NOT HERE:
//     - Event {Envelope; Payload any} — lives in event.go
//     - Product-specific event fields (score, modules, reason) — out of scope
//
//   DEPENDENCY RULE:
//     pkg/plugin → stdlib only.

package plugin

import "time"

// Envelope carries transport metadata for a single event flowing through the
// pipeline. The runtime reads Envelope fields to emit observability signals
// (metric axis labels, per-event counters) and to make routing decisions along
// the pipeline. Product-shaped data must never appear on Envelope — place it
// in the plugin-owned Payload instead (see Event in event.go).
//
// Envelope is a value type: copy on every read, no internal synchronization,
// safe for concurrent access by virtue of being immutable-by-convention after
// construction.
type Envelope struct {
	// Timestamp is the wall-clock time of the source observation, not the time
	// of envelope construction. Sources populate it from the underlying log
	// record (e.g. LogEntry.Time); downstream stages preserve it verbatim.
	Timestamp time.Time

	// Stream is the pipeline stream name (StreamSpec.Name). Set once by the
	// engine from the static EventContext at pipeline start; downstream
	// processors and sinks treat it as read-only.
	Stream string

	// Source identifies the origin of the event — e.g. "file:/var/log/app/events.log",
	// "stdin", "http:0.0.0.0:8080". Set by the engine from EventContext.SourceName.
	Source string

	// SourceType classifies the origin transport: "file", "stdin", "http",
	// "syslog", "sentinel", etc. Set by the engine from EventContext.SourceType.
	SourceType string

	// Level is an opaque severity tag attached by the source or a downstream
	// processor. The engine treats Level as a string axis label — it does not
	// interpret or require any specific vocabulary. Plugins that gate on Level
	// (e.g. conditional sinks, severity-driven routing) agree on their own
	// tag set; pkg/plugin imposes none.
	Level string

	// Metadata carries transport-protocol-specific string properties that
	// downstream processors and decode-stages need but the engine itself
	// never interprets. Typical keys: "mqtt.topic", "mqtt.qos",
	// "mqtt.client-id", "mqtt.will-topic" (LWT — see Flow 008 / Decision
	// 10), and for MQTT 5 user-properties "user.<name>".
	//
	// Additive-extension contract (Flow 008 / Decision 6): the zero value
	// is a nil map. Existing constructors (NewEnvelope, Envelope{...}
	// struct literals) and every call-site that did not touch Metadata
	// before this field was introduced continue to work without change
	// — a range over a nil map is a no-op in Go, and a nil map reads
	// back the zero value for any key. There is no migration step
	// required for existing callers.
	//
	// Sources that DO have transport metadata populate this map at
	// construction time (typically via parser.WrapLogEntry or directly
	// when minting a new Envelope). The engine does not read or write
	// this field; only the transport's own plugin code and the
	// decode-processors that consume the metadata do.
	Metadata map[string]string
}

// NewEnvelope constructs an Envelope with Timestamp set to the current time.
// Stream, Source, SourceType and Level are populated by the caller (typically
// the engine from EventContext, or the source plugin for early observations).
//
// Use this constructor when a plugin needs to mint a fresh envelope without
// copying every field explicitly. The Timestamp parameter is reserved for
// callers that already hold a source-derived timestamp and want to override
// "now" — pass time.Now() when in doubt.
func NewEnvelope(stream, source, sourceType, level string, ts time.Time) Envelope {
	return Envelope{
		Timestamp:  ts,
		Stream:     stream,
		Source:     source,
		SourceType: sourceType,
		Level:      level,
	}
}
