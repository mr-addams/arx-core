// ========================== pkg/runtime — generic contract types =========================
//
//	This package defines the PURE CONTRACT between core-runtime and Product.
//
//	BOUNDARY INVARIANT:
//	  pkg/runtime imports ONLY:
//	    - stdlib (context, time, ...)
//	    - github.com/mr-addams/arx-core/pkg/plugin (shared DTOs: Source, Sink, Event, Envelope)
//	  Importing anything from the main project (internal packages of the host application) is forbidden.
//	  Security-domain and config words are forbidden in imports and names — see DECISIONS.md of the current flow.
//
//	The contract describes ONLY generic runtime primitives.
//
//	Phase 2.2 (Flow 083 / RESOLVED-Q9 / RESOLVED-Q12):
//	  - LineProcessor.Process receives the generic *plugin.Event; payload is
//	    plugin-owned (typically *parser.LogEntry), wrapped via WrapLogEntry on
//	    the source side and UnwrapLogEntry on the product side.
//	  - Action carries *plugin.Event as Payload — the engine reads
//	    Action.Payload.Envelope.Level for metrics (P1: envelope is the only
//	    field the engine is allowed to interpret) and forwards
//	    Action.Payload to each sink as *plugin.Event.
//	  - Decision 7 still holds: signatures of Run/Build/Reload/Process are
//	    stable; only the argument type changes (LogEntry → Event).
package runtime

import (
	"context"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// ++++++++++++++++++++++++++ Action — result of processing a line ++++++++++++++++++++++++++

// Action — the decision that LineProcessor returns for one line.
//
// Skip=true → the line is dropped further down the pipeline (filter/gate semantics).
// Skip=false → the line proceeds as-is.
//
// Payload != nil → the pipeline publishes the event to all Sinks (after the final stage).
// Payload == nil → the line passed through as ordinary traffic, no events.
//
// Action — a value type, no mutexes. One LineProcessor call can return
// only one (Skip, Payload) pair per Process invocation.
//
// Phase 2.2: Payload is *plugin.Event (the generic envelope + opaque payload).
// The engine reads Action.Payload.Envelope.Level for metrics; concrete
// payload-shape concerns live with the plugin that produced it.
type Action struct {
	Skip    bool
	Payload *plugin.Event
}

// ++++++++++++++++++++++++++ EventContext — event context for Process +++++++++++++++++++

// EventContext — auxiliary fields describing where in the pipeline the line currently is.
// LineProcessor receives this as a parameter and uses it for metrics/logs.
type EventContext struct {
	StreamName   string
	PipelineName string
	SourceName   string
	SourceType   string
	PipelineIdx  int
}

// ++++++++++++++++++++++++++ ProcessorState — opaque pipeline state ++++++++++++++++++

// ProcessorState — opaque value that Product keeps between Process() calls.
type ProcessorState = any

// ++++++++++++++++++++++++++ LineProcessor — pipeline stage interface +++++++++++++++++

// LineProcessor — one pipeline stage through which every line passes.
//
// Call contract:
//   - Called sequentially in a single pipeline goroutine.
//   - state — opaque value, previously returned by factory.Build() for this pipeline.
//   - evctx — static fields (stream, pipeline, source), initialized once
//     at pipeline startup and unchanged from line to line.
//   - Must be deterministic for the same (entry, state) pair.
//
// Phase 2.2: entry is *plugin.Event; the processor may unwrap the payload
// (UnwrapLogEntry) to reach the parser-owned LogEntry, score it, and
// replace the payload before returning.
type LineProcessor interface {
	Process(ctx context.Context, entry *plugin.Event, state ProcessorState, evctx EventContext) Action
}

// ++++++++++++++++++++++++++ LineProcessorFactory — state builder +++++++++++++++++++++++

// LineProcessorFactory — builder of per-pipeline state.
//
// Build is called by Core-runtime ONCE at pipeline startup.
//   - Inside Build, Product typically:
//     1) Resolves detectors/trackers by name (via PluginRegistry).
//     2) Opens the needed resources (blocklist, chain-check, etc. — NOT in runtime).
//     3) Returns the opaque state that will live until Reload.
//
// Reload is called on a signal (SIGHUP, ConfigMap reload in k8s) —
// it returns a NEW state, Core-runtime atomically swaps in the old one.
//
// Both methods must be thread-safe (they can be called from different goroutines during
// a concurrent Reload of several pipelines).
type LineProcessorFactory interface {
	Build(streamName, pipeName string, pipeIdx int, shared SharedResources) (ProcessorState, error)
	Reload(old ProcessorState, ctx context.Context) (ProcessorState, error)
}

// ++++++++++++++++++++++++++ Reloader — background hot-reload +++++++++++++++++++++++++++++++++

// Reloader — optional interface for background reload.
type Reloader interface {
	Reload() error
}

// ++++++++++++++++++++++++++ LogFn — generic log-function type +++++++++++++++++++++++++++

// LogFn — generic log-function type accepted by the runtime.
//
// The `(tag, msg, level string)` signature matches the noop logger in pkg/tail
// and what Product uses everywhere else — this is a shared logger contract, not tied
// to any particular input/output package.
type LogFn func(tag, msg, level string)

// ++++++++++++++++++++++++++ SharedResources — opaque runtime primitives +++++++++++++++++++

// SharedResources — opaque container that Product fills in and passes
// into every LineProcessorFactory.Build.
//
// Core-runtime does NOT touch these fields — it only threads the struct through as a
// parameter, so Product closures inside Build can gain access to them.
//
// Concrete field types:
//   - BlocklistManager, ChainChecker, WarningsWriter — `any` so as not to drag
//     the security domain into here (names from Product's domain logic are forbidden in this package).
//   - MetricsCallbacks — struct below; Core-runtime calls ONLY these callbacks
//     (if they are not nil), even if Product puts something else of its own into SharedResources.
type SharedResources struct {
	BlocklistManager any
	ChainChecker     any
	WarningsWriter   any
	MetricsCallbacks *MetricsCallbacks
}

// ++++++++++++++++++++++++++ MetricsCallbacks — nil-safe runtime callbacks ++++++++++++++++

// MetricsCallbacks — a set of callbacks that Core-runtime invokes at key
// points of line processing.
type MetricsCallbacks struct {
	RecordLine        func(streamName, pipelineName, sourceName, sourceType string)
	RecordThreat      func(streamName, pipelineName, level string)
	RecordInputLine   func(streamName, pipelineName, sourceName, sourceType string)
	RecordDetectorHit func(streamName, pipelineName, moduleName string)
	RecordOutputEvent func(streamName, pipelineName, sinkName string)
	UpdateGauges      func(streamName, pipelineName string, trackedIPs, suspicious int64)
}
