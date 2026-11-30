// ========================== pkg/runtime — generic Stream/Pipeline spec =====================
//
//	StreamSpec and PipelineSpec are PURE core-contract DTOs.
//
//	BOUNDARY INVARIANT:
//	  These structures describe an already ASSEMBLED (ready-to-run) pipeline. They do NOT contain:
//	    - references to config / YAML / env / secrets;
//	    - detector names, escalation levels, threshold values;
//	    - blocklists, trackers, proxy-chain checks.
//
//	Product assembles them via builder.go (Phase 2): reads YAML, instantiates Sources,
//	Detectors, Sinks, then passes the READY []StreamSpec into runtime.Run.
//
//	WHAT IS HERE:
//	  - StreamSpec   — parameters of one stream (buffer, shutdown, list of pipelines).
//	  - PipelineSpec — one pipeline inside a stream (name, index, sources, sinks).
//
//	WHAT IS NOT HERE:
//	  - References to internal/sys/config — that's Product's config domain.
//	  - Detectors — Product-built, passed through a closure into factory.Build.
package runtime

import (
	"time"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// ++++++++++++++++++++++++++ PipelineSpec — one pipeline inside a stream ++++++++++++++++++

// PipelineSpec — contract parameters for one pipeline inside a stream.
//
// Sources — array of already ASSEMBLED plugin.Source (Product assembled them via
// builder.go, runtime does not build them). The array allows multiple sources —
// merge logic for n sources in Phase 2.
//
// Sinks — array of already ASSEMBLED plugin.Sink. Every ThreatEvent is written to ALL sinks
// (fan-out), order doesn't matter.
//
// Detectors are NOT part of PipelineSpec — Product passes them through a closure
// that ends up in LineProcessorFactory.Build. This is an intentional separation:
//   - PipelineSpec — static contract (what we run);
//   - factory.Build — dynamics (exactly how we process, including detectors).
//
// Name is used in logs and metrics (pipeline_name axis).
// Idx — position of the pipeline in StreamSpec.Pipelines (0..len-1), propagated
//
//	into EventContext.PipelineIdx. Duplicated for convenient iteration without a zip.
type PipelineSpec struct {
	// Name is the stable identifier of this pipeline, used in logs and metrics (pipeline_name axis).
	Name string
	// Idx is the position of this pipeline within StreamSpec.Pipelines (0..len-1); it is propagated
	// into EventContext.PipelineIdx and duplicated for convenient iteration without a zip.
	Idx int
	// Sources is the array of already ASSEMBLED plugin.Source values (Product assembled them via builder.go;
	// runtime does not build them). The array allows multiple sources — merge logic for n sources lives in Phase 2.
	Sources []plugin.Source
	// Sinks is the array of already ASSEMBLED plugin.Sink values. Every event payload is written to ALL sinks (fan-out);
	// order does not matter.
	Sinks []plugin.Sink
}

// ++++++++++++++++++++++++++ StreamSpec — parameters of one stream ++++++++++++++++++++++++

// StreamSpec — core-contract parameters for one stream.
//
// Name — stable stream identifier, used in logs and metrics.
// TrackerGroup — tracker group name for the tracker pool (Phase 2: scoring pool).
//
//	Supplied by Product, runtime does not interpret it.
//
// BufferSize — size of the channels between pipeline stages (chan *LogEntry).
//
//	           Small values → back-pressure; large values → memory. See architect-081-impl.
//	ShutdownTimeout — max time for graceful shutdown of all stream goroutines.
//	StatsInterval  — period (time.Duration) for the periodic stats log + gauge update;
//	                 0 → defaults to 30s inside engine.Run. Added in Phase 2
//	                 (engine.go needs an interval for the stats goroutine — this is part
//	                 of the generic runtime contract, not Product's security domain).
//	Pipelines — list of pipelines that start in parallel as part of the stream.
//
//	All of these fields are runtime primitives (by analogy with http.Server{Addr, ReadTimeout}),
//	not product config. Product reads YAML and BUILDS StreamSpec from primitives
//	(see DECISIONS.md).
type StreamSpec struct {
	// Name is the stable identifier of this stream, used in logs and metrics.
	Name string
	// TrackerGroup is the tracker group name for the tracker pool (Phase 2: scoring pool).
	// Supplied by Product; runtime does not interpret it.
	TrackerGroup string
	// BufferSize is the capacity of the merged source channel (chan *plugin.Event); 0 means the engine default.
	// Small values drop events sooner when processing lags; large values trade memory.
	BufferSize int
	// ShutdownTimeout is the max time for graceful shutdown of all stream goroutines.
	ShutdownTimeout time.Duration
	// StatsInterval is the period for the periodic stats log + gauge update; 0 defaults to 30s inside engine.Run.
	// Added in Phase 2 — engine.Run needs an interval for the stats goroutine.
	StatsInterval time.Duration
	// Pipelines is the list of pipelines that start in parallel as part of the stream.
	Pipelines []PipelineSpec
}
