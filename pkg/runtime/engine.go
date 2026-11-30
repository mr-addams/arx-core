// ========================== pkg/runtime — generic Run engine =============================
//
//	Engine — a generic stream orchestrator. It knows nothing about any security domains,
//	scoring, detectors, or proxy chains. It knows ONLY the runtime contract:
//	- StreamSpec / PipelineSpec — stream structure;
//	- LineProcessorFactory      — per-pipeline state builder;
//	- LineProcessor             — single-line handler;
//	- SharedResources / MetricsCallbacks / LogFn — runtime primitives.
//
//	BOUNDARY INVARIANT:
//	  pkg/runtime does NOT import anything from arxsentinel/... (host applications).
//	  Domain security words are forbidden in code and comments — see DECISIONS.md of the current flow.
//
//	WHAT IS HERE:
//	  - Run                       — top-level: starts runPipeline() in its own goroutine
//	                               for every pipeline in the stream;
//	  - runPipeline               — isolated processing unit: Merge → Process → Sinks;
//	  - dispatchEntry             — processes one line through processor + fan-out to sinks.
//	  - logTag / sourceMetadata   — small log-prefix formatting utilities.
//
//	WHAT IS NOT HERE:
//	  - Tracker-GC (started by Product inside factory.Build — runtime doesn't know about trackers);
//	  - proxy-chain checks, scoring, early exits, blocking — all of that is
//	    Product-build inside factory;
//	  - the metrics HTTP server — that's the Product side.
//
//	CONTRACT (for Product Phase 3):
//	  factory MUST also implement LineProcessor (engine.Run does a type-assert).
//	  This is an intentional separation: factory = state-builder + reload hook, processor = single-line
//	  handler. One type can implement both interfaces — then the type-assert succeeds.
package runtime

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	coreinput "github.com/mr-addams/arx-core/pkg/input"
	"github.com/mr-addams/arx-core/pkg/plugin"
)

// ++++++++++++++++++++++++++ Public top-level entry point +++++++++++++++++++++++++++++++++

// Run — entry point into the generic runtime. Starts one stream: for every
// pipeline in streamSpec.Pipelines it starts runPipeline() in its own goroutine.
//
// Contract (important for Product):
//   - factory MUST implement LineProcessor ON TOP OF LineProcessorFactory.
//     engine.Run does a type-assert at the start and returns an error if factory
//     does not implement LineProcessor — this is an intentional fail-fast guard.
//   - shared.MetricsCallbacks may be nil — the engine correctly ignores
//     each individual callback (nil-safe contract).
//   - reloadCh: if not nil, every value received = a SIGHUP-equivalent reload.
//   - logFn: if nil, a no-op is used (the engine does not panic on a nil logger).
//
// Behavior on shutdown:
//   - ctx.Done() → drain the remaining entries, then return;
//   - all pipeline goroutines finished → Run returns nil;
//   - panic in a pipeline goroutine → recovered in a defer, the error goes to logFn,
//     Run keeps waiting for the remaining pipelines.
//
// Return value:
//   - nil on normal completion of all pipelines;
//   - error if factory does not implement LineProcessor;
//   - ctx.Err() if ctx was cancelled and all pipelines drained their buffers.
func Run(
	ctx context.Context,
	streamSpec StreamSpec,
	factory LineProcessorFactory,
	shared SharedResources,
	reloadCh <-chan struct{},
	logFn LogFn,
) error {
	if logFn == nil {
		logFn = noopLogFn
	}

	// Type-assert: factory MUST also be a LineProcessor.
	// The interface split is deliberate (factory = state-builder, processor = row handler),
	// but in Phase 3 the Product-factory implements both — here we check that explicitly.
	processor, ok := factory.(LineProcessor)
	if !ok {
		return fmt.Errorf("runtime.Run: factory %T must also implement LineProcessor", factory)
	}

	// Per-stream panic recovery: one crashed stream goroutine must not take down its siblings.
	defer func() {
		if r := recover(); r != nil {
			logFn("RUNTIME", fmt.Sprintf("stream %q: panic recovered: %v", streamSpec.Name, r), "error")
		}
	}()

	logFn("RUNTIME", fmt.Sprintf("stream %q: starting (%d pipelines)", streamSpec.Name, len(streamSpec.Pipelines)), "info")

	var wg sync.WaitGroup
	for i := range streamSpec.Pipelines {
		i := i // capture loop var (just in case, for go 1.21-)
		pipe := streamSpec.Pipelines[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			runPipeline(ctx, streamSpec, pipe, factory, processor, shared, reloadCh, logFn)
		}()
	}
	wg.Wait()

	logFn("RUNTIME", fmt.Sprintf("stream %q: all pipelines done", streamSpec.Name), "info")
	return nil
}

// ++++++++++++++++++++++++++ runPipeline — single isolated pipeline +++++++++++++++++++++++

// runPipeline starts one isolated pipeline inside a stream.
// Non-blocking (called from Run in a goroutine).
//
// Steps:
//  1. factory.Build → ProcessorState (on error — log + exit);
//  2. builds evctx from the stream/pipeline/source names (see sourceMetadata);
//  3. fan-in sources via coreinput.Merge;
//  4. select-loop: ctx.Done() | reloadCh | entry → dispatch via processor;
//
// Per-pipeline counters processedCount / eventCount are atomics, because
// the stats goroutine reads them concurrently with the dispatcher.
//
// SIGHUP-reload contract:
//   - factory.Reload(old, ctx) → new state, the engine atomically swaps it in;
//   - Reload() is called on every sink that implements Reloader (e.g.
//     FileSink for in-place log-file rotation).
func runPipeline(
	ctx context.Context,
	streamSpec StreamSpec,
	pipe PipelineSpec,
	factory LineProcessorFactory,
	processor LineProcessor,
	shared SharedResources,
	reloadCh <-chan struct{},
	logFn LogFn,
) {
	// Per-pipeline panic recovery: a panic in a pipeline goroutine must not take down the whole stream.
	defer func() {
		if r := recover(); r != nil {
			logFn("RUNTIME", fmt.Sprintf("%s: panic recovered: %v", logTag(streamSpec.Name, pipe.Name), r), "error")
		}
	}()

	tag := logTag(streamSpec.Name, pipe.Name)

	// 1. Build the per-pipeline state via factory.Build.
	ps, err := factory.Build(streamSpec.Name, pipe.Name, pipe.Idx, shared)
	if err != nil {
		logFn("RUNTIME", fmt.Sprintf("%s: factory.Build error: %v", tag, err), "error")
		return
	}

	// 2. Per-pipeline atomics.
	var processedCount atomic.Int64
	var eventCount atomic.Int64

	// 3. EventContext — static fields for every Process call.
	evctx := EventContext{
		StreamName:   streamSpec.Name,
		PipelineName: pipe.Name,
		PipelineIdx:  pipe.Idx,
	}
	if len(pipe.Sources) > 0 {
		evctx.SourceName, evctx.SourceType = sourceMetadata(pipe.Sources)
	}

	// 4. Buffer size: per-stream override → 0 → default.
	bufSize := streamSpec.BufferSize
	if bufSize == 0 {
		bufSize = defaultBufferSize
	}

	// 5. Fan-in: each Source starts in its own goroutine, Merge returns a shared channel.
	//    input.LogFn and runtime.LogFn are different named types, hence the explicit conversion.
	entries := coreinput.Merge(ctx, pipe.Sources, bufSize, coreinput.LogFn(logFn))

	logFn("RUNTIME", fmt.Sprintf("%s: pipeline started (sources=%d sinks=%d)", tag, len(pipe.Sources), len(pipe.Sinks)), "info")

	// 6. Stats goroutine: periodic structured log + UpdateGauges/UpdateSourceStats
	// callbacks (both nil-safe). It does NOT stop on ctx.Done(): it stops when the
	// pipeline ends (stop closed by the defer below), after which it makes ONE final
	// report. This matters for short stdin runs that end before the first tick and
	// would otherwise never report.
	statsInterval := streamSpec.StatsInterval
	if statsInterval == 0 {
		statsInterval = defaultStatsInterval
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go runStats(stop, done, tag, &processedCount, &eventCount, shared, streamSpec, pipe, statsInterval, logFn)
	defer func() {
		close(stop)
		<-done
	}()

	// 7. Main select loop: ctx | reload | entry.
	for {
		select {
		case <-ctx.Done():
			// Sources stop on ctx.Done(), Merge closes entries once
			// all sources have exited. Drain the remaining entries into processLine.
			// We use context.Background() (not ctx): ctx is already cancelled, otherwise any
			// downstream ctx.WithTimeout(ctx, ...) would be cancelled immediately.
			logFn("RUNTIME", fmt.Sprintf("%s: shutdown signal, draining buffer...", tag), "info")
			for entry := range entries {
				dispatchEntry(context.Background(), entry, processor, ps, evctx, pipe.Sinks, shared, &processedCount, &eventCount, logFn)
			}
			logFn("RUNTIME", fmt.Sprintf("%s: drain done", tag), "info")
			return

		case <-reloadCh:
			// SIGHUP-equivalent reload. Product reads config inside factory.Reload.
			newPs, err := factory.Reload(ps, ctx)
			if err != nil {
				logFn("RELOAD", fmt.Sprintf("%s: factory.Reload error: %v", tag, err), "warn")
				continue
			}
			ps = newPs
			// Reload every sink that implements Reloader (e.g. FileSink for log rotation).
			for _, sink := range pipe.Sinks {
				if r, ok := sink.(Reloader); ok {
					if err := r.Reload(); err != nil {
						logFn("RELOAD", fmt.Sprintf("%s: sink %q reload error: %v", tag, sink.Name(), err), "warn")
					}
				}
			}
			logFn("RELOAD", fmt.Sprintf("%s: reloaded", tag), "info")

		case entry, ok := <-entries:
			if !ok {
				// Channel closed — all sources exited without a panic (or after shutdown).
				logFn("RUNTIME", fmt.Sprintf("%s: channel closed, exiting", tag), "info")
				return
			}
			dispatchEntry(ctx, entry, processor, ps, evctx, pipe.Sinks, shared, &processedCount, &eventCount, logFn)
		}
	}
}

// ++++++++++++++++++++++++++ dispatchEntry — one-row processing ++++++++++++++++++++++++++++

// dispatchEntry runs one line through processor and fans out the result to sinks.
//
// Contract (important for Product):
//   - action.Skip=true  → the line is dropped (filter semantics);
//   - action.Payload != nil → we write the event to EVERY sink (fan-out, order doesn't matter);
//   - nil payload after non-Skip → the line passed through normally, no events.
//
// Phase 2.2 (Flow 083 / RESOLVED-Q9): action carries *plugin.Event (envelope
// + opaque payload). The engine reads envelope.Level for metrics (P1) and
// forwards the whole event to each sink. The engine never inspects the
// payload — that is the owning plugin's responsibility.
//
// Metrics:
//   - RecordLine: on EVERY processed line (including Skip=true — this is "line received");
//   - RecordThreat: only when Payload != nil (event-based metric);
//   - RecordOutputEvent: on every successful sink.Write;
//   - processedCount / eventCount — atomics, read by the stats goroutine.
//
// sink.Write errors do NOT stop the pipeline — they are logged, the loop continues.
// This is an intentional decision: one failing sink must not disable the whole pipeline.
func dispatchEntry(
	ctx context.Context,
	entry *plugin.Event,
	processor LineProcessor,
	ps ProcessorState,
	evctx EventContext,
	sinks []plugin.Sink,
	shared SharedResources,
	processedCount, eventCount *atomic.Int64,
	logFn LogFn,
) {
	processedCount.Add(1)

	// "line received" metric — on every line, BEFORE Process (even if Skip).
	if cb := shared.MetricsCallbacks; cb != nil && cb.RecordLine != nil {
		cb.RecordLine(evctx.StreamName, evctx.PipelineName, evctx.SourceName, evctx.SourceType)
	}

	action := processor.Process(ctx, entry, ps, evctx)

	if action.Skip {
		return
	}

	if action.Payload == nil {
		return
	}

	// Event: write to every sink, count eventCount only at THREAT level.
	// Engine reads envelope.Level — envelope is the only field the engine
	// is allowed to interpret (P1); payload is opaque.
	level := action.Payload.Level
	if level == "THREAT" {
		eventCount.Add(1)
	}
	if cb := shared.MetricsCallbacks; cb != nil && cb.RecordThreat != nil {
		cb.RecordThreat(evctx.StreamName, evctx.PipelineName, level)
	}
	for _, sink := range sinks {
		if err := sink.Write(ctx, action.Payload); err != nil {
			logFn("SINK", fmt.Sprintf("%s: sink %q write error: %v",
				logTag(evctx.StreamName, evctx.PipelineName), sink.Name(), err), "error")
			continue
		}
		if cb := shared.MetricsCallbacks; cb != nil && cb.RecordOutputEvent != nil {
			cb.RecordOutputEvent(evctx.StreamName, evctx.PipelineName, sink.Name())
		}
	}
}

// ++++++++++++++++++++++++++ runStats — periodic stats ++++++++++++++++++++++++++++++++++++

// runStats emits periodic structured-log of pipeline counters and per-source
// parse-failure warnings, then calls UpdateGauges/UpdateSourceStats (both
// nil-safe).
//
// It does NOT stop on ctx.Done(): it stops when `stop` is closed (by the
// pipeline's defer, after the drain) and makes ONE final report after the
// drain. This matters for short stdin runs that end before the first tick and
// would otherwise never report.
//
// UpdateGauges gets processedCount and eventCount only — never IP counts
// (trackers belong to Product, not core-runtime).
func runStats(
	stop <-chan struct{},
	done chan<- struct{},
	tag string,
	processedCount, eventCount *atomic.Int64,
	shared SharedResources,
	streamSpec StreamSpec,
	pipe PipelineSpec,
	interval time.Duration,
	logFn LogFn,
) {
	defer close(done)
	trackers := make([]sourceStatsTracker, len(pipe.Sources))

	report := func() {
		var parseErrors, dropped int64
		type collected struct {
			name  string
			total plugin.SourceStats
		}
		var collectedSources []collected
		type warning struct {
			name string
			idx  int
		}
		var warns []warning

		// Load the pipeline counters ONCE: the STATS line and UpdateGauges must
		// report the same snapshot even if the dispatcher increments them
		// between the two calls.
		processed := processedCount.Load()
		events := eventCount.Load()

		for i, src := range pipe.Sources {
			name, st, ok := pollSourceStats(src)
			if !ok {
				// Source Stats() panicked this tick — its cumulative total must
				// not drop out of the [STATS] sums (totals would shrink). Fold
				// the tracker's running total ParseErrors/Dropped in and skip
				// the per-source callback and warning for this source.
				tot := trackers[i].total()
				parseErrors += tot.ParseErrors
				dropped += tot.Dropped
				continue
			}
			total := trackers[i].update(st)
			parseErrors += total.ParseErrors
			dropped += total.Dropped
			collectedSources = append(collectedSources, collected{name, total})
			if trackers[i].shouldWarn() {
				warns = append(warns, warning{name, i})
			}
		}

		logFn("STATS", fmt.Sprintf("%s processed=%d events=%d parse_errors=%d dropped=%d",
			tag, processed, events, parseErrors, dropped), "info")
		if cb := shared.MetricsCallbacks; cb != nil && cb.UpdateGauges != nil {
			cb.UpdateGauges(streamSpec.Name, pipe.Name, processed, events)
		}
		for _, c := range collectedSources {
			if cb := shared.MetricsCallbacks; cb != nil && cb.UpdateSourceStats != nil {
				cb.UpdateSourceStats(streamSpec.Name, pipe.Name, c.name, c.total)
			}
		}
		for _, w := range warns {
			logFn("STATS", fmt.Sprintf(
				"%s: source %q: %d of %d lines failed to parse, check that the input format matches the configured parser",
				tag, w.name, trackers[w.idx].last.ParseErrors,
				max(trackers[w.idx].last.LinesRead, trackers[w.idx].last.ParseErrors),
			), "warning")
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			report()
		case <-stop:
			report()
			return
		}
	}
}

// ++++++++++++++++++++++++++ Helpers (private) +++++++++++++++++++++++++++++++++++++++++++++

// logTag builds a human-readable log prefix for a (stream, pipeline) pair.
// Matches the format of the product-side pipelineLogTag (helpers.go) —
// so logs from core-runtime and from the product side look consistent.
//
// Format:
//   - both empty → "(default)";
//   - pipelineName empty → "stream %q";
//   - both set → "stream %q pipeline %q".
func logTag(streamName, pipelineName string) string {
	if streamName == "" && pipelineName == "" {
		return "(default)"
	}
	if pipelineName == "" {
		return fmt.Sprintf("stream %q", streamName)
	}
	return fmt.Sprintf("stream %q pipeline %q", streamName, pipelineName)
}

// sourceMetadata extracts (name, type) from the first source in the list.
//
// Type is determined by the prefix of source.Name(): "file:" → "file", otherwise → "stdin".
// This is a contract-neutral rule, known to arx-core/pkg/source (a name with "file:" is the
// standard naming convention for the file-source-plugin), so the engine can apply it
// without reaching into the security/domain space.
//
// List length > 0 has already been checked by the caller.
func sourceMetadata(sources []plugin.Source) (name, sourceType string) {
	if len(sources) == 0 {
		return "", ""
	}
	name = sources[0].Name()
	if strings.HasPrefix(name, "file:") {
		return name, "file"
	}
	return name, "stdin"
}

// ++++++++++++++++++++++++++ Defaults & no-op fallback +++++++++++++++++++++++++++++++++++++

// defaultBufferSize — fallback size for the Merge channel, if StreamSpec.BufferSize == 0.
// Hardcoded inside the engine, not exported: this is an engine implementation detail,
// not a runtime contract (Product can always set StreamSpec.BufferSize explicitly).
const defaultBufferSize = 1000

// defaultStatsInterval — fallback period for the stats log, if StreamSpec.StatsInterval == 0.
// 30s was chosen as a reasonable balance between freshness and log noise.
const defaultStatsInterval = 30 * time.Second

// noopLogFn — fallback LogFn in case Product passed nil.
// All runtime calls to logFn are safe with a noop (LogFn type = func(...)).
func noopLogFn(_, _, _ string) {
	// deliberately empty
}
