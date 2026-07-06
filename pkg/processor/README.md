# Module — pkg/processor

> Path: `pkg/processor/`. Go package: `processor`. Layer: Core (compositional helpers for the runtime pipeline).

## Description

This package provides the **intra-pipeline composition primitive** for arx-core. The runtime
(`pkg/runtime.Run`) takes a single `LineProcessor` per pipeline. When a pipeline needs to apply
multiple processing steps in sequence — for example, decode the payload, then run a
rule-engine gate — those steps must be composed *inside* a single `LineProcessor`. `Chain` is
the minimal, surgical helper for exactly that.

`Chain` is **not** a state allocator, **not** a hot-reload owner, and **not** an activator of
the older `pkg/pipeline/validator.go` Spine (explicitly out of scope, see DECISIONS.md Flow 008 /
Decision 8). It is a runtime helper: take pre-built steps, run them in order, honour the
truth-table below.

This package also hosts the named-processor registry (`registry.go`) that pipelines use to
build single processors from YAML config. The two concerns share the package because they are
both about "how a pipeline turns configuration into a `LineProcessor`" — `registry.go` for
single processors, `chain.go` for composed ones.

## Chain — truth-table (Decision 8 / Research note T0.2)

For each step in the chain:

| Step returns | Behaviour |
|---|---|
| `Action{Skip: true}` | **Terminal.** Chain returns `Skip: true` immediately. Steps `i+1..N` are **not** invoked. The chain's `Payload` is `nil`. |
| `Action{Skip: false, Payload: nil}` | **Pass-through.** The next step receives the **original** entry passed to `Chain.Process` — not `nil`, not a mutated copy. This is the canonical "I have nothing to add, continue" signal. |
| `Action{Skip: false, Payload: *Event}` | **Replace.** The next step receives the new payload as its entry. The original entry is forgotten at the chain boundary. |

The chain's final `Action` is the last non-nil payload, or the original entry if every step
pass-through'd, with `Skip: false` (a `Skip` would have returned early).

This truth-table is verified by `chain_test.go` and is the contract the runtime's
`dispatchEntry` (`pkg/runtime/engine.go`, ~line 257) relies on: a chain of processors behaves
exactly like a single processor with the same Skip / nil-payload semantics.

## When to use Chain vs TransportQueue (orthogonality)

`Chain` and `TransportQueue` (Flow 004 / Decision 13) solve **different** composition
problems at **different** scales:

| Mechanism | Scale | When |
|---|---|---|
| `Chain` | Intra-pipeline — several steps in **one** `Process()` call on a single event, no queue serialisation | The same event must touch multiple in-pipeline stages: decode, gate, enrich, redact, etc. |
| `TransportQueue` | Inter-pipeline / inter-node — separate pipelines (possibly on different sentinel-узлах) connected by named queues over QUIC-mesh | Events need to leave one pipeline entirely and enter another, possibly on a different physical node, with their own processor stage and lifecycle. |

If you find yourself wanting `Chain` to "send an event to a different pipeline", you actually
want `TransportQueue`. If you find yourself wanting `TransportQueue` to "do a quick
in-memory transformation", you actually want `Chain`. They are orthogonal by design; do not
mix them up.

## Public API

```go
// Step pairs a LineProcessor with its per-step opaque state.
type Step struct {
    P     runtime.LineProcessor
    State runtime.ProcessorState
}

// New builds a Chain from a slice of pre-assembled steps. Does NOT implement
// runtime.LineProcessorFactory.Build — caller owns state allocation.
func New(steps []Step) *Chain

// Process runs entry through every Step in order, applying the truth-table
// above. The chain itself is a runtime.LineProcessor, so it can be passed
// directly to runtime.Run as the single LineProcessor.
func (c *Chain) Process(ctx context.Context, entry *plugin.Event, state runtime.ProcessorState, evctx runtime.EventContext) runtime.Action

// Named-processor registry (from registry.go):
//   Register(name string, f Factory)
//   Build(name string, cfg ProcessorConfig) (plugin.Processor, error)
//   Names() []string
```

`Chain` is **value-semantic**: copy on every read, no internal synchronisation. A chain is
built once at config-load time and then read concurrently by pipeline goroutines; the
underlying `[]Step` must not be mutated after construction. `New` defensively copies the
input slice so that mutating the caller's slice after `New` does not affect the chain.

## Per-step state isolation

Each `Step.State` is passed verbatim to **its** `Step.P.Process` call. The chain never copies,
shares, or interpolates state between steps. The caller is responsible for the lifetime of
each step's state — typically by allocating it once at pipeline build time and storing it
alongside the chain in a long-lived config struct.

## Example

```go
import (
    "github.com/mr-addams/arx-core/pkg/processor"
    "github.com/mr-addams/arx-core/pkg/runtime"
)

// Build a chain: decode-processor first, then a rule-engine gate.
chain := processor.New([]processor.Step{
    {P: decodeProc,   State: decodeState},
    {P: ruleEngineGate, State: gateState},
})

// Hand the chain to runtime.Run as the single LineProcessor for the pipeline.
runtime.Run(runtime.RunSpec{Processor: chain, /* ... */})
```

## What is NOT here

- **State allocation / `Build` / `Reload`** — `Chain` does not implement
  `runtime.LineProcessorFactory`. The caller constructs fully-assembled `Step`s (each `P` is
  a real processor, each `State` is its already-allocated opaque value) and passes them in.
  This keeps Chain a runtime helper, not a lifecycle owner (Decision 8).
- **Spine activation** — the older `pkg/pipeline/validator.go:PipelineContext.Spine` is not
  connected to the runtime and `Chain` does not bring it online. Activating Spine is a
  separate, larger refactor (explicitly out of scope for Flow 008).
- **Cross-pipeline composition** — for that, see `TransportQueue` (Flow 004). See the
  "Chain vs TransportQueue" table above.
- **Codec layer** — the per-topic codec routing for byte-payload transports (MQTT/HTTP/WS)
  lives in `pkg/codec`. `Chain` does not know about codecs; a decode-processor Step is what
  bridges them.

## See also

- [`docs/architecture.md`](../../docs/architecture.md) §9 "Composable
  processors and the MQTT family" — how `Chain` fits the engine
  lifecycle, how it relates to the `pkg/codec` layer, and how the
  MQTT family (broker / client / decode) sits on top of it. Also
  covers the "Chain vs TransportQueue" orthogonality at the level of
  the engine.
