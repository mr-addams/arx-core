# arx-core Architecture

Engine lifecycle, NCS wiring, fan-in contracts, the generic `runtime.Run` execution model.

> Source of truth: `arx-core/pkg/runtime/` — types in `types.go`, `spec.go`, `run_options.go`; the engine in `engine.go`. This document mirrors those files. If it disagrees with the code, the code wins. Cross-reference with `arx-core/docs/contract.md` for symbol-level definitions.

## 1. Overview

`arx-core` is a **generic, line-oriented telemetry pipeline engine**. It is deliberately domain-agnostic: it knows nothing about security, scoring, detectors, threat intel, block-lists, or chain-of-proxies checks. It only knows the runtime contract — rows in, `Action`s out, sinks fanned-out, metrics callbacks, reload.

**Boundary rule (ADR-002).** `pkg/runtime` imports **only** stdlib and `github.com/mr-addams/arx-core/pkg/{plugin,input}`. Nothing from `arxsentinel/...`. Security-domain words are forbidden in type names, field names, and comments inside `pkg/runtime`. All detectors, scoring, block-lists, threat intel are Product-built and reach core only through opaque closures in `LineProcessorFactory.Build`.

Product code lives elsewhere in the repository (e.g. `sentinel-...` packages). Product reads YAML, builds plugins via `PluginRegistry`, assembles `StreamSpec`/`PipelineSpec`, and hands the result to `runtime.Run`.

## 2. `runtime.Run` — top-level entry

Source: `engine.go`.

```go
func Run(
    ctx context.Context,
    streamSpec StreamSpec,
    factory LineProcessorFactory,
    shared SharedResources,
    reloadCh <-chan struct{},
    logFn LogFn,
) error
```

Execution model:

1. If `logFn == nil`, substitute `noopLogFn` (the engine never panics on nil logger).
2. Type-assert `factory.(LineProcessor)`. If the assertion fails, return an error: `runtime.Run: factory %T must also implement LineProcessor`. This is a deliberate fail-fast guard.
3. Install a per-stream `defer recover` so one panicking pipeline does not bring down its siblings.
4. Log `RUNTIME` start line.
5. For each pipeline in `streamSpec.Pipelines`, start a goroutine that calls `runPipeline`. Join with `wg.Wait()`.
6. Log `RUNTIME` done line and return `nil`.

`reloadCh == nil` is treated identically to "no reloads". Each receive on `reloadCh` is a SIGHUP-equivalent for the stream.

## 3. Pipeline lifecycle (`runPipeline`)

One pipeline goroutine, started per `PipelineSpec` in `streamSpec.Pipelines`. Sequence:

1. **Build state.** `factory.Build(streamName, pipeName, pipeIdx, shared)` returns a `ProcessorState`. On error: log `RUNTIME` line with the tag, return (do not crash the stream).
2. **Allocate per-pipeline atomics.** `processedCount atomic.Int64` and `eventCount atomic.Int64`. The stats goroutine reads these snapshots in parallel.
3. **Build `EventContext`.** Static fields: `StreamName`, `PipelineName`, `PipelineIdx`. If `len(pipe.Sources) > 0`, set `SourceName` and `SourceType` from `sourceMetadata(pipe.Sources)`:
   - If the first source's `Name()` is prefixed with `file:` → `sourceType = "file"`.
   - Otherwise → `sourceType = "stdin"`.
4. **Resolve buffer size.** `bufSize = streamSpec.BufferSize`. If `0`, fall back to `defaultBufferSize` (1000, hardcoded inside engine — not part of the contract).
5. **Fan-in sources.** `entries := coreinput.Merge(ctx, pipe.Sources, bufSize, coreinput.LogFn(logFn))`. Each source runs in its own goroutine; `Merge` returns a single `entries <-chan *plugin.Event`. `input.LogFn` and `runtime.LogFn` are distinct named types — the engine converts explicitly.
6. **Start stats goroutine.** `go runStats(...)` with `statsInterval = streamSpec.StatsInterval` (or `defaultStatsInterval` = 30s if zero).
7. **Main select loop** — three cases:

   - **`ctx.Done()`** — log `RUNTIME` shutdown line, then drain remaining entries:
     ```go
     for entry := range entries {
         dispatchEntry(context.Background(), entry, processor, ps, evctx, pipe.Sinks, shared, &processedCount, &eventCount, logFn)
     }
     ```
     `context.Background()` is used because `ctx` is already cancelled — any downstream `context.WithTimeout(ctx, …)` would be immediately cancelled. After drain, log "drain done" and return.

   - **`<-reloadCh`** (SIGHUP-equivalent) — call `factory.Reload(ps, ctx)`. On error, log `RELOAD` warn and continue (do not swap). On success, atomically assign `ps = newPs`. Then iterate `pipe.Sinks`; for each one that implements `Reloader`, call `sink.Reload()` (e.g. `FileSink` rotating its output file). Log `RELOAD` info at the end. Product reads the new config inside `factory.Reload` itself.

   - **`entry, ok := <-entries`** — if `!ok`, all sources exited without panic (or shutdown finished); log `RUNTIME` "channel closed, exiting" and return. If `ok`, call `dispatchEntry(ctx, entry, processor, ps, evctx, pipe.Sinks, shared, &processedCount, &eventCount, logFn)`.

The goroutine also has a `defer recover` so a panic is logged with tag `RUNTIME` as `error`, not propagated.

## 4. `dispatchEntry` — one-row processing

Source: `engine.go`. Called once per `*plugin.Event` arriving from `entries`. Pure function over its arguments plus the atomics. Steps in order:

1. `processedCount.Add(1)`.
2. **`RecordLine` callback (nil-safe)** — fires **before** `processor.Process`, even on rows that will end up `Skip == true`. Guard: `if cb := shared.MetricsCallbacks; cb != nil && cb.RecordLine != nil { cb.RecordLine(evctx.StreamName, evctx.PipelineName, evctx.SourceName, evctx.SourceType) }`.
3. `action := processor.Process(ctx, entry, ps, evctx)`.
4. If `action.Skip`, return.
5. If `action.Payload == nil`, return (row passed silently — no event, no fan-out).
6. **Count threats.** If `action.Payload.Envelope.Level == "THREAT"`, `eventCount.Add(1)`. The engine has no level semantics of its own — it reads the literal string `"THREAT"` from `Envelope.Level` (set upstream by the product-side scorer via `processor.Process`). `"WARN"` does **not** increment `eventCount` (matches the legacy `processLine` semantics).
7. **`RecordThreat` callback (nil-safe)** — `cb.RecordThreat(streamName, pipelineName, action.Payload.Envelope.Level)`.
8. **Fan-out to sinks.** Iterate `sinks` (order not guaranteed). For each: `sink.Write(ctx, action.Payload)`. On error: log `SINK` line with the tag, **continue** to the next sink. Errors do **not** stop the pipeline — one broken sink must not kill the rest. On success: **`RecordOutputEvent` callback (nil-safe)** — `cb.RecordOutputEvent(streamName, pipelineName, sink.Name())`.

The error-tolerance on sink writes is a deliberate design choice, not an oversight.

## 5. NCS wiring

NCS (Named Channel Switch) lives in `arx-core/pkg/ncs/` as `channelswitch.go`. It is a singleton that maps named channels to in-memory / `bbolt` / Redis-backed queues with fan-in. NCS is **Product infrastructure** — the runtime does **not** call into it.

How NCS fits in:

- Product builds NCS-backed `Source` and `Sink` plugins (e.g. `sentinel-source`, `sentinel-sink`) that speak the `plugin.Source` / `plugin.Sink` interfaces.
- Product places these plugins into `PipelineSpec.Sources` and `PipelineSpec.Sinks`.
- The engine sees them as ordinary `plugin.Source` / `plugin.Sink` instances and feeds them into `coreinput.Merge` (for sources) or iterates them in `dispatchEntry` (for sinks).
- NCS's own queue mechanics, persistence, and routing are invisible to the engine.

For details on NCS itself, see `arx-core/pkg/ncs/README.md`.

## 6. SIGHUP-reload contract

The reload contract spans two interfaces:

- `LineProcessorFactory.Reload(old ProcessorState, ctx context.Context) (ProcessorState, error)` — **mandatory**. Receives the previous `ProcessorState` and returns a new one. The engine swaps `ps` atomically; subsequent rows use the new state.
- `Reloader.Reload() error` — **optional**. Used by anything that needs to refresh itself in-place without going through the factory: sinks like `FileSink` (rotate log files), processors that hold mutable external state. The engine does `if r, ok := sink.(Reloader); ok { r.Reload() }` for every sink on each reload event.

**Thread-safety.** `Build` and `Reload` may be invoked concurrently for sibling pipelines. Product implementations **must** be thread-safe. The engine itself is serial per pipeline (single goroutine), so `Build`/`Reload` and `Process` do not race inside one pipeline — but they can race across pipelines.

Failure modes:

- `factory.Reload` returns `error` → engine logs `RELOAD` warn, does **not** swap `ps`, continues with the old state.
- `sink.Reload` returns `error` → engine logs `RELOAD` warn with sink name, continues to the next sink.

## 7. Defaults

Two defaults are hardcoded inside `engine.go` as private constants — they are **implementation details**, not part of the public contract:

- `defaultBufferSize = 1000` — used when `StreamSpec.BufferSize == 0`.
- `defaultStatsInterval = 30 * time.Second` — used when `StreamSpec.StatsInterval == 0`.

Product should pass non-zero values when it cares; the defaults exist so a minimally-configured Product still runs.

A third fallback — `noopLogFn(_, _, _ string)` — is substituted when `Run`'s `logFn == nil`. It is also a private function and not exported.

## 8. What changed post-081

Prior to flow 081, the per-pipeline / per-stream orchestration logic (`runStream`, `runPipeline`, `processLine`) lived **inside the Product layer** (described in the now-legacy `docs/ARCHITECTURE.md` at the project root, product-side). After 081:

- The orchestration migrated into `arx-core/pkg/runtime/engine.go` as `Run` (top-level entry) and `runPipeline` / `dispatchEntry` / `runStats` (unexported helpers).
- The Product-side `docs/ARCHITECTURE.md` now describes only the product-security layer (detectors, scoring, threat-intel plumbing). It no longer describes pipeline lifecycle.
- This split is the concrete instantiation of ADR-002 (core/product boundary).

## 9. Composable processors and the MQTT family

`runtime.Run` accepts exactly one `LineProcessor` per pipeline (see §2–§4). When a pipeline needs to apply several processing steps to a single event in sequence — decode the payload, then run a rule-engine gate, then redact — those steps are composed into a single `LineProcessor` via `pkg/processor.Chain`. The MQTT family of plugins is the first end-to-end exercise of that pattern, and it also layers a separate, transport-neutral codec stage on top.

### 9.1 `pkg/processor.Chain` — intra-pipeline composition

`pkg/processor.Chain` (see `pkg/processor/README.md`) is the **intra-pipeline** composition primitive:

- One `Chain.Process` call walks the configured steps in order, applying the truth-table from Flow 008 / Decision 8: a `Skip:true` short-circuits the chain, a `Payload:nil` pass-throughs the original entry to the next step, a non-nil `Payload` becomes the next step's input.
- Per-step `ProcessorState` is owned by the caller — `Chain` does not allocate, copy, or share state between steps. This keeps the chain a runtime helper, not a lifecycle owner.
- `Chain` is itself a `LineProcessor` and can be passed directly to `runtime.Run` as the single processor of a pipeline. The engine's `dispatchEntry` (§4) treats the chain's `Action` output indistinguishably from any other `LineProcessor`'s — the chain is invisible to the engine.

`Chain` is **not** a re-implementation of the older `pkg/pipeline/validator.go:PipelineContext.Spine` (explicitly out of scope, Flow 008 / Decision 8) and it is **not** the cross-pipeline composition mechanism — that is `TransportQueue` (see §5 above and §9.3 below).

### 9.2 `pkg/codec` — transport-neutral byte-payload layer

`pkg/codec` (see `pkg/codec/README.md`) is the **transport-neutral** byte-payload ↔ Go-value layer for Family A transports (HTTP, WebSocket, MQTT, and any future transport that delivers raw bytes — Flow 008 / Decision 1, Decision 12). Family B transports (Modbus, OPC UA) carry typed data at the source and do **not** use this package.

- The package exposes `Decoder` / `Encoder` interfaces, a convenience `Codec` that combines both, a generic named registry (`Register` / `Build` / `Has` / `Names`), and two built-in codecs: `json` and `plain`.
- Codecs self-register from `init()`, mirroring the `pkg/source/http/adapters/registry.go` precedent. A host binary picks them up by blank-importing the package.
- `pkg/codec` is the foundation under the per-topic decode routing in `pkg/processor/mqttdecode`; it is intentionally transport-agnostic, so any future Family A transport can reuse the same registry without changes to the codec layer.

### 9.3 The MQTT family — how it fits the engine

The MQTT family is a three-plugin slice of the broader transport-A story (see `pkg/source/mqtt/README.md`, `pkg/sink/mqtt/README.md`, `pkg/processor/mqttdecode/README.md`):

- **`pkg/source/mqtt`** — `Source` plugin, registered as `"mqtt"` with two sub-modes dispatched on the `mode` field:
  - `mode: "broker"` (primary ingress) — embedded MQTT broker (`github.com/mochi-mqtt/server/v2`) behind the `with_mqtt_broker` build tag. `OnPublish` is the wire-in to the pipeline: it mints `*plugin.Event{Envelope: {Metadata: {"mqtt.topic": topic, "mqtt.qos": …, "mqtt.client-id": …}, …}, Payload: rawBytes}` and hands it to the runtime channel.
  - `mode: "client"` (bridge) — external MQTT client (`github.com/eclipse/paho.golang/autopaho`); no build tag. Same `*plugin.Event` shape, same `Metadata` keys. The decode-processor is oblivious to which sub-mode produced the event.
- **`pkg/sink/mqtt`** — `Sink` plugin, registered as `"mqtt"`. Connects to a broker via `eclipse/paho.golang`, encodes via a product-supplied `Formatter`, publishes to the configured topic. Lifecycle is Open/Write/Close; the engine's `dispatchEntry` (step 8 in §4) calls `Write` once per surviving event.
- **`pkg/processor/mqttdecode`** — per-topic codec routing decode-processor (Flow 008 / Decision 11). Reads `Envelope.Metadata["mqtt.topic"]`, resolves a codec from `pkg/codec` (built-ins: `json`, `plain`; user-supplied: anything registered via `init()`), decodes the payload, returns an `Event` with the decoded value and a value-copy of the Envelope. A drop-in `Step` for `Chain`.

End-to-end shape, drawn from the existing `runtime.Run` / `dispatchEntry` machinery (§2–§4):

```
                    ┌──────────────────────────┐
                    │      runtime.Run         │
                    │  (one LineProcessor)     │
                    └────────────┬─────────────┘
                                 │
                                 ▼
                       ┌─────────────────┐
                       │  Source (mqtt)  │  ← "broker" or "client" sub-mode
                       │  on Publish     │
                       └────────┬────────┘
                                │ *plugin.Event
                                │   Envelope.Metadata["mqtt.topic"] = topic
                                │   Payload = []byte
                                ▼
   ┌──────────────────────────────────────────────────┐
   │   LineProcessor (single)                         │
   │   e.g. processor.Chain {                         │
   │           Step{ mqttdecode, decodeState },       │
   │           Step{ rule-engine-gate, gateState }    │
   │   }                                              │
   │                                                  │
   │   mqttdecode:  picks codec by topic → payload    │
   │                becomes a Go value                │
   │   gate:        Skip / Payload decision           │
   └────────────────────────┬─────────────────────────┘
                            │ Action.Payload (decoded)
                            ▼
                  ┌────────────────────┐
                  │   sinks (fan-out)  │  ← Sink (mqtt) for egress
                  │   on Write         │
                  └────────────────────┘
```

The engine's role is unchanged: `runPipeline` builds state, `coreinput.Merge` fans in sources, `dispatchEntry` calls the single `LineProcessor` per event, sinks are fanned out. The MQTT family is a self-contained, end-to-end example of the most general pattern arx-core supports: Family A source → decode-step inside a `Chain` → arbitrary downstream sink.

### 9.4 `pkg/sink/loki` — batched HTTP push egress

Unlike the MQTT family (§9.3), `pkg/sink/loki` is a standalone terminal
sink with no matching source or decode-processor — it plugs into the
same fan-out point in the diagram above (`sinks (fan-out)` in §9.3's
diagram, generalised beyond the `mqtt` example shown there).

- **`pkg/sink/loki`** — `Sink` plugin, registered as `"loki"`. Buffers
  `Write` calls in memory and POSTs them as a single batched stream to
  `{loki_url}/loki/api/v1/push` when either the batch-size threshold or
  the flush-interval timer fires (unlike `pkg/sink/mqtt`, where every
  `Write` becomes one `Publish`). A final flush runs in `Close()` so
  buffered events are not lost on shutdown.
- Transport is stdlib `net/http` only — no third-party client library,
  and (unlike MQTT's TD-08 posture) TLS/mTLS is fully wired: `https://`
  works out of the box via the default transport, and client-cert/CA
  material builds a real `*tls.Config` when configured. See
  `pkg/sink/loki/README.md` "TLS status" for the full contrast with
  MQTT's TD-08.
- No build tag: the sink has no heavy embedded dependency (unlike the
  MQTT broker source's `with_mqtt_broker` tag), so it is always
  compiled in behind the ordinary host-level `arx_tag` profile
  mechanism (§10 in `docs/build-profiles.md`).

### 9.5 `pkg/sink/splunk` and `pkg/sink/datadog` — two more batched HTTP push egresses

Flow 010 adds two more standalone terminal sinks with the exact same
shape as `pkg/sink/loki` (§9.4): buffered `Write` calls, a
size-or-timer-triggered flush, a final flush in `Close()`, stdlib
`net/http` only, real TLS/mTLS wiring, no build tag. Both plug into the
same fan-out point in §9.3's diagram as `pkg/sink/loki` does.

- **`pkg/sink/splunk`** — `Sink` plugin, registered as `"splunk"`.
  POSTs to `{splunk_url}/services/collector/event` (Splunk HTTP Event
  Collector, JSON mode). Each batch is a concatenation of N JSON event
  objects with no wrapping array — HEC's own "event-stream" framing,
  distinct from Loki's `{"streams":[...]}` envelope. The per-event
  `time` field is a JSON **number** (fractional unix-epoch seconds),
  the opposite of Loki's mandatory JSON **string** timestamp. Auth is
  the literal `Authorization: Splunk <token>` header.
- **`pkg/sink/datadog`** — `Sink` plugin, registered as `"datadog"`.
  POSTs to `{datadog_url}/api/v2/logs` (Datadog Logs API v2). Each
  batch is a top-level JSON **array** of log objects — a third distinct
  framing, different from both Loki's envelope and Splunk's
  concatenated objects. The optional `timestamp` field (milliseconds)
  is omitted entirely when the source event has no timestamp, rather
  than sent as zero. Auth is the custom `DD-API-KEY` header (not
  `Authorization`). `datadog_url` must be the operator's correct
  regional intake URL — see `pkg/sink/datadog/README.md`'s regional
  table; picking the wrong region is a real, silent footgun.

Reading all three sinks' READMEs together (`pkg/sink/loki`,
`pkg/sink/splunk`, `pkg/sink/datadog`) makes the fleet's three distinct
wire framings and three distinct timestamp-encoding conventions
explicit — a deliberate design surface (no shared "generic batch sink"
abstraction was introduced across them; each is self-contained).

### 9.6 Chain vs TransportQueue — when to use which

The two composition mechanisms in arx-core solve **different** problems at **different** scales. They are orthogonal, not interchangeable.

| Mechanism | Scale | Serialisation | Node boundary | Use when |
|---|---|---|---|---|
| `pkg/processor.Chain` | Intra-pipeline: several steps in **one** `Process()` call on a single event, single goroutine, no queue | None — pure in-memory function calls, no byte-level encoding of intermediate values | Stays on one physical node | The same event must touch multiple in-pipeline stages: decode, gate, enrich, redact, etc. |
| `TransportQueue` (Flow 004 / §5) | Inter-pipeline / inter-node: separate `LineProcessor` instances (often on different physical nodes), connected by named queues over QUIC-mesh | Required — the Event's `Payload` is encoded to bytes by `pkg/codec` (encoder half), then decoded again at the receiving side | Can cross the physical node boundary | Events need to leave one pipeline entirely and enter another, possibly on a different sentinel node, with its own processor stage and lifecycle. |

`Chain` does not "send an event to a different pipeline" — that is `TransportQueue`. `TransportQueue` does not "do a quick in-memory transformation" — that is `Chain`. They compose naturally: a `Chain` on each side of a `TransportQueue` link, and the queue's bytes cross the link in encoded form (`pkg/codec` does that encoding — see §9.2).

A concrete working example of both at once is in the integration test
`pkg/source/mqtt/mqtt_mesh_integration_test.go`:
- `TestMQTTMesh_ThreeNodeLinear` — Node A (MQTT broker-source) → `Chain{mqttdecode, rule-gate}` on intermediate Node B → aggregator on Node C, all linked by `TransportQueue` over QUIC-mesh.
- `TestMQTTMesh_FourNodeFanOut` — the same pattern, with Node A fanning out to two intermediate nodes in parallel (multi-peer) and re-converging on an aggregator node. The two tests together exercise `Chain` (intra-pipeline composition) and `TransportQueue` (inter-pipeline / inter-node composition) in the same scenario.

For the `Chain`-only half of this picture in a real, runnable deploy shape
(rather than in-process Go test code), see
[`examples/mqtt-aggregator/`](../examples/mqtt-aggregator/) — a
containerized demo where an embedded broker, `mqttdecode`, an example-owned
type classifier, and a multi-topic `TypedSink` router run together on a
single node against real external MQTT clients (sensor emulators, a
`mosquitto_sub` consumer, and a real Home Assistant instance). It
deliberately does not use `TransportQueue` — see its README's "What it
illustrates" section for how it complements, rather than duplicates, the
two mesh tests above.

## 10. Boundary rule (recap)

`pkg/runtime` imports only:

- stdlib (`context`, `fmt`, `strings`, `sync`, `sync/atomic`, `time`).
- `github.com/mr-addams/arx-core/pkg/plugin` — shared DTOs (`Event`, `Envelope`, `Source`, `Sink`, `Executor`, `Manifest`).
- `github.com/mr-addams/arx-core/pkg/input` — `coreinput.Merge` for fan-in.

Anything beyond that violates ADR-002. Reviewers must reject PRs that:

- Add `arxsentinel/...` imports in `pkg/runtime/`.
- Introduce security-domain words into type / field / comment names inside `pkg/runtime/`.
- Move detector wiring / scoring / threat-intel logic into `pkg/runtime/`. Those belong to Product, passed via closures in `factory.Build`.

---

## Index of engine symbols (canonical list)

Verified by `grep -E "^(type|func) " arx-core/pkg/runtime/{types,spec,run_options,engine}.go`. Public symbols:

```
types.go:type Action struct { ... }
types.go:type EventContext struct { ... }
types.go:type ProcessorState = any
types.go:type LineProcessor interface { ... }
types.go:type LineProcessorFactory interface { ... }
types.go:type Reloader interface { ... }
types.go:type LogFn func(tag, msg, level string)
types.go:type SharedResources struct { ... }
types.go:type MetricsCallbacks struct { ... }
spec.go:type PipelineSpec struct { ... }
spec.go:type StreamSpec struct { ... }
engine.go:func Run(ctx context.Context, streamSpec StreamSpec, factory LineProcessorFactory, shared SharedResources, reloadCh <-chan struct{}, logFn LogFn) error
```

Composition helpers discussed in §9 (verified against
`arx-core/pkg/processor/chain.go` and `arx-core/pkg/codec/codec.go`):

```
processor/chain.go:type Step struct { P LineProcessor; State ProcessorState }
processor/chain.go:type Chain struct { ... }
processor/chain.go:func New(steps []Step) *Chain
processor/chain.go:func (c *Chain) Process(ctx, entry, state, evctx) Action
codec/codec.go:type Decoder interface { ... }
codec/codec.go:type Encoder interface { ... }
codec/codec.go:type Codec interface { Decoder; Encoder }
codec/registry.go:func Register(name string, c Codec)
codec/registry.go:func Build(name string) (Codec, error)
codec/registry.go:func Has(name string) bool
codec/registry.go:func Names() []string
```

These helpers are part of the public surface: `Chain` implements
`runtime.LineProcessor` (it is fed to `Run` as the single
`LineProcessor` for a pipeline); `pkg/codec` is consumed by both
`pkg/source/mqtt`-family decode-processors and by `TransportQueue` for
the byte-level encoding it performs at the inter-pipeline boundary.

Private engine helpers (described above):

```
engine.go:func runPipeline(...)
engine.go:func dispatchEntry(...)
engine.go:func runStats(...)
engine.go:func logTag(streamName, pipelineName string) string
engine.go:func sourceMetadata(sources []plugin.Source) (name, sourceType string)
engine.go:func noopLogFn(_, _, _ string)
```

Constants `defaultBufferSize = 1000` and `defaultStatsInterval = 30 * time.Second` live inside `engine.go` and are not part of the contract.
