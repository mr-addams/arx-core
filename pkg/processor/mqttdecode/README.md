# `pkg/processor/mqttdecode`

Per-topic codec routing decode-processor for the MQTT ingress
(`pkg/source/mqtt`, broker and client sub-modes). Drop-in Step for
`pkg/processor.Chain`.

## What it does

The MQTT source family emits `Event{Envelope.Metadata["mqtt.topic"] = topic,
Payload = rawBytes}` for every received publish. The payload is opaque
bytes — what they MEAN (JSON, plain text, protobuf, ...) depends on the
topic. This processor:

1. Pulls the topic out of `Envelope.Metadata["mqtt.topic"]`.
2. Picks a codec from the user-supplied `topic → codec-name` map
   (with `+` / `#` MQTT wildcards).
3. Decodes the raw payload with the chosen codec.
4. Returns a fresh `Event` whose Envelope is a value-copy of the
   inbound one and whose Payload is the decoded value.

It is the producer-side counterpart of `pkg/sink/mqtt`'s encoder
(Decision 1, Семейство A — byte-payload).

## Config

```go
type Config struct {
    DefaultCodec  string            // e.g. "plain"; required
    TopicCodecMap map[string]string // topic-pattern → codec-name
}
```

`DefaultCodec` is REQUIRED and must name a codec registered in
`pkg/codec` (e.g. `"plain"`, `"json"`, future `"protobuf"`,
`"msgpack"`, ...). An empty `DefaultCodec` is a configuration error
rejected at `Build` time.

`TopicCodecMap` keys are MQTT topic-filter patterns (see below).
Values are codec names. Every value is validated at `Build` time
against `pkg/codec.Names()`; an unknown codec is rejected, not
deferred to a per-event error.

## Topic-pattern syntax

Patterns follow the MQTT topic-filter grammar (MQTT 3.1.1 / 5.0):

| Token | Matches                                       | Example filter      | Matches                  | Does NOT match         |
| ----- | --------------------------------------------- | ------------------- | ------------------------ | ---------------------- |
| `+`   | exactly ONE level                             | `sensors/+/temp`    | `sensors/room1/temp`     | `sensors/temp`         |
| `#`   | zero or more remaining levels (must be last)  | `sensors/#`         | `sensors`, `sensors/x/y` | `other/x`              |
| (lit) | the literal segment                           | `sensors/room1/temp`| `sensors/room1/temp`     | `sensors/room2/temp`   |

Invalid patterns (rejected at `Build`):

- `a/#/b` — `#` must be the last segment.
- `a/b#` — `#` is a substring, not a segment.
- `a+b/c` — `+` is a substring, not a segment.
- `""` — empty pattern.

The matcher is hand-rolled on `strings.Split` and a simple
segment-by-segment walk. We do **not** use `path.Match`: its glob
semantics (`*` = any, `**` = any-depth) differ from MQTT's
`+`/`#`. The hand-rolled matcher is small, explicit, and has no
external dependency (Decision 11).

## Resolution order

For every event, the processor picks a codec in this fixed order:

1. **Exact match** — if the topic itself is a key in
   `TopicCodecMap`, that codec wins. An exact match is the most
   specific possible, so it always beats any wildcard.
2. **Wildcard match** — patterns with `+` / `#` are tried in
   descending order of specificity:
   - More literal segments wins.
   - Ties on literal count: `+` (single-level) beats `#` (multi-level).
   - Final tiebreaker: lexicographic order on the pattern string,
     so the order is deterministic across builds.
3. **Default fallback** — `DefaultCodec` if no rule matches.

Example:

```go
cfg := mqttdecode.Config{
    DefaultCodec: "plain",
    TopicCodecMap: map[string]string{
        "sensors/room1/temp":   "json",  // (1) exact match — strongest
        "sensors/+/temp":       "json",  // (2) wildcard — beats # on same literal count
        "sensors/#":            "json",  // (2) wildcard — matches any depth
    },
}
```

A publish to `sensors/room1/temp` selects `json` via the exact
rule (step 1), NOT via either wildcard. A publish to
`sensors/room2/temp` matches both wildcards but picks
`sensors/+/temp` (more literals). A publish to `logs/raw` matches
nothing and uses `plain` (default).

## Decode-failure policy

Decode errors are an **explicit drop**, not a pass-through:

| Failure                              | Behaviour                                |
| ------------------------------------ | ---------------------------------------- |
| Missing `mqtt.topic` in Metadata     | `Skip: true`, no Payload                 |
| Empty `mqtt.topic` in Metadata       | `Skip: true`, no Payload                 |
| `Payload` is not `[]byte`            | `Skip: true`, no Payload                 |
| Selected codec returns error         | `Skip: true`, no Payload                 |
| Selected codec not registered        | `Skip: true`, no Payload (defensive)     |

Rationale (Decision 11): an undecoded payload must never flow
downstream as though it had been normalised. A consumer that sees
a decoded-shape field it can't introspect is harder to debug than
a missing event. Downstream gates can apply their own
"missing-telemetry" policies on top of this drop.

The output `Event`'s Envelope is a value-copy of the inbound
one (same `Metadata` map, same `Stream` / `Source` / `Timestamp`).
Only the `Payload` is replaced with the decoded value. The
processor never mutates the inbound Envelope or Payload.

## Composition via `pkg/processor.Chain`

`mqttdecode.Processor` is a `LineProcessor` and a
`LineProcessorFactory` in one type, satisfying
`runtime.LineProcessorFactory.Build` with a state of `*Processor`
itself (the compiled matcher is read-only after `Build`).

To chain it with a downstream step, use `pkg/processor.Chain`:

```go
import (
    "github.com/mr-addams/arx-core/pkg/processor"
    "github.com/mr-addams/arx-core/pkg/processor/mqttdecode"
)

decodeFactory := &mqttdecode.Processor{}
decodeState, _ := decodeFactory.Build(stream, pipe, idx, shared)

// Some other LineProcessor — e.g. a rule-engine gate, a sink router.
gateFactory := mygate.New(...)
gateState, _ := gateFactory.Build(stream, pipe, idx+1, shared)

chain := processor.New([]processor.Step{
    {P: decodeFactory, State: decodeState},
    {P: gateFactory,   State: gateState},
})

action := chain.Process(ctx, entry, nil, evctx)
```

The chain hands the decoded `Event` (with `Payload` replaced by
the codec's decoded value) to the next step's `Process`. Per the
`Chain` truth-table (Decision 8 / `pkg/processor/chain.go`):

- If the gate returns `Skip: true`, the chain short-circuits and
  the decoded event does NOT propagate to the sink.
- If the gate returns `Skip: false, Payload: nil`, the chain
  pass-throughs the ORIGINAL entry (pre-decode) to the next
  step. This is the truth-table's pass-through row; in a
  two-step chain it has no observable effect, but it matters
  when more steps follow.
- If the gate returns `Skip: false, Payload: <new>`, the chain
  forwards `<new>` to the next step.

A runnable example is in `example_test.go` (`ExampleChain_WithDecodeAndGate`).

## What's not here

- **Concrete codecs.** `pkg/processor/mqttdecode` calls into
  `pkg/codec` for both `Register`/`Build` and `Decode`. It does
  not import `pkg/source/mqtt`, `pkg/sink/mqtt`, or any
  transport package: this processor is reusable for any Family
  A transport that delivers events with a topic in
  `Envelope.Metadata["mqtt.topic"]` (MQTT is the first user;
  future WS-routed or HTTP-routed pipelines can use the same
  code if they want per-topic codec routing).
- **Metrics surface.** Decode-failure drops are observable as
  `Skip: true` returns; operators wire their own counters via
  the same downstream channel they use for any other skip.
  This processor does NOT extend the metrics-callback surface
  (Decision 11 / Phase 8 scope).
- **Hot-reload semantics.** `Reload` returns a fresh
  `*Processor` with a freshly compiled matcher. The runtime
  swaps it in atomically. In-flight events on the OLD
  processor keep using the OLD matcher until they finish;
  this is the same contract as `pkg/processor.Chain` and the
  existing product-side processors.
- **State ownership.** The processor does not own its
  `Config`; the host-side config loader creates a
  `mqttdecode.Processor{cfg: ...}`, hands it to
  `Build`/`Reload` to get a state, and stores the state in
  `Step.State`. Two pipelines with two different
  `TopicCodecMap` values build two independent matchers.

## Cross-references

- `pkg/codec` — the generic codec registry and the
  built-in `json` / `plain` codecs.
- `pkg/processor` — `Chain`, the intra-pipeline composition
  primitive.
- `pkg/source/mqtt/acl_hook.go` (`buildPublishMetadata`) and
  `pkg/source/mqtt/client.go` (`emitClientEvent`) — the two
  source sub-modes that emit `mqtt.topic` in Metadata. Both
  use the same key this processor reads, so neither side
  needs to know which sub-mode produced the event.
- `pkg/plugin/envelope.go` — the `Metadata` field on
  `Envelope` (Flow 008 / Decision 6, additive change).
- `pkg/sink/mqtt` — the egress side; will reuse the same
  `pkg/codec` registry for the encoder half.

## See also

- [`docs/architecture.md`](../../../docs/architecture.md) §9 — where
  this processor sits in the engine lifecycle (Source → `Chain` →
  Sink), and how it pairs with `pkg/processor.Chain` (intra-pipeline
  composition) versus `TransportQueue` (inter-pipeline / inter-node
  composition) in the N-node distributed deployment scenarios.
