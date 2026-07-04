# `pkg/source/sentinel`

Sentinel source for `arx-core`. Reads payload bytes from the in-process
**Named Channel Switch** (`pkg/ncs/channelswitch.go`) — which may itself be
backed by a local `MemoryQueue`, or by a `queue.type: transport` connection
to a **different node's** process (Distributed NCS, see
`pkg/transport/PROTOCOL.md` §10) — and forwards them to the pipeline as
`*plugin.Event`. The source is the reverse direction of `pkg/sink/sentinel/`:
the sink pushes bytes into the NCS, this source pulls them back out so
another pipeline (same process, or a different node entirely) can run them
through the normal parser → processor chain → scoring → executor chain.

## Two payload contracts, one plugin (`mode`)

A single `SentinelSource` handles two different payload shapes, selected by
the `mode` argument to `New`/`NewWithQueue` (mirrors the sink-side
`format: raw-line` convention — one plugin type, a parameter selects
behaviour, instead of a second near-identical plugin):

| `mode` | Payload | Use case |
|---|---|---|
| `""` / `"threat"` (default) | Opaque — validated as JSON, forwarded verbatim as `json.RawMessage` | The original in-process pub/sub use case: a product-owned `ThreatEvent`, decoded by the product's own consumer. Core never inspects the shape. |
| `"raw"` | Decoded into `*parser.LogEntry` (a **core** type) and wrapped via `parser.WrapLogEntry` | The receiving side of a raw-forward pipeline: one node parses a log line but does not score it locally, forwards the unscored entry (often over Distributed NCS) to another node's detector chain. |

The empty string resolves to `"threat"` — existing `type: sentinel` configs
written before `mode` existed keep their exact behaviour, unmodified.

Decoding a `*parser.LogEntry` inside `arx-core` (the `"raw"` mode) is
architecturally different from decoding `ThreatEvent` (which core never
does): `LogEntry` is a **core-owned** type (`pkg/parser`), so there is no
product-boundary crossing — the wire bytes are `json.Marshal(*parser.LogEntry)`
with no envelope, and this source is simply the receiving half of a
symmetric operation whose sending half (a product-owned formatter) also
lives outside core.

### Extending with a new mode — `RegisterMode`

`mode` is not a hardcoded two-way `if/else` inside `Run()` — it is a
pluggable codec registry:

```go
// PayloadCodec decodes one wire payload into a *plugin.Event.
// sourceName stamps Envelope.Source ("sentinel:" + sourceName); the codec
// builds the rest of the Envelope itself. Envelope.Level must stay empty —
// downstream scoring assigns it later.
type PayloadCodec func(sourceName string, payload []byte) (*plugin.Event, error)

func RegisterMode(name string, codec PayloadCodec)
```

Call `RegisterMode` from an `init()` in any package — core or product — that
needs `sentinel` to carry a new payload shape. No changes to this package are
required. This exists because `sentinel` is meant to become the general
inter-instance/inter-core protocol as the product grows toward distributed
IoT topologies — the eventual set of payload shapes (control-plane commands,
cross-instance metrics, IoT telemetry, ...) is not fully known today, and
each shape decodes into its own type. `RegisterMode` uses the same generic
core (`pkg/pluginregistry.Registry`) that `pkg/source.Register` is built on,
so it is consistent with every other registry in this codebase — and it
panics on a duplicate name, exactly like `pkg/source.Register` /
`pkg/sink.Register`.

`New`/`NewWithQueue` reject any `mode` value that is not registered
(fail-fast at construction, not at the first `Pop`).

### Don't confuse this `mode` with the transport queue's `mode`

`queue.type: transport` (see `pkg/executor/queue`'s `QueueConfig.Mode`,
`"send"` / `"recv"` / `"both"`) is a **completely different axis** that
happens to share the word "mode": it controls which *direction* bytes flow
across a Distributed NCS connection (push to a peer, pull from a peer, or
both on the same node). The sentinel source's `mode` (`"threat"` / `"raw"`)
controls how the *bytes themselves* are decoded once they arrive, regardless
of whether they arrived from a local `MemoryQueue` or a remote peer over
`queue.type: transport`. A raw-forward setup uses BOTH, on different nodes:

```yaml
# Node A (collector) — queue.mode=send: forward bytes to Node B
outputs:
  - type: sentinel-threat
    name: edge-raw
    format: raw-line          # sink-side: bare json.Marshal(*parser.LogEntry)
    queue:
      type: transport
      mode: send              # transport queue direction
      peer: node-b.example.net:4097

# Node B (detector) — queue.mode=recv: accept bytes forwarded from Node A
inputs:
  - type: sentinel
    addr: ncs://edge-raw
    mode: raw                 # sentinel source's payload codec
    queue:
      type: transport
      mode: recv               # transport queue direction
```

## Public API

```go
// SentinelSource — reads NCS payload bytes from a single named queue
// and forwards each as a *plugin.Event, decoded per mode. Implements
// plugin.Source.
type SentinelSource struct { /* unexported */ }

// New — production constructor. addr is "ncs://<queue-name>" and must
// reference a queue that an executor writer (or pkg/sink/sentinel) has
// already registered via ncs.AttachWriter; otherwise New fails with the
// error from AttachReader and the pipeline does not start. mode selects
// the payload codec ("" / "threat" / "raw", or any name registered via
// RegisterMode) — an unregistered mode is a fail-fast config error.
// logFn is nil-safe — nil means "stay quiet".
func New(addr string, mode string, logFn func(tag, msg, level string)) (*SentinelSource, error)

// NewWithQueue — test constructor. Skips addr parsing and AttachReader;
// the queue handle is injected directly. Used by source_test.go to avoid
// the global NCS singleton. Production code paths always go through New.
func NewWithQueue(name string, q queue.Queue, mode string, logFn func(tag, msg, level string)) *SentinelSource

// RegisterMode registers a PayloadCodec under name — see "Extending with
// a new mode" above. Panics on duplicate registration.
func RegisterMode(name string, codec PayloadCodec)

// plugin.Source interface — implemented by SentinelSource.
func (s *SentinelSource) Name() string                       // returns "sentinel:<queue-name>"
func (s *SentinelSource) Run(ctx context.Context, out chan<- *plugin.Event) error
func (s *SentinelSource) Close() error                      // no-op: queue lifecycle is owned by the writer
func (s *SentinelSource) Stats() plugin.SourceStats         // LinesRead / ParseErrors / Dropped
func (s *SentinelSource) Manifest() plugin.Manifest         // PluginID "sentinel", Role=Source
```

Address scheme: only `ncs://<queue-name>` is accepted; anything else is
rejected at `New()`. Empty queue name is rejected with `queue name is
empty`. Each payload is validated by its mode's codec before forwarding —
an invalid payload (malformed JSON in `"threat"` mode, undecodable JSON in
`"raw"` mode) is logged and dropped (counted in `Stats().ParseErrors`) so the
downstream pipeline never sees an unmatchable entry.

## Examples

### Same-process pub/sub (mode: threat, the default)

Two pipelines sharing one NCS queue name, in the same process. Pipeline A
writes JSON payloads through a sentinel sink into `shared-events`; Pipeline B
pulls them back through this source.

```yaml
# pipeline-a.yaml — writes
inputs:
  - type: file
    path: /var/log/nginx/access.log
outputs:
  - type: sentinel-threat
    name: shared-events

# pipeline-b.yaml — reads
inputs:
  - type: sentinel
    addr: ncs://shared-events
executors:
  - name: cf-block
    type: cloudflare
```

### Cross-node raw-forward (mode: raw + Distributed NCS)

See "Don't confuse this `mode` with the transport queue's `mode`" above for
the full two-node config. Node A never scores the line locally; Node B's
ordinary (non-`raw_forward`) pipeline detectors score the entry exactly as
if it had arrived from a local file tail.
