# pkg/sink/mqtt — MQTT client-sink (egress)

`Sink` publishes pipeline events to an external MQTT broker over the
[eclipse/paho.golang v0.23.0](https://github.com/eclipse/paho.golang) client
library. Serialization is delegated to an injected Formatter
(`pkg/sink/format.Formatter`); the sink owns only the paho-client
lifecycle (Connect → Publish → Disconnect) and the statistics counters.

The pipeline calls `Write` for every scored event that reaches the
sink stage. The sink owns one MQTT connection for its lifetime, holds
it open across many `Write` calls, and cleanly Disconnects on `Close()`.

## Plugin identity

| Field | Value |
|---|---|
| `PluginID` | `"mqtt"` |
| `PluginVersion` | `0.1.0` |
| `Role` | `plugin.RoleSink` |
| `Input` | `plugin.TypeScoredEvent` |
| `Output` | `plugin.TypeNone` |
| `Tags` | `["mqtt", "sink", "egress", "iot", "telemetry"]` |

The input is `TypeScoredEvent` (same as `pkg/sink/file`) — the engine
feeds scored events to the sink stage. The output is `TypeNone`: the
sink is terminal.

## Package layout

```
pkg/sink/mqtt/
├── config.go       # parseConfig — validates required fields, clamps QoS
├── sink.go         # Sink struct, NewSink, Write, Close, Manifest, Stats
├── register.go     # init() registration and factory
├── sink_test.go    # unit tests (fakeMqttClient, no real broker)
└── README.md       # this file
```

## Configuration

| Field | Type | Required | Description |
|---|---|---|---|
| `mqtt_broker_url` | string | yes | Full URL with scheme, e.g. `"tcp://broker:1883"`, `"ws://broker:8080/mqtt"`. Scheme is required. `ssl://`/`tls://`/`mqtts://` are rejected — see "TLS — TD-08 status" below. |
| `mqtt_topic` | string | yes | Target topic for published events. Static string for Phase 6 (no template substitution — see "Future work" below). |
| `mqtt_qos` | int | no | Publish QoS: 0, 1, or 2. Default 0 (at most once). |
| `mqtt_client_id` | string | no | Client identifier; empty = broker-assigned per MQTT 3.1.1 §3.1.3.7. |
| `mqtt_username` | string | no | Optional credentials for MQTT CONNECT. |
| `mqtt_password` | string | no | Optional credentials for MQTT CONNECT. |
| `mqtt_tls_cert` | string | no | Path to client TLS certificate (PEM). **See "TLS — TD-08 status" below.** |
| `mqtt_tls_key` | string | no | Path to client TLS private key (PEM). **See "TLS — TD-08 status" below.** |
| `mqtt_ca_cert` | string | no | Path to CA certificate (PEM) used to verify the broker. **See "TLS — TD-08 status" below.** |

Validation:

- `brokerURL != ""` and `brokerURL` must include a URL scheme — enforced
  in `parseConfig`.
- `topic != ""` — enforced in `parseConfig`.
- `qos ∈ {0, 1, 2}` — enforced in `parseConfig` (rejected otherwise).
- `formatter != nil` — enforced in `NewSink`. The sink has no built-in
  default format; product code injects a concrete `format.Formatter`
  (fail2ban line, JSON envelope, sentinel-threat NDJSON, …) at
  pipeline assembly time.

## Behaviour

- **Startup.** `NewSink(cfg, formatter)` runs `parseConfig`, dials
  `brokerURL` over TCP, constructs a `*paho.Client`, and calls
  `Connect()` to perform the MQTT-CONNACK handshake. A refused
  CONNACK (ReasonCode ≥ 0x80) is a construction error — the pipeline
  fails to start with a clear, actionable error rather than buffering
  events that will never be sent. The paho client's
  `Session`/`PingHandler`/`Router` fields are left nil and resolve to
  in-memory defaults (`state.NewInMemory`, `NewDefaultPinger`,
  `NewStandardRouter`) — verified in paho v0.23.0 `client.go`.
- **Write.** Calls the injected Formatter to render the event into a
  byte payload, then publishes to the configured topic with the
  configured QoS via `paho.Client.Publish`. On success,
  `EventsWritten` is incremented; on any error (formatter, client, or
  sink-closed state), `Errors` (or `Dropped` for sink-closed) is
  incremented and the error is returned to the pipeline.
- **Close.** Acquires the publish mutex (so it never races with an
  in-flight `Write`), sends an MQTT DISCONNECT packet via
  `paho.Client.Disconnect`, and closes the underlying TCP connection.
  Idempotent — repeated calls are no-ops. The `closeOnce` guard
  ensures `Disconnect` runs at most once.
- **Concurrent writes.** The sink takes a single `sync.Mutex` around
  publish/close operations. The paho client's internal serialization
  is partial (QoS 0 is internally serialized, QoS 1+ uses the
  session's ACK tracker); the sink's mutex makes publish + Disconnect
  mutually exclusive, at a cost that is negligible for the workload
  profile of a sink.

## TLS — TD-08 status

> **This is the truthful status. It is intentionally more conservative
> than the broker-side README because the TLS wiring is in fact NOT
> done here yet.**

The MQTT client-sink exposes the TD-08 configuration knobs in
`SinkConfig` (`MQTTTLSCert`, `MQTTTLSKey`, `MQTTCACert`,
`MQTTUsername`, `MQTTPassword`) and accepts them in `parseConfig`.
**However, the TLS wiring at the paho-Client level is NOT implemented
in Phase 6:**

- **`ssl://` / `tls://` / `mqtts://` schemes are REJECTED by `parseConfig`**
  (fail-fast guard added on review, `TestParseConfig_RejectsUnwiredTLSScheme`):
  since `dialBroker` only ever dials plain TCP, silently accepting one of
  these schemes would downgrade an operator's intended encrypted connection
  to plaintext without any signal. `parseConfig` returns an error naming the
  scheme instead of letting the gap surface later as a hang or a
  broker-side TLS-handshake failure.
- Client-certificate authentication (mTLS via `tlsCert`/`tlsKey`) is
  not wired; the values are still accepted by `parseConfig` (for `tcp://`
  URLs) and stored on `parsedConfig`, but discarded — no code path reads
  them yet.
- CA-trust-list management (`caCert`) is not wired; likewise accepted and
  discarded.
- Verify-mode strictness (e.g. require-and-verify hostname) and
  minimum-TLS-version enforcement are out of scope.

Operators who need TLS in the current build should:

1. Use a sidecar / load-balancer that terminates TLS in front of the
   sink (e.g. stunnel, Envoy, nginx stream) and have the sink connect
   via plain `tcp://` to the local sidecar. `ssl://`/`tls://`/`mqtts://`
   are rejected outright by `parseConfig` — they are not a working
   placeholder, they are refused.
2. Track Phase 7 / 8 / 9 follow-up tasks in the Flow 008 plan for
   the actual `tls.Config` wiring.

## Formatter injection

The sink accepts a `format.Formatter` on `NewSink`. The same Formatter
contract is used by every other core sink (file, stdout, sentinel) —
see `pkg/sink/format/format.go` for the boundary.

Product code supplies a concrete Formatter at pipeline assembly time.
For example, to publish JSON envelopes:

```go
import "github.com/mr-addams/arx-core/pkg/sink/mqtt"
import "github.com/mr-addams/arx-core/pkg/sink/format"  // for the interface

formatter := jsonFormatter{} // product-side implementation
sink, err := mqtt.NewSink(pkgsink.SinkConfig{
    Type:          "mqtt",
    MQTTBrokerURL: "tcp://broker:1883",
    MQTTTopic:     "threats/alerts",
    MQTTQoS:       1,
    Formatter:     formatter,
})
```

The sink never inspects `event.Payload` — the Formatter owns the
type-assertion on its side (Gate B / Flow 083 / RESOLVED-D). The core
sink stays free of product knowledge.

## Registration

```go
func init() {
    pkgsink.Register("mqtt", factory)
    pkgsink.RegisterManifest("mqtt", manifest)
}
// factory: NewSink(cfg, cfg.Formatter)
```

The `init()` function registers both the factory and the manifest with
the central sink registry (`pkg/sink`). The factory closes over
`NewSink` directly; the eager-connect decision (see "Behaviour →
Startup") means the factory will fail fast at pipeline assembly if the
broker is unreachable.

## Public API

```go
type Sink struct{ /* unexported fields */ }

func NewSink(cfg pkgsink.SinkConfig, formatter format.Formatter) (*Sink, error)
func (s *Sink) Name() string
func (s *Sink) Write(ctx context.Context, event *plugin.Event) error
func (s *Sink) Close() error
func (s *Sink) Stats() plugin.SinkStats
func (s *Sink) Manifest() plugin.Manifest
```

`ctx` is propagated to `paho.Client.Publish` so a shutdown signal
cancels an in-flight publish (the paho client's QoS-1+ paths honour
`ctx` via the internal session timeout).

## Configuration example

```yaml
sinks:
  - plugin: mqtt
    mqtt_broker_url: tcp://broker.internal:1883
    mqtt_topic: threats/alerts
    mqtt_qos: 1
    mqtt_client_id: arx-core-sink-1
```

## Future work

- **Topic templates.** `topic` is a static string in Phase 6. A future
  phase may allow `topic: "threats/{stream}/{level}"` with
  `Envelope`-driven substitution. The `parsedConfig.topic` field is a
  plain `string` today; switching to a templated shape is a
  backwards-compatible change at the YAML level (the static case
  keeps working as-is).
- **TLS wiring.** `tls.Config` construction from `TLSCert`/`TLSKey`/
  `CACert`, with verify-mode strictness and min-TLS-version knobs.
- **Reconnect / exponential backoff.** Phase 6 treats the broker
  connection as "one TCP socket for the sink's lifetime". A real
  deployment that survives broker restarts will need a reconnect
  loop; this is the responsibility of `autopaho` (the wrapper
  library under `github.com/eclipse/paho.golang/autopaho`) when the
  client-source side is built out in Phase 7.

## Dependencies

- `github.com/eclipse/paho.golang v0.23.0` (EPL-2.0 + EDL-1.0) —
  lightweight client, no build-tag required (Decision 5: only the
  embedded-broker side carries `with_mqtt_broker`).
- `github.com/mr-addams/arx-core/pkg/plugin` — `Manifest`, `Event`,
  `SinkStats`.
- `github.com/mr-addams/arx-core/pkg/sink` — sink registry.
- `github.com/mr-addams/arx-core/pkg/sink/format` — `Formatter` interface.
- Standard library — `context`, `net`, `net/url`, `sync`, `sync/atomic`, `time`.

## See also

- [`docs/architecture.md`](../../../docs/architecture.md) §9.3 "The
  MQTT family — how it fits the engine" — the end-to-end picture
  of source → `Chain` → sink, the place of this sink in the
  pipeline, and how it pairs with `pkg/source/mqtt` and
  `pkg/processor/mqttdecode` over the same `pkg/codec` registry.
