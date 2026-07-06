# Module — pkg/codec

> Path: `pkg/codec/`. Go package: `codec`. Layer: Core (transport-neutral codec layer for Family A transports).

## Description

`pkg/codec` is the **transport-neutral** byte-payload → Go-value (and back) layer for arx-core
Family A transports — HTTP, WebSocket, MQTT, and any future transport that delivers raw bytes
and needs the application layer to decode them (Flow 008 / Decision 1, Decision 12).

Family B transports (Modbus, OPC UA) — which carry typed data at the source — do **not** use
this package: their decode logic lives inside the transport package because the protocol itself
defines the schema.

The package exposes two interfaces (`Decoder`, `Encoder`), a convenience `Codec` that combines
both, a generic named registry, and two built-in codecs (`json`, `plain`). Additional codecs
(e.g. protobuf, msgpack, base64) can be added by anyone — including external consumers — by
implementing the `Codec` interface and registering it from an `init()` in their own package.

## When to use

| You need to... | Use |
|---|---|
| Decode raw bytes from a byte-payload source (MQTT message body, HTTP request body, WS frame) into a Go value | `codec.Build("json").Decode(raw)` (or another registered codec by name) |
| Encode a Go value back into bytes (e.g. an MQTT-sink) | `codec.Build("json").Encode(value)` |
| Resolve a codec name from per-topic / per-route config | `codec.Has(name)` for validation, `codec.Build(name)` for the value |
| Add a new codec (e.g. protobuf for a vendor-specific topic) | Implement `Codec`, call `codec.Register("protobuf", MyCodec{})` from your package's `init()`. The host binary then blank-imports your package to wire it up. |

## Per-topic routing pattern (Decision 11)

The decode-processor in `pkg/processor/mqttdecode` (Phase 8) uses this registry for per-topic
codec routing: a `topicCodecMap` maps an MQTT topic pattern to a codec name, and the processor
calls `codec.Build(name)` to resolve the codec at runtime.

```go
// Sketch — actual implementation lives in pkg/processor/mqttdecode.
topicCodecMap := map[string]string{
    "sensors/+/temp":   "json",   // ChirpStack-style JSON uplink
    "logs/+/raw":       "plain",  // opaque text
    "zigbee2mqtt/+/+":  "json",   // zigbee2mqtt JSON
}

for ev := range events {
    codecName := matchTopic(ev.Metadata["mqtt.topic"], topicCodecMap, "plain")
    c, err := codec.Build(codecName)
    if err != nil { continue } // drop on unknown codec
    decoded, err := c.Decode(ev.Payload.([]byte))
    if err != nil { continue } // drop on decode failure
    ev.Payload = decoded
    next <- ev
}
```

The "plain" default makes the routing code uniform: every topic resolves to a registered
codec, no nil/identity special case in the hot path. `"plain"` is registered alongside `"json"`
in this package's `init()` and is always available.

## Public API

```go
// Decoder turns raw bytes into a Go value.
type Decoder interface {
    Decode(raw []byte) (any, error)
}

// Encoder turns a Go value back into raw bytes.
type Encoder interface {
    Encode(payload any) ([]byte, error)
}

// Codec pairs a Decoder and Encoder under a single registration.
type Codec interface {
    Decoder
    Encoder
}

// Named registry:
func Register(name string, c Codec)        // panics on duplicate; call from init()
func Build(name string) (Codec, error)     // error when name is unknown
func Has(name string) bool                 // cheaper lookup for validation
func Names() []string                      // sorted snapshot
```

`Codec` and its sub-interfaces are stateless by convention and **must be safe for concurrent
use** — the registry hands the same value to every event handler. Documented on a per-codec
basis when this contract is relaxed (none in this package today).

## Built-in codecs

| Name | Type | Description |
|---|---|---|
| `json` | `JSON{}` | Round-trips through `encoding/json`. Decode returns `map[string]any` / `[]any` / scalar. Encode accepts any `encoding/json`-marshalable value. |
| `plain` | `Plain{}` | Passthrough opaque-bytes codec. Decode returns the input verbatim (zero-copy allowed). Encode expects `[]byte`; returns an error on any other type. |

## How to add a new codec

1. Create a file in your package (typically `pkg/codec/<name>.go` if you are adding to arx-core,
   or anywhere if you are an external consumer).
2. Define a type that implements `Codec` (or just `Decoder` if the codec is decode-only).
3. From an `init()` in that file, call `codec.Register("<name>", MyCodec{})`.
4. Add a unit test in the same package covering at least a happy-path round-trip and a
   malformed-input error path.
5. If the codec is shipped in arx-core, the host binary picks it up automatically (the package
   is in the module graph). If the codec is external, the host binary must blank-import your
   package to trigger `init()`.

## What is NOT here

- **Per-topic routing** — lives in `pkg/processor/mqttdecode` (Phase 8 of Flow 008). The
  registry only knows about codecs, not topics.
- **Decode-failure policy** (drop / log / metric) — also lives in the decode-processor. The
  codec layer only signals "could not decode" via the `error` return.
- **Wildcard matching** — uses `path.Match` (stdlib) inside the decode-processor. The codec
  layer does not need topic awareness.
- **Migration of the 8 existing http-adapters** to use this registry — explicitly out of
  scope for Flow 008 (a different flow). The two packages co-exist.
- **Family B decode** — Modbus/OPC UA decode lives in those transport packages; the schemas
  are not transport-neutral and do not benefit from a shared registry.

## Dependency rule

`pkg/codec` imports **only** `stdlib` and `pkg/pluginregistry`. It does not import
`pkg/plugin`, `pkg/processor`, `pkg/runtime`, or anything from `internal/`. The codec layer is
the foundation of Family A; everything else depends on it.

## See also

- [`docs/architecture.md`](../../docs/architecture.md) §9.2
  "transport-neutral byte-payload layer" — where `pkg/codec` sits in
  the engine lifecycle, how the MQTT family consumes it
  (`mqttdecode` per-topic routing and the encode/decode halves of
  `TransportQueue` over QUIC-mesh), and why Family B transports
  deliberately do **not** use it.
