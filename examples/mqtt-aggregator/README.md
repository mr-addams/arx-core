# arx-core mqtt-aggregator example

A fully containerized IoT sensor-aggregation demo built purely on `arx-core/pkg/*`
MQTT primitives (Flow 008): an embedded MQTT broker ingests eight sensor
topics from six emulated devices, decodes and classifies them by data type,
and republishes four combined streams for four downstream consumers — one
of which is a real Home Assistant instance, not a mock.

The example defines its own payload type (`*SensorReading`) and never imports
anything from `arxsentinel/...`. `pkg/*` is used exactly as published by
Flow 008 Phases 1-13 — no `pkg/*` changes were needed to build this (Decision
24).

## What it does

```
sim-th (2 devices)  ── sensors/th-1/temp, sensors/th-1/humidity
                        sensors/th-2/temp, sensors/th-2/humidity  ──┐
sim-co (2 devices)  ── sensors/co-1, sensors/co-2                  ──┤
sim-lux (2 devices) ── sensors/lux-1, sensors/lux-2                ──┘
                                                                     │ publish (8 topics)
                                                                     ▼
                                                   ┌───────────────────────────────┐
                                                   │       arx-core-app             │
                                                   │  embedded MQTT broker          │
                                                   │  (pkg/source/mqtt,             │
                                                   │   mode:"broker", Decision 20)  │
                                                   │           │                    │
                                                   │  mqttdecode.Processor          │
                                                   │  (pkg/processor/mqttdecode)    │
                                                   │           │                    │
                                                   │  SourceClassifier              │
                                                   │  (filter.go, example-owned —   │
                                                   │   groups by DATA TYPE, not     │
                                                   │   by source device)            │
                                                   │           │                    │
                                                   │  TypedSink (typed_sink.go)     │
                                                   │  (4 × pkg/sink/mqtt.Sink)      │
                                                   └───────────────┬────────────────┘
                                                                   │ publish (4 topics, same broker)
                       ┌───────────────┬───────────────┬───────────┴────┬─────────────────┐
                       ▼               ▼               ▼                ▼                 ▼
              out/temperature   out/humidity      out/co        out/illuminance    homeassistant/sensor/
                       │               │               │                │          arx_*/config (retained,
                 consumer-       consumer-        consumer-        consumer-        discovery.go, before
                temperature      humidity            co          illuminance       runtime.Run)
              (mosquitto_sub  (mosquitto_sub  (mosquitto_sub   (mosquitto_sub            │
               -> file)         -> file)         -> file)         -> file)         Home Assistant
                                                                                    (subscribes to
                                                                                     out/* + discovery)
```

1. Three `mqtt-simulator` containers (Decision 21) emulate six physical
   devices — two combined temperature+humidity sensors (each publishing
   **two** streams), two CO sensors, two illuminance sensors — eight input
   topics total, all published directly to the `arx-core-app` container
   (the embedded broker is the single MQTT entry point, Decision 20).
2. `arx-core-app`'s embedded broker (`pkg/source/mqtt`, `mode:"broker"`)
   ingests all eight topics. `pkg/processor/mqttdecode` decodes each
   payload from JSON using the per-topic codec map. `SourceClassifier`
   (`filter.go`, example-owned) then groups the eight streams **by data
   type**, not by source device: both temperature streams become one
   logical `"temperature"` channel, both humidity streams become
   `"humidity"`, and so on — four aggregated channels from eight inputs.
3. `TypedSink` (`typed_sink.go`, example-owned router over four
   `pkg/sink/mqtt.Sink` instances, Decision 26) republishes each channel to
   its own output topic (`out/temperature`, `out/humidity`, `out/co`,
   `out/illuminance`) — on the **same** embedded broker (single-node,
   Decision 20).
4. Four `eclipse-mosquitto` consumer containers subscribe to the four
   output topics and append every message to a log file — no custom code,
   just `mosquitto_sub -v >> /data/out.log`.
5. A real Home Assistant container subscribes to the same four topics. Its
   four `sensor.mqtt` entities are announced via retained MQTT Discovery
   config messages (`homeassistant/sensor/arx_*/config`), published by
   `discovery.go`'s one-shot `paho` client **before** `runtime.Run` starts
   (Decision 25) — see "Home Assistant" below for the one manual step this
   still requires.

## Run

```
cd arx-core/examples/mqtt-aggregator
docker compose up
```

Expect roughly 30-60 seconds before Home Assistant's web UI answers at
`http://localhost:8123` — the other seven containers (three simulators, the
arx-core app, four file-consumers) come up in a few seconds. Sensor data
starts flowing into `./data/consumer-<type>/out.log` almost immediately;
Home Assistant needs its own onboarding regardless of MQTT (see below).

`docker compose up` is a manual, local, developer-run smoke test — it is
**not** part of any CI workflow (Decision 22: a fresh Home Assistant image
pull + boot is too slow and too rarely relevant to gate every push; a
nightly workflow was considered and explicitly deferred).

## Home Assistant

Home Assistant removed YAML-based MQTT broker configuration in favour of a
UI config flow (confirmed against current Home Assistant documentation at
review time — the `mqtt: broker: ...` key in `configuration.yaml` no longer
works). `docker-compose.yml` therefore cannot pre-wire the MQTT connection;
this is a one-time manual step after first boot:

1. Open `http://localhost:8123`, complete the initial onboarding.
2. Go to **Settings → Devices & Services → Add Integration → MQTT**.
3. Enter broker `arx-core-app`, port `1883` (both containers share the
   compose network, so the hostname resolves without extra configuration).
4. Once connected, Home Assistant picks up the four retained discovery
   messages that `discovery.go` published at `arx-core-app` startup and
   creates the `sensor.arx_temperature`, `sensor.arx_humidity`,
   `sensor.arx_co`, and `sensor.arx_illuminance` entities automatically —
   no manual entity configuration needed past this point.

## What it illustrates

- **Full composability of the Flow 008 MQTT family.** `pkg/source/mqtt`
  (broker mode), `pkg/processor/mqttdecode`, `pkg/processor.Chain`,
  `pkg/codec`, and `pkg/sink/mqtt` are used together, unmodified, exactly as
  published in Phases 1-13 — this example is the composability proof of
  that API surface (Decision 24).
- **Single-node, not distributed — a deliberate complement, not a
  replacement.** This example runs entirely on one embedded broker with
  real external MQTT clients (`docs/architecture.md` §9.4). It does **not**
  use `TransportQueue`/QUIC-mesh. The distributed, multi-node property of
  arx-core is covered separately by the `TestMQTTMesh_ThreeNodeLinear` /
  `TestMQTTMesh_FourNodeFanOut` integration tests
  (`pkg/source/mqtt/mqtt_mesh_integration_test.go`, Flow 008 Phase 12,
  Decision 15). This example instead proves the **intra-node** composability
  and a **real deploy shape** with genuine external MQTT clients
  (mqtt-simulator, mosquitto_sub, Home Assistant) rather than in-process Go
  test code.
- **Type-based stream aggregation, not source-based.** Eight input topics
  from six physical devices collapse to four logical channels grouped by
  what kind of data they carry — `SourceClassifier` is the single place
  that encodes this product policy, kept out of `pkg/*` (Decision 24).
- **Router pattern for multi-topic egress.** `TypedSink` shows how to fan
  out to several topics without adding per-event topic routing to
  `pkg/sink/mqtt` itself (Decision 26) — the generic sink stays
  single-topic-per-instance; the routing policy lives in product code.
- **Real third-party consumer, not just a mock.** Home Assistant subscribing
  via its standard MQTT Discovery integration demonstrates that the output
  of an arx-core pipeline is unremarkable, standards-compliant MQTT — any
  MQTT client can consume it, not just other arx-core processes.

## Module layout

| File/Directory        | Purpose                                                          |
| ---------------------- | ----------------------------------------------------------------- |
| `go.mod`, `go.sum`      | Module `arx-core/examples/mqtt-aggregator`, replace into `../..`  |
| `payload.go`            | Example-owned payload type `SensorReading`                       |
| `filter.go`             | `SourceClassifier` — groups 8 input topics into 4 typed channels  |
| `filter_test.go`        | Unit tests for the classifier                                    |
| `typed_sink.go`         | `TypedSink` — multi-sink router over 4 `pkg/sink/mqtt.Sink`       |
| `typed_sink_test.go`    | Unit tests for the router                                        |
| `discovery.go`          | `DiscoveryPublisher` — one-shot HA Discovery `paho` client        |
| `discovery_test.go`     | Unit tests for the Discovery JSON payload shape                   |
| `dial.go`               | Tiny `tcp://` dialer shared by the discovery publisher            |
| `json_formatter.go`     | `format.Formatter` rendering `*SensorReading` to JSON             |
| `main.go`               | Host wiring, `//go:build with_mqtt_broker`, `runtime.Run`         |
| `main_stub.go`          | `//go:build !with_mqtt_broker` placeholder entry point            |
| `Dockerfile`            | Multi-stage build (`with_mqtt_broker` tag) → distroless runtime   |
| `docker-compose.yml`    | Full 9-container topology                                         |
| `sensors/*.json`        | `mqtt-simulator` device configs (Decision 21)                     |

## Build

```
cd arx-core/examples/mqtt-aggregator
go build -tags with_mqtt_broker .
```

`go build .` (without the tag) also succeeds — `main_stub.go` provides a
placeholder entry point that prints a build hint, so the module is always
compilable, matching the two-level build-tag contract in
`docs/build-profiles.md`.

## Boundary verification

Confirm the example has zero `arxsentinel` product imports:

```
go list -deps ./... | grep -i arxsentinel
```

The command must produce no output.

## CI status

Local, manual smoke-test only. Not part of GitHub Actions on push; a
nightly workflow was considered and explicitly deferred — see Decision 22
in the flow's `DECISIONS.md`
(`.opencode/flows/008_2026-07-06_mqtt-support/DECISIONS.md`). The example's
own unit tests (`filter_test.go`, `typed_sink_test.go`, `discovery_test.go`)
run as ordinary `go test ./...` and are covered by the existing
`tag-build-sanity` / `mqtt-backends` CI jobs' build steps.
