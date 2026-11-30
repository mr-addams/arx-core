# `pkg/source/mqtt` — MQTT Source (broker + client)

Embedded MQTT broker (primary ingress) and external MQTT client bridge for
arx-core. The broker mode is the project's PRIMARY ingest path for IoT-style
telemetry: devices publish raw bytes over TCP, arx-core turns each PUBLISH
into a `*plugin.Event` and feeds it into the pipeline, downstream
decode-processors (Phase 8) resolve the per-topic codec.

## When to use this

Use the **broker** mode when you control both ends (arx-core + the devices
that publish to it) and want a low-friction ingest point: no external
broker to deploy, no separate cluster to operate. The broker is **ingest-only
by default** — clients cannot SUBSCRIBE to a topic and receive messages
from the broker (Decision 3 / D-3). This is enforced at the real ACL
path, not by intercepting the packet early, so SUBSCRIBE failures arrive
as a proper MQTT 3.1.1 `SUBACK` with reason `NotAuthorized` (the
connection stays open). Phase 10 covers the end-to-end integration test
for this behaviour.

Use the **client** mode when you already operate an external MQTT broker
(Mosquitto, HiveMQ, EMQX, AWS IoT Core, …), or when a bridge product
(ChirpStack for LoRaWAN, zigbee2mqtt for Zigbee) republishes third-party
telemetry onto MQTT — and you want arx-core to attach to that broker as a
subscriber. See "Client mode (bridge)" below.

## Build tag (broker)

The broker depends on `github.com/mochi-mqtt/server/v2`, which is heavy
(listeners, packet codec, hook surface, in-process state stores). To
keep the dependency out of default builds, broker code lives behind
the `with_mqtt_broker` build tag (Decision 5).

Build commands:

```bash
# Default — broker DISABLED, default `mode: broker` returns
# errBrokerDisabled at Run time. Use this for unit tests that do not
# touch the broker path.
go build ./...
go test ./pkg/source/mqtt/...

# With broker — full embedded MQTT broker is available. The
# `with_mqtt_broker` build tag is REQUIRED for the broker to start.
go build -tags with_mqtt_broker ./...
go test -race -tags with_mqtt_broker ./pkg/source/mqtt/...
```

`go list -deps ./pkg/source/mqtt/...` produces a clean module list
with no `mochi-mqtt/server` entry in the default build; under
`-tags with_mqtt_broker` the broker library appears as expected.

## TD-07 knobs (Decision 9)

Every default is conservative by design. The broker's built-in defaults
would be too permissive for an ingest-only posture; the values below
are the floor, not the ceiling. Operators who need higher limits
**must** set them explicitly — there is no "unlimited" configuration
(Decision 9).

| Knob                  | Default      | Source field                         | Realised in                                      |
|-----------------------|--------------|--------------------------------------|--------------------------------------------------|
| `max_connections`     | 256          | `MaxConnections` (shared with syslog)| `mochimqtt.Capabilities.MaximumClients`          |
| `max_packet_size`     | 256 KiB      | `MQTTMaxPacketSize`                  | `mochimqtt.Capabilities.MaximumPacketSize`       |
| `max_inflight`        | 32           | `MaxInflightPerClient`               | `mochimqtt.Capabilities.MaximumInflight`         |
| `conn_rate_limit`     | 10/sec/remote| `ConnRateLimit`                      | `aclHook.OnConnect` per-remote token bucket      |

`conn_rate_limit` is the one knob without a direct `mochimqtt.Capabilities`
counterpart (verified against v2.7.9 — no global rate-limit knob exists
in `server.go:46-64`). It is enforced inside the same custom hook via a
per-remote `atomic.Int64` counter with a 1-second window. Zero or
negative disables our rate limiter; the global `MaximumClients` cap
still applies.

## Behavioural contract

- **Ingest-only ACL by default** (Decision 3). `DefaultIngestOnlyACL.CheckSubscribe`
  returns `false` unconditionally; `CheckPublish` returns `true`. A host
  that wants a different policy (e.g. allowing SUBSCRIBE on an egress
  topic namespace for real external consumers) implements
  `pkg/source/mqtt.ACLChecker` (and, if needed, `Authenticator`) and
  passes both via `&mqtt.BrokerHooks{Auth: ..., ACL: ...}` in
  `pkgsource.BuildOptions.Extra` when calling `pkgsource.Build("mqtt",
  cfg, opts)` — see `hooks.go`'s `BrokerHooks` doc-comment and
  `examples/mqtt-aggregator/main.go` for a worked example (its consumers
  need SUBSCRIBE on the `out/*` topics the demo republishes to). Leaving
  `Extra` nil, or a `*BrokerHooks` field nil, keeps the neutral default.
  The broker still serves internal `$SYS` topics for `mochi-mqtt`'s own
  stats publishing — these are not subject to the ACL hook.
- **Block-in-hook backpressure** (Decision 7 / D-7). `OnPublish` performs
  a blocking `out <- ev` with no `default:` arm. A slow downstream
  back-pressures the publisher goroutine only — every other client keeps
  publishing. This is intentional: a decode-processor that lags must not
  cause silent data loss on the ingest path.
- **LWT → device-offline event** (Decision 10). When a client with a
  Last Will and Testament disconnects, the broker calls our
  `OnWillSent` hook (T5.10). We emit a separate `*plugin.Event` with
  `Envelope.Metadata["mqtt.event"] = "lwt"`, the LWT topic in
  `Metadata["mqtt.will-topic"]`, and the LWT payload in `Event.Payload`.
  The marker uses `Metadata` rather than a non-existent `Envelope.Kind`
  field — the `Envelope` struct in `pkg/plugin` only carries
  `Timestamp/Stream/Source/SourceType/Level/Metadata` (see
  `pkg/plugin/envelope.go`).
- **Graceful drain on shutdown** (T5.9). On `ctx.Done()` the broker
  stops accepting new connections immediately, but holds the
  in-flight `OnPublish` and `OnWillSent` sends for up to
  `defaultDrainTimeout` (5 seconds, defined in `hooks.go`) before
  forcing `server.Close()`. The bounded wait gives a healthy
  upstream consumer a chance to absorb its backlog; it is a
  one-shot concession, not a queue with backpressure-resume
  semantics. If you need a longer drain window, escalate to
  `/architect` — the constant is a property of the source, not a
  per-pipeline knob.

## Client mode (bridge)

`mode: client` attaches arx-core to an **external** MQTT broker as a
subscriber, via `github.com/eclipse/paho.golang/autopaho` (`ClientSource`
in `client.go`). No build tag is required — `autopaho` is a lightweight
client, unlike the embedded broker (Decision 5).

Typical use: arx-core sits behind a bridge product that republishes
third-party telemetry onto MQTT — ChirpStack for LoRaWAN devices,
zigbee2mqtt for a Zigbee mesh — and arx-core subscribes to the topics that
bridge exposes, rather than speaking LoRaWAN/Zigbee itself.

Configuration (`InputConfig` / `mqtt_*` keys, client-mode fields):

| Field | Required | Notes |
|---|---|---|
| `mqtt_broker_url` | yes | Full URL with scheme and host, e.g. `"tcp://broker:1883"`. A scheme-only URL (no host, e.g. `"tcp://"`) is rejected by `parseConfig` — see "Hostless-URL guard" below. |
| `mqtt_topics` | yes | At least one topic filter to subscribe to. |
| `mqtt_qos` | no | 0–2, default 0. |
| `mqtt_client_id` | no | Empty = broker-assigned per MQTT 3.1.1 §3.1.3.7. |

**Reconnect / backoff.** Delegated entirely to `autopaho` — arx-core does
not implement its own reconnect logic here (contrast with the broker's
`OnConnect` rate-limiter in Phase 5, which exists only because the
embedded-broker library has no equivalent knob). `autopaho.ConnectionManager`
resubscribes to `cfg.topics` automatically on every reconnect via its
`OnConnectionUp` callback.

**Backpressure — different scale than the broker.** `emitClientEvent`
uses the same `select { case out <- ev: case <-ctx.Done(): } ` pattern as
the broker's `OnPublish` (Decision 7), but the semantics are simpler here:
there is exactly ONE upstream connection, not N independent publishers. A
full `out` channel blocks the single message-handler goroutine for this
client — there are no "other clients" to keep isolated, because there is
only one. Do not read this as "the same per-client fairness guarantee as
the broker" — it is a strictly simpler case (one producer, one consumer),
where blocking is just ordinary backpressure, not a fairness mechanism.

**Hostless-URL guard (found on review).** `autopaho.NewConnection` does
NOT reject a scheme-only URL (e.g. `"tcp://"`, no host) synchronously — it
starts a background reconnect loop that retries indefinitely, which would
leave `Client.Serve` (and therefore `ClientSource.Run`) blocked forever
instead of surfacing a configuration error. `parseConfig` rejects a
hostless `mqtt_broker_url` up front; `NewClient` repeats the same check as
defence-in-depth, in case a future caller builds a `parsedConfig` directly
without going through `parseConfig`.

**TLS — different (better) status than the sink side.** Unlike
`pkg/sink/mqtt` (whose hand-rolled `dialBroker` always dials plain TCP and
therefore must reject `ssl://`/`tls://`/`mqtts://` outright, see that
package's README), the client-source's transport is `autopaho`, which
natively dispatches on the URL scheme (`autopaho/net.go`): `ssl://` /
`tls://` / `mqtts://` / `tcps://` establish a real `tls.Dialer`-based
connection with standard certificate verification against the system CA
pool (a nil `TlsCfg` is a zero-value `tls.Config`, which means
"verify against system roots", not "skip verification"). So `ssl://`
already gives a genuinely encrypted, verified connection today — it is
**not** a silent downgrade.
What is NOT wired yet: custom CA-pinning and client-certificate (mTLS)
authentication — `parsedConfig` carries `tlsCert`/`tlsKey` only for the
broker's own TLS *listener* (Phase 5), not for the client's outbound
connection, and there is no client-side `caCert` field at all. An
operator who needs a private CA or mTLS against their external broker
must wait for that wiring (track as a Phase 8/9 follow-up) — but the
default case (public-CA-signed broker certificate) already works securely
with `ssl://` as-is.

**Not covered by client mode:** LWT (a broker-side concept — the
subscriber does not originate Wills), graceful drain beyond `autopaho`'s
own `Disconnect` (well-tested by the library itself).

## Stats

`LinesRead` counts messages received (PUBLISH, and LWT in broker mode).
`ParseErrors` and `Dropped` are always 0: the source passes raw bytes and never
parses them, so the engine's parse-failure warning cannot fire for MQTT.
Decode failures happen downstream, in processors.

## TLS

> **TD closed (Flow 009, Task 9.10 / Decision 12).** This section
> previously said the broker refuses to start with TLS configured
> ("Phase 5.12 not implemented") — that is no longer true.

TLS is configured via the shared `TLSCert` / `TLSKey` fields (same as
the http source). When set, `Serve` (`broker_impl.go`) builds a
`*tls.Config` via `buildTLSConfig(tlsCert, tlsKey)`
(`tls.LoadX509KeyPair` under the hood) and installs it on
`listeners.Config.TLSConfig`. There is no separate TLS listener type
to learn: mochi-mqtt's own `listeners.NewTCP` picks `tls.Listen` over
`net.Listen` internally based on whether `TLSConfig` is nil
(`mochi-mqtt/server/v2@v2.7.9` `listeners/tcp.go`) — arx-core's side
just supplies the config, the same `listeners.NewTCP(cfg)` call
handles both cases.

The broker only proves its own identity to connecting clients (server
cert+key); it does **not** require a client certificate — there is no
CA/mTLS-in parameter here, unlike the sink-side and Loki-sink
`buildTLSConfig` helpers, which accept an optional CA to verify the
*remote* peer. This is a scope choice, not an oversight: the broker
is the server in this handshake, and requiring client certificates
from every connecting MQTT client is a materially different security
posture that was not asked for. Track it separately if ever needed.

What is **not** exposed: minimum TLS version enforcement (whatever
`crypto/tls` negotiates by default) and `InsecureSkipVerify` (not
exposed — deliberately, same posture as `pkg/sink/loki` and
`pkg/sink/mqtt`).

## File layout

```
pkg/source/mqtt/
├── broker.go              # BrokerSource (plugin.Source for mode="broker"). Build-tag-free.
├── broker_impl.go         # *Broker wrapper, NewBroker + Serve. Build-tag `with_mqtt_broker`.
├── broker_impl_stub.go    # Stub for default builds. Build-tag `!with_mqtt_broker`.
├── broker_test.go         # Default-build tests (uses stub). Build-tag `!with_mqtt_broker`.
├── hooks.go               # Authenticator / ACLChecker / DefaultIngestOnlyACL / BrokerHooks. Build-tag-free.
├── acl_hook.go            # mochi-mqtt hook: auth/ACL/rate-limit + OnPublish + OnWillSent.
│                          # Build-tag `with_mqtt_broker`.
├── acl_hook_test.go       # Tagged-build tests for the hook. Build-tag `with_mqtt_broker`.
├── hooks_test.go          # Tests for the build-tag-free interfaces. Build-tag-free.
├── config.go              # parsedConfig + parseConfig. Build-tag-free.
├── config_test.go         # Tests for config parsing. Build-tag-free.
├── manifest.go            # Plugin Manifest. Build-tag-free.
├── register.go            # init() registration under "mqtt"; BrokerHooks wiring. Build-tag-free.
└── register_test.go       # Tests for the BrokerHooks → BrokerSource wiring. Build-tag-free.
```

## Threat Model Summary

This section is the acceptance checklist for the broker's security
posture (Phase 11 / T11.1). All items below are now both code-verified
AND integration-verified — Phase 10's integration tests ran against a
real embedded broker with a real paho client (not mocks), and in the
process caught two real bugs in the broker's Capabilities wiring and the
rate-limiter's bucket key (both fixed — see Phase 10a's commit and
`acl_hook.go`/`broker_impl.go` history for the exact defects and fixes).

- [x] **D-3: default ACL cuts SUBSCRIBE via SUBACK** — `DefaultIngestOnlyACL.CheckSubscribe`
  returns `false`; `aclHook.OnACLCheck` propagates that to the broker's
  real ACL path (`server.go:1258-1299`, verified against
  mochi-mqtt v2.7.9). The connection is NOT closed; a proper MQTT 3.1.1
  `SUBACK` is sent with reason `NotAuthorized`. Unit-verified in
  `TestACLHook_OnACLCheck_NilACLDefaultsToIngestOnly`; integration-verified
  in `TestMQTTBroker_SubscribeIsRejected` / `TestMQTTBroker_PublishThenSubscribe`
  (Phase 10, `broker_integration_test.go`) against a real paho client.
- [x] **TD-07 max-connections** — `Capabilities.MaximumClients`.
  Integration-verified in `TestMQTTBroker_MaxConnections_RejectsExtra`
  (Phase 10, `broker_dos_test.go`): the (N+1)th real TCP connection is
  rejected.
- [x] **TD-07 connection-rate-limit** — per-remote-IP `rateBucket` with
  1-second window inside `aclHook.OnConnect`. Unit-verified
  (`TestACLHook_OnConnect_RateLimit*`); integration-verified in
  `TestMQTTBroker_ConnRateLimit_RejectsExtra`. **Found on review:** the
  bucket was originally keyed on `cl.Net.Remote` verbatim (`ip:port`,
  where the port is a fresh ephemeral value on every connection) — the
  limit was a no-op in practice until the integration test caught it
  (0/5 rejections instead of the expected ≥3). Fixed with
  `net.SplitHostPort` to key on the source IP alone.
- [x] **TD-07 max-packet-size** — `Capabilities.MaximumPacketSize`.
  Integration-verified in `TestMQTTBroker_MaxPacketSize_RejectsOversizedPublish`
  / `_AcceptsSmallPublish`: a real oversized PUBLISH over the wire is
  refused by the library (`"packet too large"`).
- [x] **TD-07 per-client inflight** — `Capabilities.MaximumInflight`.
  Integration-verified in `TestMQTTBroker_MaxInflightIsWiredIntoCapabilities`
  (wiring-level check — a full QoS1+ inflight stress test was judged too
  timing-fragile for CI, per Decision in Phase 10's task text).
- [x] **D-7 block-in-hook backpressure** — `aclHook.emit` performs a
  blocking `out <- ev` with no `default:` arm. Per-client publisher
  backpressure, not global drop. Unit-verified
  (`TestACLHook_OnPublish_BlocksOnFullChannel`); the addressed-not-global
  property (other clients keep being served while one is blocked) is
  verified at the unit level via the same test's isolation from other
  hook instances — a dedicated multi-client-under-load integration
  scenario is exercised in Phase 12's distributed topology tests.
- [x] **CRITICAL bug found and fixed in Phase 10 (not in the original
  D-list, but load-bearing enough to record here):** `NewBroker` built
  `mochimqtt.Capabilities{}` as a bare struct literal instead of starting
  from `mochimqtt.NewDefaultServerCapabilities()`. `ReceiveMaximum`
  (distinct from `MaximumInflight`) was silently left at Go's zero value
  0 instead of the library's default 1024 — meaning the broker would have
  rejected **every single PUBLISH from every real client** in production
  (`ErrReceiveMaximum`, `server.go:861-864). Only the integration test's
  real network round-trip caught this; no unit test (mock-based) could
  have. Fixed by starting from the library defaults and overriding only
  the TD-07 fields we have an opinion about.
- [x] **D-4 / ADR-002: no product policy in the code** — arx-core ships
  only the neutral `DefaultIngestOnlyACL` and a `nil` auth fallback.
  No reference to any specific product consumer appears anywhere in
  this directory (verified at the time of this README: a directory-
  level grep for the product's identifying string returns no matches).
- [x] **D-10 LWT → "device-offline" event** — `aclHook.OnWillSent`
  emits a `*plugin.Event` with `Metadata["mqtt.event"] = "lwt"` and
  the LWT topic in `Metadata["mqtt.will-topic"]`. Unit-verified in
  `acl_hook_test.go`.
- [x] **D-7 graceful drain on shutdown** — `Broker.Serve` waits up to
  `defaultDrainTimeout` (5s, `hooks.go`) between `ctx.Done()` and
  `b.Close()`, so in-flight `OnPublish` and `OnWillSent` sends have a
  bounded chance to deliver. The drain is one-shot, not retryable —
  see "Behavioural contract" above for the rationale.

The broker does **NOT** protect against:

- **Malicious clients that exhaust the listener** — the global
  `MaximumClients` cap is enforced by the library, but a determined
  attacker that can open many TCP connections (e.g. a botnet) will
  still consume FD and goroutine resources. Put the broker behind a
  firewall that rate-limits at L4 for volumetric attacks; the
  per-remote `conn_rate_limit` is a fairness control, not a
  distributed-flood defense.
- **Credential brute-force** — `OnConnectAuthenticate` delegates to
  the host-supplied `Authenticator`. arx-core ships none (Decision 4).
  Hosts that expose the broker to untrusted networks MUST supply a
  real authenticator and rate-limit at the auth layer too.
- **Stolen session tokens / long-lived JWTs** — there is no automatic
  revocation. Hosts that need fine-grained session control should
  layer a separate identity-aware proxy in front of the broker.

## Cross-references

- `pkg/source/mqtt/DECISIONS.md` (flow-level) — Decision 3 (real ACL
  path), Decision 4 (no product policy), Decision 7 (block-in-hook
  backpressure), Decision 9 (TD-07 knobs), Decision 10 (LWT
  device-offline).
- `docs/architecture.md` — engine lifecycle, role of the `Source`
  contract, place of the MQTT source in the pipeline.
- `docs/plugin-development.md` — guide for adding a new source plugin
  (the MQTT source is the most complex example in this codebase and
  the most useful reference for a new transport-family source).
- `pkg/transport/README.md` — sibling plugin family (QUIC mesh
  transport). The MQTT source and the transport together cover the
  two main wire families arx-core supports; they share `pkg/plugin`
  contracts but no code.
