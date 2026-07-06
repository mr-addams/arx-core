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
(Mosquitto, HiveMQ, EMQX, AWS IoT Core, …) and want arx-core to attach
to it as a subscriber. Client mode is not yet implemented in this
milestone — see `register.go` and Phase 7 of Flow 008.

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
  that wants a different policy implements `pkg/source/mqtt.ACLChecker`
  and supplies it via the source factory. The broker still serves
  internal `$SYS` topics for `mochi-mqtt`'s own stats publishing —
  these are not subject to the ACL hook.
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

## TLS

TLS is configured via the shared `TLSCert` / `TLSKey` fields (same as
the http source). In the current build the broker refuses to start
when TLS is configured and surfaces the error:

```
mqtt: TLS listener support is not yet implemented in this build (Phase 5.12)
```

This is intentional honesty: a silently-plain-TCP listener would
violate the operator's expectation. The follow-up adds
`listeners.NewTCP` + `listeners.NewTLSConfig` wiring in
`broker_impl.go`.

## File layout

```
pkg/source/mqtt/
├── broker.go              # BrokerSource (plugin.Source for mode="broker"). Build-tag-free.
├── broker_impl.go         # *Broker wrapper, NewBroker + Serve. Build-tag `with_mqtt_broker`.
├── broker_impl_stub.go    # Stub for default builds. Build-tag `!with_mqtt_broker`.
├── broker_test.go         # Default-build tests (uses stub). Build-tag `!with_mqtt_broker`.
├── hooks.go               # Authenticator / ACLChecker / DefaultIngestOnlyACL. Build-tag-free.
├── acl_hook.go            # mochi-mqtt hook: auth/ACL/rate-limit + OnPublish + OnWillSent.
│                          # Build-tag `with_mqtt_broker`.
├── acl_hook_test.go       # Tagged-build tests for the hook. Build-tag `with_mqtt_broker`.
├── hooks_test.go          # Tests for the build-tag-free interfaces. Build-tag-free.
├── config.go              # parsedConfig + parseConfig. Build-tag-free.
├── config_test.go         # Tests for config parsing. Build-tag-free.
├── manifest.go            # Plugin Manifest. Build-tag-free.
└── register.go            # init() registration under "mqtt". Build-tag-free.
```

## Threat Model Summary

This section is the acceptance checklist for the broker's security
posture (Phase 11 / T11.1). Status: **code-verified** unless explicitly
marked otherwise. Phase 10 integration tests are still ahead — items
that say "integration pending" are wired correctly in the unit-test
layer but have not been exercised end-to-end with a real client and
network socket yet.

- [x] **D-3: default ACL cuts SUBSCRIBE via SUBACK** — `DefaultIngestOnlyACL.CheckSubscribe`
  returns `false`; `aclHook.OnACLCheck` propagates that to the broker's
  real ACL path (`server.go:1258-1299`, verified against
  mochi-mqtt v2.7.9). The connection is NOT closed; a proper MQTT 3.1.1
  `SUBACK` is sent with reason `NotAuthorized`. Unit-verified in
  `TestACLHook_OnACLCheck_NilACLDefaultsToIngestOnly`; **integration
  pending** (Phase 10 / T10.1).
- [x] **TD-07 max-connections** — `Capabilities.MaximumClients`
  (broker code-verified, integration **pending** T10.2).
- [x] **TD-07 connection-rate-limit** — per-remote `rateBucket` with
  1-second window inside `aclHook.OnConnect`. Unit-verified
  (`TestACLHook_OnConnect_RateLimit*`); integration **pending** T10.2.
- [x] **TD-07 max-packet-size** — `Capabilities.MaximumPacketSize`
  (broker code-verified, integration **pending** T10.2).
- [x] **TD-07 per-client inflight** — `Capabilities.MaximumInflight`
  (broker code-verified, integration **pending** T10.2).
- [x] **D-7 block-in-hook backpressure** — `aclHook.emit` performs a
  blocking `out <- ev` with no `default:` arm. Per-client publisher
  backpressure, not global drop. Unit-verified
  (`TestACLHook_OnPublish_BlocksOnFullChannel`); integration
  **pending** T10.2.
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
