# pkg/sink/loki — Grafana Loki HTTP push sink (egress)

`Sink` publishes pipeline events to a Grafana Loki instance over
`POST {url}/loki/api/v1/push` using Go's stdlib `net/http` client.
Serialization is delegated to an injected Formatter
(`pkg/sink/format.Formatter`); the sink owns the HTTP client lifecycle,
the batching buffer, the flush loop, the statistics counters, and the
optional TLS / Basic Auth / gzip / tenant wiring.

The pipeline calls `Write` for every scored event that reaches the
sink stage. Unlike MQTT — where every `Write` becomes one `Publish` —
the Loki sink buffers events in memory and flushes them as a single
batched stream when **either** the batch-size threshold is reached
**or** the flush-interval timer fires, whichever comes first. A final
flush is performed in `Close()` so buffered events are not lost on
shutdown.

The Loki HTTP API is documented at
<https://grafana.com/docs/loki/latest/reference/loki-http-api/>.

## Plugin identity

| Field | Value |
|---|---|
| `PluginID` | `"loki"` |
| `PluginVersion` | `0.1.0` |
| `Role` | `plugin.RoleSink` |
| `Input` | `plugin.TypeScoredEvent` |
| `Output` | `plugin.TypeNone` |
| `Tags` | `["loki", "sink", "egress", "observability", "logs"]` |

The input is `TypeScoredEvent` (same as `pkg/sink/file` and
`pkg/sink/mqtt`) — the engine feeds scored events to the sink stage.
The output is `TypeNone`: the sink is terminal.

## Package layout

```
pkg/sink/loki/
├── config.go                  # parseConfig — validates URL/labels, applies defaults
├── register.go                # init() registration and factory
├── sink.go                    # Sink struct, NewSink, Write, Close, Manifest, Stats
├── sink_test.go               # unit tests (httptest-backed lokiMock, no real Loki)
├── sink_integration_test.go   # integration tests, gated by -tags integration
└── README.md                  # this file
```

`config.go` is a pure data shape — it parses and validates
`pkgsink.SinkConfig` into `parsedConfig` and is independent of
networking. `sink.go` owns the `*http.Client`, the batch buffer, the
flush goroutine, the TLS / Basic Auth / gzip wiring, and the public API.
`register.go` is the `init()`-based self-registration. Tests split into
`httptest`-backed unit tests and `-tags integration` tests against a
real Loki (Docker / testcontainers), mirroring the mqtt convention from
flow 008.

## Configuration

The sink reads its configuration from the `Loki*` fields on
`pkgsink.SinkConfig`. All field names below are the Go struct names
(`LokiURL`, `LokiLabels`, …); in the YAML pipeline the matching
snake_case keys are used (`loki_url`, `loki_labels`, …).

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `LokiURL` | string | **yes** | — | Base URL of the Loki push endpoint, e.g. `"https://loki.example.com:3100"`. Must start with `http://` or `https://`. |
| `LokiLabels` | `map[string]string` | **yes** | — | Static set of stream labels sent with every push. Must be non-empty — Loki's `/loki/api/v1/push` rejects streams with zero labels at the API level. |
| `LokiBatchSize` | int | no | `100` | Max log lines per push request. `0` → default `100`. Negative → error at `parseConfig`. |
| `LokiFlushInterval` | string (duration) | no | `5s` | Max time between flushes. Parsed via `time.ParseDuration` (e.g. `"5s"`, `"250ms"`). Empty → default `5s`. |
| `LokiTenantID` | string | no | — | Optional value for the `X-Scope-OrgID` header (multi-tenant Loki deployments). |
| `LokiUsername` | string | no | — | HTTP Basic Auth username. Grafana Cloud convention: instance ID. **Must be set together with `LokiPassword`.** |
| `LokiPassword` | string | no | — | HTTP Basic Auth password. Grafana Cloud convention: API key. **Must be set together with `LokiUsername`.** |
| `LokiGzip` | bool | no | `false` | When `true`, the request body is gzipped and `Content-Encoding: gzip` is set. |
| `LokiTLSCert` | string | no | — | Path to client TLS certificate (PEM) for mTLS. **Must be set together with `LokiTLSKey`.** |
| `LokiTLSKey` | string | no | — | Path to client TLS private key (PEM) for mTLS. **Must be set together with `LokiTLSCert`.** |
| `LokiCACert` | string | no | — | Path to CA certificate (PEM) used to verify Loki's certificate. Independent of `LokiTLSCert` / `LokiTLSKey` — an operator can pin a private CA without enabling client-cert auth, and vice versa. |

Validation, enforced in `parseConfig`:

- `LokiURL != ""` and must start with `http://` or `https://`. Any other
  scheme (including the plain `tcp://` from MQTT-shaped reflexes) is
  rejected.
- `len(LokiLabels) > 0` — non-empty map.
- `LokiBatchSize >= 0`. `0` falls back to the default `100`; negative
  is a hard error.
- `LokiFlushInterval`, if non-empty, must parse as a `time.Duration`.
- **Coupled fields — both or neither:** `LokiUsername` / `LokiPassword`,
  `LokiTLSCert` / `LokiTLSKey`. Setting only one of a pair is a
  configuration error (a half-configured credential is always a typo,
  never the operator's intent) and is rejected at `parseConfig` time.
- `LokiCACert` is **independent** of the client-cert pair — pinning a
  private CA does not require enabling mTLS.
- `formatter != nil` — enforced in `NewSink`. The sink has no built-in
  default format; product code injects a concrete `format.Formatter`
  (fail2ban line, JSON envelope, sentinel-threat NDJSON, …) at
  pipeline assembly time.

## Behaviour

- **Startup.** `NewSink(cfg, formatter)` runs `parseConfig`, then
  `buildHTTPClient(parsed)`. Construction **never blocks on a network
  round-trip** — unlike the MQTT sink, the first HTTP request happens
  on the first flush, not at `NewSink` time. A misconfigured TLS
  material (unreadable cert/key, malformed CA PEM) **is** a
  construction error and surfaces immediately from
  `buildHTTPClient`; an unreachable Loki instance only surfaces once
  events start flowing. After construction, a background goroutine
  `flushLoop` is started, which fires every `cfg.flushInterval` and
  drives time-triggered flushes.
- **Batching model.** `Write(ctx, event)` calls the injected Formatter
  to render the event into a byte payload, then appends a
  `{tsNano, line}` tuple to an in-memory buffer guarded by a single
  `sync.Mutex`. The buffer is drained (`s.buffer = nil`) and POSTed as
  a single stream when **either** trigger fires:
  - **Size trigger** — `len(buffer) >= cfg.batchSize` immediately
    after a `Write`; the very same `Write` call returns the result of
    that flush.
  - **Time trigger** — `flushLoop`'s ticker fires on
    `cfg.flushInterval`; the flush is best-effort and its return value
    is discarded by the loop (the pipeline does not see timer-driven
    errors).

  An empty buffer is a no-op (no wasted HTTP request from the timer
  firing on an idle sink). On success, `eventsWritten` is incremented
  by the number of flushed lines; on any failure, `errors` is
  incremented by 1 and `dropped` is incremented by the same line
  count. **This sink does not retry or requeue** — a failed batch is
  lost (out of scope; see DECISIONS.md for flow 009).

- **Timestamp encoding — CRITICAL.** Loki returns `400 Bad Request` if
  the timestamp in a `values` tuple is a JSON number; it MUST be a
  JSON string. The sink encodes the timestamp as
  `strconv.FormatInt(event.Envelope.Timestamp.UnixNano(), 10)` and
  `json.Marshal` produces a quoted string. There is no codepath in
  this sink that emits an unquoted timestamp. The unit test
  `TestWrite_TimestampAsString` asserts the leading byte of the raw
  token is `"`, not a digit.

- **Push API request format.** Each batch is POSTed to
  `{cfg.url}/loki/api/v1/push` with the following body shape:

  ```json
  {
    "streams": [
      {
        "stream": { "job": "arxsentinel", "level": "info" },
        "values": [
          ["1717777777000000000", "<formatter-output-line-1>"],
          ["1717777777000000001", "<formatter-output-line-2>"]
        ]
      }
    ]
  }
  ```

  Each `values` tuple is `[timestamp_string, log_line]`. The
  `Content-Type` is always `application/json`. When `LokiGzip` is
  true, the body is gzipped and `Content-Encoding: gzip` is set; the
  HTTP server transparently decompresses it.

- **Headers.**
  - `Content-Type: application/json` (always).
  - `Content-Encoding: gzip` (only when `LokiGzip` is true).
  - `X-Scope-OrgID: <tenantID>` (only when `LokiTenantID` is set).
  - `Authorization: Basic <base64(user:pass)>` (only when both
    `LokiUsername` and `LokiPassword` are set, via
    `http.Request.SetBasicAuth`).

- **Response handling.** Any non-2xx status code is treated as an
  error. The body is consumed and closed via `defer resp.Body.Close()`,
  but the contents are not parsed — the error returned to the pipeline
  is the status code.

- **Close.** Stops the flush-loop goroutine (via `close(stopCh)` +
  `wg.Wait()`), then performs a final `flush(context.Background())` of
  any buffered lines, then returns. Idempotent — `closeOnce` ensures
  the final flush runs at most once; repeated `Close()` calls are
  no-ops.

- **Concurrent writes.** A single `sync.Mutex` (the same one used by
  `Write` and `flush`) protects buffer access. The flush goroutine
  and the pipeline's `Write` calls are serialized through this mutex;
  a `flush` triggered by `Write` from the pipeline goroutine and a
  `flush` triggered by the timer can never interleave on the buffer
  itself. The `*http.Client` is safe for concurrent use per Go's
  stdlib documentation.

## TLS status

> **Unlike `pkg/sink/mqtt` — where TD-08 leaves the TLS wiring undone
> and the `ssl://` / `tls://` / `mqtts://` schemes are explicitly
> rejected by `parseConfig` — the Loki sink has real, working TLS
> support out of the box.** This is not a "TLS knobs exposed, wiring
> pending" story. Read on for what is actually implemented.

The Loki sink builds a `*http.Client` in `buildHTTPClient(parsed)`
exactly once at `NewSink` time:

- **No TLS material configured.** A plain
  `&http.Client{Timeout: 30 * time.Second}` is returned. Crucially,
  this is **not** a downgrade of HTTPS — the Go `http.Client` falls
  through to `http.DefaultTransport` when no `Transport` is supplied,
  and `http.DefaultTransport.TLSClientConfig` is non-nil. So an
  `https://loki.example.com:3100` URL still gets:
  - Automatic TLS handshake by `crypto/tls`.
  - Certificate validation against the system trust store.
  - Modern cipher suite negotiation (no `InsecureSkipVerify`).

  In other words, `https://` is fully supported with **zero**
  configuration: the system CA pool handles verification.

- **mTLS configured (`LokiTLSCert` + `LokiTLSKey`).**
  `tls.LoadX509KeyPair` reads the PEM cert + key and the resulting
  `tls.Certificate` is installed in
  `tlsConfig.Certificates`. The sink will then present the client
  certificate during the TLS handshake.

- **Custom CA configured (`LokiCACert`).** The PEM is read with
  `os.ReadFile`, fed through `x509.NewCertPool().AppendCertsFromPEM`
  (rejected if no valid cert is found), and installed in
  `tlsConfig.RootCAs`. This is the way to point the sink at a Loki
  instance behind a private CA — without enabling mTLS.

- **mTLS + custom CA.** Both pieces of material are merged into the
  same `*tls.Config` and installed on a custom
  `&http.Transport{TLSClientConfig: tlsConfig}`. Operators can pin a
  private CA and present a client cert in the same deployment.

What is **not** exposed (and is intentionally out of scope for this
sink):

- Minimum TLS version enforcement (the sink takes whatever `crypto/tls`
  negotiates by default).
- Custom verify-mode strictness knobs (e.g. require-and-verify
  hostname beyond what `tls.Config.ServerName` already does implicitly
  via the URL host).
- `InsecureSkipVerify` — deliberately not exposed; a sink that
  silently disables certificate validation is a footgun.

**Contrast with the MQTT sink (TD-08).** The reason TD-08 exists for
MQTT is that the embedded paho-Client has its own dialer that has to
be taught TLS by hand, and exposing TLS configuration ahead of
enforcement was a real footgun (silently downgrading an intended
encrypted connection to plaintext). For Loki, the Go stdlib's
`net/http` already speaks TLS out of the box, and `tls.Config`
construction is cheap enough to wire up here directly, with no
"config knob ahead of enforcement" trap.

## Formatter injection

The sink accepts a `format.Formatter` on `NewSink`. The same Formatter
contract is used by every other core sink (file, stdout, sentinel,
mqtt) — see `pkg/sink/format/format.go` for the boundary.

Product code supplies a concrete Formatter at pipeline assembly time.
For example, to ship JSON envelopes to Loki:

```go
import "github.com/mr-addams/arx-core/pkg/sink/loki"
import "github.com/mr-addams/arx-core/pkg/sink/format"  // for the interface

formatter := jsonFormatter{} // product-side implementation
sink, err := loki.NewSink(pkgsink.SinkConfig{
    Type:          "loki",
    LokiURL:       "https://loki.internal:3100",
    LokiLabels:    map[string]string{"job": "arxsentinel", "level": "info"},
    LokiBatchSize: 200,
    LokiGzip:      true,
    Formatter:     formatter,
})
```

The sink never inspects `event.Payload` — the Formatter owns the
type-assertion on its side (Gate B / Flow 083 / RESOLVED-D). The core
sink stays free of product knowledge.

## Registration

```go
func init() {
    pkgsink.Register("loki", factory)
    pkgsink.RegisterManifest("loki", manifest)
}
// factory: NewSink(cfg, cfg.Formatter)
```

The `init()` function registers both the factory and the manifest with
the central sink registry (`pkg/sink`). **No build-tag** is used: the
sink is a plain HTTP client (stdlib `net/http`), so it is always
compiled in — same as `pkg/sink/mqtt` (Decision 5 there gates only the
embedded-broker source side, not the client-egress sink side).

Unlike the MQTT sink, factory construction is purely local: it does
not perform a network round-trip. A misconfigured or unreachable Loki
instance therefore only surfaces once events start flowing (on the
first flush), not at pipeline assembly.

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

`ctx` is propagated to `http.NewRequestWithContext` so a shutdown
signal cancels an in-flight flush. The buffer is **not** rolled back
on cancellation: a flush that was started by `Write` and then
interrupted by `ctx` will report an error to the pipeline, the
buffered lines will already have been drained (under the buffer
mutex), and they will be counted as `Dropped` + `Errors` per the
Behaviour contract.

## Configuration example

Minimal YAML — required fields only:

```yaml
sinks:
  - plugin: loki
    loki_url: https://loki.internal:3100
    loki_labels:
      job: arxsentinel
      level: info
```

Full example with batching, gzip, tenant ID and Basic Auth:

```yaml
sinks:
  - plugin: loki
    loki_url: https://loki.internal:3100
    loki_labels:
      job: arxsentinel
      level: info
    loki_batch_size: 200
    loki_flush_interval: 2s
    loki_gzip: true
    loki_tenant_id: tenant-abc-123
    loki_username: instance-42
    loki_password: api-key-secret
```

mTLS example (operator presents a client certificate to a Loki
instance behind a private CA):

```yaml
sinks:
  - plugin: loki
    loki_url: https://loki.internal:3100
    loki_labels:
      job: arxsentinel
    loki_tls_cert: /etc/arx/tls/client.crt
    loki_tls_key:  /etc/arx/tls/client.key
    loki_ca_cert:  /etc/arx/tls/ca.crt
```

## Future work

- **Retry / requeue on failed flush.** The current contract is "failed
  batch is lost" — `dropped` and `errors` are incremented, no replay.
  A future phase may introduce a bounded retry loop with exponential
  backoff, or a spill-to-disk queue for back-pressure.
- **Min-TLS-version and verify-mode knobs.** The sink takes whatever
  `crypto/tls` negotiates by default. Operators with strict
  compliance requirements may want to pin a minimum version
  (`MinVersion: tls.VersionTLS12`) — that belongs in a future config
  field, not the current release.
- **Structured metadata.** Loki's newer push API supports structured
  metadata per log line. The current sink sends `stream` labels and
  log lines only.

## Dependencies

- Standard library only — no third-party dependencies. This is a
  deliberate contrast with `pkg/sink/mqtt`, which requires
  `github.com/eclipse/paho.golang v0.23.0` for the MQTT client.
  Specifically the Loki sink uses:
  - `net/http` — HTTP client and request building.
  - `compress/gzip` — request body compression.
  - `crypto/tls`, `crypto/x509` — TLS / mTLS / custom CA wiring.
  - `encoding/json` — push API body encoding.
  - `context`, `sync`, `sync/atomic`, `time`, `bytes`, `strconv`,
    `os`, `fmt` — the usual suspects.
- `github.com/mr-addams/arx-core/pkg/plugin` — `Manifest`, `Event`,
  `SinkStats`, `RoleSink`, `TypeScoredEvent`, `TypeNone`.
- `github.com/mr-addams/arx-core/pkg/sink` — sink registry.
- `github.com/mr-addams/arx-core/pkg/sink/format` — `Formatter`
  interface.

## See also

- [Grafana Loki HTTP API reference](https://grafana.com/docs/loki/latest/reference/loki-http-api/)
  — the canonical spec for `POST /loki/api/v1/push` (body shape,
  headers, response codes, multi-tenant `X-Scope-OrgID`).
- [`pkg/sink/mqtt`](../../mqtt/) — the closest sibling: also an
  external network sink with a single long-lived connection. Reading
  the two READMEs side-by-side makes the contrast in buffering
  strategy (one-event-per-Publish vs. batched) and TLS posture
  (TD-08 paho-client not wired vs. real `*tls.Config` here) very
  explicit.
- [`docs/architecture.md`](../../../../docs/architecture.md) §9 — the
  end-to-end picture of source → `Chain` → sink, the place of this
  sink in the pipeline, and how the Formatter boundary keeps the
  core sink product-agnostic.
