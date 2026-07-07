# pkg/sink/datadog — Datadog Logs HTTP push sink (egress)

`Sink` publishes pipeline events to the Datadog Logs API v2 over
`POST {url}/api/v2/logs` using Go's stdlib `net/http` client.
Serialization is delegated to an injected Formatter
(`pkg/sink/format.Formatter`); the sink owns the HTTP client lifecycle,
the batching buffer, the flush loop, the statistics counters, and the
optional TLS / API-key / gzip wiring.

The pipeline calls `Write` for every scored event that reaches the
sink stage. Like the Loki and Splunk sinks — and unlike MQTT, where
every `Write` becomes one `Publish` — the Datadog sink buffers events
in memory and flushes them as a single batched request when **either**
the batch-size threshold is reached **or** the flush-interval timer
fires, whichever comes first. A final flush is performed in `Close()`
so buffered events are not lost on shutdown.

The Datadog Logs API v2 is documented at
<https://docs.datadoghq.com/api/latest/logs/>.

## Plugin identity

| Field | Value |
|---|---|
| `PluginID` | `"datadog"` |
| `PluginVersion` | `0.1.0` |
| `Role` | `plugin.RoleSink` |
| `Input` | `plugin.TypeScoredEvent` |
| `Output` | `plugin.TypeNone` |
| `Tags` | `["datadog", "sink", "egress", "observability", "logs"]` |

The input is `TypeScoredEvent` (same as `pkg/sink/file`,
`pkg/sink/loki`, `pkg/sink/splunk`, and `pkg/sink/mqtt`) — the
engine feeds scored events to the sink stage. The output is
`TypeNone`: the sink is terminal.

## Package layout

```
pkg/sink/datadog/
├── config.go                  # parseConfig — validates URL + API key, applies defaults
├── register.go                # init() registration and factory
├── sink.go                    # Sink struct, NewSink, Write, Close, Manifest, Stats
├── sink_test.go               # unit tests (httptest-backed mock Logs API, no real Datadog)
├── sink_integration_test.go   # integration tests, gated by -tags integration
└── README.md                  # this file
```

`config.go` is a pure data shape — it parses and validates
`pkgsink.SinkConfig` into `parsedConfig` and is independent of
networking. `sink.go` owns the `*http.Client`, the batch buffer, the
flush goroutine, the API-key / gzip / TLS wiring, and the public API.
`register.go` is the `init()`-based self-registration. Tests split
into `httptest`-backed unit tests and `-tags integration` tests
against a real Datadog Logs endpoint (or a local mock), mirroring the
Loki / Splunk convention.

## Configuration

The sink reads its configuration from the `Datadog*` fields on
`pkgsink.SinkConfig`. All field names below are the Go struct names
(`DatadogURL`, `DatadogAPIKey`, …); in the YAML pipeline the matching
snake_case keys are used (`datadog_url`, `datadog_api_key`, …).

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `DatadogURL` | string | **yes** | — | Base URL of the Datadog Logs API intake (regional — see *Regional URL table* below). Must start with `http://` or `https://`. The full path `/api/v2/logs` is appended at request time. |
| `DatadogAPIKey` | string | **yes** | — | Datadog API key, sent as the custom `DD-API-KEY` header. Without it Datadog rejects every request with `403 Forbidden`. |
| `DatadogSource` | string | no | — | Optional static `ddsource` value stamped on every log object. Empty → field omitted. |
| `DatadogTags` | string | no | — | Optional static `ddtags` value (Datadog's own comma-separated tag syntax, e.g. `"env:prod,team:sre"`). Empty → field omitted. |
| `DatadogHostname` | string | no | — | Optional static `hostname` value stamped on every log object. Empty → field omitted. |
| `DatadogService` | string | no | — | Optional static `service` value stamped on every log object. Empty → field omitted. |
| `DatadogBatchSize` | int | no | `100` | Max log objects per push request. `0` → default `100`. Negative → error at `parseConfig`. **> 1000 → error at `parseConfig` (see *Regional URL table* and the explicit bullet below).** |
| `DatadogFlushInterval` | string (duration) | no | `5s` | Max time between flushes. Parsed via `time.ParseDuration` (e.g. `"5s"`, `"250ms"`). Empty → default `5s`. |
| `DatadogGzip` | bool | no | `false` | When `true`, the request body is gzipped and `Content-Encoding: gzip` is set. |
| `DatadogTLSCert` | string | no | — | Path to client TLS certificate (PEM) for mTLS. **Must be set together with `DatadogTLSKey`.** |
| `DatadogTLSKey` | string | no | — | Path to client TLS private key (PEM) for mTLS. **Must be set together with `DatadogTLSCert`.** |
| `DatadogCACert` | string | no | — | Path to CA certificate (PEM) used to verify Datadog's certificate. Independent of `DatadogTLSCert` / `DatadogTLSKey` — an operator can pin a private CA without enabling client-cert auth, and vice versa. |

Validation, enforced in `parseConfig`:

- `DatadogURL != ""` and must start with `http://` or `https://`. Any
  other scheme is rejected.
- `DatadogAPIKey != ""` — the API key is mandatory. Without it the
  `DD-API-KEY` header cannot be populated and Datadog rejects every
  request with `403`. **This replaces Loki's "non-empty labels map"
  and Splunk's HEC-token requirements** — Datadog's auth scheme is a
  custom header (`DD-API-KEY`), not a Basic-auth credential pair and
  not the HEC `Authorization: Splunk <token>` header. A future reader
  porting code between these three sinks must not generalize.
- `DatadogBatchSize >= 0`. `0` falls back to the default `100`;
  negative is a hard error.
- `DatadogBatchSize > 1000` is a hard error at `parseConfig` time
  (Decision 10). The exact error message from `config.go` is:
  `datadog sink: datadog_batch_size %d exceeds Datadog limit of 1000
  logs per request; configure <= 1000`. The sink deliberately rejects
  the configuration rather than silently splitting the batch across
  multiple POSTs (the latter would require partial-failure handling
  for a "failed batch is lost" semantic that all three sinks already
  declare).
- `DatadogFlushInterval`, if non-empty, must parse as a `time.Duration`.
- **Coupled fields — both or neither:** `DatadogTLSCert` /
  `DatadogTLSKey`. Setting only one of the pair is a configuration
  error (a half-configured client cert is always a typo, never the
  operator's intent) and is rejected at `parseConfig` time.
- `DatadogCACert` is **independent** of the client-cert pair — pinning
  a private CA does not require enabling mTLS. Note that, unlike
  Splunk, **Datadog's public endpoints use publicly-trusted certs**
  (see *TLS status* below), so `datadog_ca_cert` is rarely needed in
  practice.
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
  `buildHTTPClient`; an unreachable Datadog endpoint only surfaces
  once events start flowing. After construction, a background
  goroutine `flushLoop` is started, which fires every
  `cfg.flushInterval` and drives time-triggered flushes.

- **Batching model.** `Write(ctx, event)` calls the injected Formatter
  to render the event into a byte payload, then appends a
  `{tsMillis, line}` tuple to an in-memory buffer guarded by a single
  `sync.Mutex`. The buffer is drained (`s.buffer = nil`) and POSTed as
  a single batched request when **either** trigger fires:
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
  lost (out of scope; see DECISIONS.md for flow 010).

- **Timestamp encoding — CRITICAL (third variant in the fleet).** The
  Datadog sink's per-event `timestamp` field is **OPTIONAL** and, when
  present, is a **JSON number representing the event timestamp as
  unix milliseconds** (e.g. `"timestamp":1717777777000`). Encoding
  source: `event.Envelope.Timestamp.UnixMilli()`. The field is
  **OMITTED** from the log object when the source event's
  `Envelope.Timestamp` is the zero value — sending `0` would place the
  log at the Unix epoch (1970-01-01) and is therefore a deliberate
  omission. When omitted, Datadog falls back to its own ingestion
  time (the time the Logs API receives the push), so the log is
  stamped with a real, current time rather than mis-stamped at the
  epoch.

  This is **distinct from both `pkg/sink/loki` and `pkg/sink/splunk`**
  (Decision 8):
  - **Loki** (Decision 2 there) — `timestamp` is a **mandatory
    JSON string** of nanoseconds since the epoch. Loki rejects `400
    Bad Request` on a JSON number; the field cannot be omitted.
  - **Splunk** — `time` is a **mandatory JSON number** of fractional
    seconds (3-decimal precision). Splunk HEC rejects events with a
    quoted-string `time`; the field cannot be omitted.
  - **Datadog** (this sink) — `timestamp` is **OPTIONAL**, a JSON
    number in milliseconds. It can be omitted (Datadog falls back to
    ingestion time) and the precision is **milliseconds, not
    fractional seconds**.

  Datadog's timestamp is **neither** a mandatory string (Loki) **nor**
  a mandatory number (Splunk) — it's optional, and omitting it lets
  Datadog fall back to its own ingestion time rather than
  mis-stamping the log at the Unix epoch. A future reader porting
  code between any of the three sinks must invert the convention
  explicitly.

- **JSON-array framing — the third variant in the fleet.** Each batch
  is POSTed as a **top-level JSON array of log objects** —
  `[{...}, {...}, ...]` — with no wrapping envelope object and no
  concatenation of un-wrapped objects. The body **starts with `[` and
  ends with `]`**, and `len(arr) == N` where N is the number of
  flushed lines.

  This is **explicitly different from both `pkg/sink/loki` and
  `pkg/sink/splunk`**:
  - **Loki** — wraps everything in a top-level
    `{"streams":[{"stream":{...},"values":[[ts,line], ...]}]}` envelope
    object. The outermost JSON value is an object, not an array.
  - **Splunk** — emits **N concatenated JSON event objects
    back-to-back** with no wrapping array, no commas, no newlines
    between them. The body is a bare concatenation, not a valid JSON
    document on its own.
  - **Datadog** (this sink) — emits a **single valid JSON array** of
    log objects, which is a valid JSON document on its own and can be
    `json.Unmarshal`'d directly.

  Per-element, the array entry is:

  ```json
  {
    "message":   "<formatter-output-line>",
    "ddsource":  "<cfg.source, omitted when empty>",
    "ddtags":    "<cfg.tags, omitted when empty>",
    "hostname":  "<cfg.hostname, omitted when empty>",
    "service":   "<cfg.service, omitted when empty>",
    "timestamp": 1717777777000
  }
  ```

  with `timestamp` omitted when the source event's
  `Envelope.Timestamp` is zero. The `Content-Type` is always
  `application/json`. When `DatadogGzip` is true, the body is gzipped
  and `Content-Encoding: gzip` is set; the Logs API transparently
  decompresses it.

- **Headers.**
  - `Content-Type: application/json` (always).
  - `Content-Encoding: gzip` (only when `DatadogGzip` is true).
  - `DD-API-KEY: <api_key>` (always — **a CUSTOM header, NOT
    `Authorization`**). This is Datadog's own auth scheme, distinct
    from both Loki's `Authorization: Basic` (HTTP Basic Auth) and
    Splunk's `Authorization: Splunk <token>` (HEC token scheme). A
    future reader porting code between these three sinks must
    not generalize across them.

- **Response handling.** Any non-2xx status code is treated as an
  error. The body is consumed and closed via
  `defer resp.Body.Close()`, but the contents are not parsed — the
  error returned to the pipeline is the status code. The most
  operationally important failure mode is `403 Forbidden`, which
  Datadog returns when the configured key is invalid **OR when the
  wrong key type is supplied where a Datadog API key is required**.
  Specifically, supplying a Datadog **Application Key** (intended
  for the broader Datadog API) where a Datadog **API Key** is
  required for the Logs intake is a documented footgun: the request
  returns `403`, the body is not parsed, and the operator sees only
  `unexpected status 403`. There is no in-band signal that the
  problem is "wrong key type" — the operator must recognise the
  pattern from the configured key string itself.

- **Close.** Stops the flush-loop goroutine (via `close(stopCh)` +
  `wg.Wait()`), then performs a final `flush(context.Background())`
  of any buffered lines, then returns. Idempotent — `closeOnce`
  ensures the final flush runs at most once; repeated `Close()` calls
  are no-ops.

- **Concurrent writes.** A single `sync.Mutex` (the same one used by
  `Write` and `flush`) protects buffer access. The flush goroutine
  and the pipeline's `Write` calls are serialized through this
  mutex; a `flush` triggered by `Write` from the pipeline goroutine
  and a `flush` triggered by the timer can never interleave on the
  buffer itself. The `*http.Client` is safe for concurrent use per
  Go's stdlib documentation.

## TLS status

> **Unlike `pkg/sink/mqtt` — where TD-08 leaves the TLS wiring undone
> and the `ssl://` / `tls://` / `mqtts://` schemes are explicitly
> rejected by `parseConfig` — the Datadog sink has real, working TLS
> support out of the box.** This is not a "TLS knobs exposed, wiring
> pending" story. Read on for what is actually implemented.

The Datadog sink builds a `*http.Client` in `buildHTTPClient(parsed)`
exactly once at `NewSink` time:

- **No TLS material configured.** A plain
  `&http.Client{Timeout: 30 * time.Second}` is returned. Crucially,
  this is **not** a downgrade of HTTPS — the Go `http.Client` falls
  through to `http.DefaultTransport` when no `Transport` is supplied,
  and `http.DefaultTransport.TLSClientConfig` is non-nil. So an
  `https://http-intake.logs.datadoghq.com` URL still gets:
  - Automatic TLS handshake by `crypto/tls`.
  - Certificate validation against the system trust store.
  - Modern cipher suite negotiation (no `InsecureSkipVerify`).

  In other words, `https://` is fully supported with **zero**
  configuration: the system CA pool handles verification.

- **mTLS configured (`DatadogTLSCert` + `DatadogTLSKey`).**
  `tls.LoadX509KeyPair` reads the PEM cert + key and the resulting
  `tls.Certificate` is installed in
  `tlsConfig.Certificates`. The sink will then present the client
  certificate during the TLS handshake.

- **Custom CA configured (`DatadogCACert`).** The PEM is read with
  `os.ReadFile`, fed through `x509.NewCertPool().AppendCertsFromPEM`
  (rejected if no valid cert is found), and installed in
  `tlsConfig.RootCAs`.

  **The common case for Datadog is the OPPOSITE of Splunk here.**
  Datadog's public regional intake endpoints
  (`http-intake.logs.datadoghq.com`, `…datadoghq.eu`, `…ap1.`,
  `…ap2.`, `…uk1.`, `…us3.`, `…us5.`, `…us2.ddog-gov.com`) all
  serve **publicly-trusted certificates** issued by a public CA
  (the same operators who issue certs for the rest of the
  `*.datadoghq.com` / `*.ddog-gov.com` estate). A standard system
  trust store validates them out of the box, so
  `datadog_ca_cert` is **rarely needed in practice** for the
  documented public endpoints. The field exists mainly for
  operators deploying behind a **corporate TLS-inspecting proxy**
  whose intercepted certificate chain is signed by an internal
  CA — in that scenario, the operator installs the proxy's CA
  via `datadog_ca_cert` so the sink trusts the re-signed
  certificate Datadog's intake presents.

  This is the explicit contrast with `pkg/sink/splunk`, where
  `splunk_ca_cert` is the **primary real-world need** because
  Splunk's default install uses a self-signed certificate and HEC
  is frequently deployed behind a self-signed-cert reverse proxy.
  For Datadog's documented public endpoints, that scenario does
  not arise.

- **mTLS + custom CA.** Both pieces of material are merged into the
  same `*tls.Config` and installed on a custom
  `&http.Transport{TLSClientConfig: tlsConfig}`. Operators can pin a
  private CA and present a client cert in the same deployment.

What is **not** exposed (and is intentionally out of scope for this
sink):

- Minimum TLS version enforcement (the sink takes whatever
  `crypto/tls` negotiates by default).
- Custom verify-mode strictness knobs (e.g. require-and-verify
  hostname beyond what `tls.Config.ServerName` already does
  implicitly via the URL host).
- `InsecureSkipVerify` — deliberately not exposed; a sink that
  silently disables certificate validation is a footgun.

**Contrast with the MQTT sink (TD-08).** The reason TD-08 exists for
MQTT is that the embedded paho-client has its own dialer that has to
be taught TLS by hand, and exposing TLS configuration ahead of
enforcement was a real footgun (silently downgrading an intended
encrypted connection to plaintext). For Datadog, the Go stdlib's
`net/http` already speaks TLS out of the box, and `tls.Config`
construction is cheap enough to wire up here directly, with no
"config knob ahead of enforcement" trap.

## Formatter injection

The sink accepts a `format.Formatter` on `NewSink`. The same
Formatter contract is used by every other core sink (file, stdout,
sentinel, mqtt, loki, splunk) — see `pkg/sink/format/format.go` for
the boundary.

Product code supplies a concrete Formatter at pipeline assembly time.
For example, to ship JSON envelopes to the Datadog Logs intake:

```go
import "github.com/mr-addams/arx-core/pkg/sink/datadog"
import "github.com/mr-addams/arx-core/pkg/sink/format"  // for the interface

formatter := jsonFormatter{} // product-side implementation
sink, err := datadog.NewSink(pkgsink.SinkConfig{
    Type:             "datadog",
    DatadogURL:       "https://http-intake.logs.datadoghq.com",
    DatadogAPIKey:    "<your-datadog-api-key>",
    DatadogSource:    "arxsentinel",
    DatadogService:   "arx-core",
    DatadogBatchSize: 200,
    DatadogGzip:      true,
    Formatter:        formatter,
})
```

The sink never inspects `event.Payload` — the Formatter owns the
type-assertion on its side (Gate B / Flow 083 / RESOLVED-D). The
core sink stays free of product knowledge.

## Registration

```go
func init() {
    pkgsink.Register("datadog", factory)
    pkgsink.RegisterManifest("datadog", manifest)
}
// factory: NewSink(cfg, cfg.Formatter)
// manifest: (&Sink{}).Manifest()
```

The `init()` function registers both the factory and the manifest
with the central sink registry (`pkg/sink`). **No build-tag** is
used: the sink is a plain HTTP client (stdlib `net/http`), so it is
always compiled in — same as `pkg/sink/loki` and `pkg/sink/splunk`
(Decision 5 in `pkg/sink/mqtt` gates only the embedded-broker
source side, not the client-egress sink side).

Unlike the MQTT sink, factory construction is purely local: it does
not perform a network round-trip. A misconfigured or unreachable
Datadog Logs endpoint therefore only surfaces once events start
flowing (on the first flush), not at pipeline assembly.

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

Minimal YAML — required fields only, US region:

```yaml
sinks:
  - plugin: datadog
    datadog_url: https://http-intake.logs.datadoghq.com
    datadog_api_key: <your-datadog-api-key>
```

Full example with batching, gzip, and all optional static scalars:

```yaml
sinks:
  - plugin: datadog
    datadog_url: https://http-intake.logs.datadoghq.com
    datadog_api_key: <your-datadog-api-key>
    datadog_source: arxsentinel:json
    datadog_tags: env:prod,team:sre
    datadog_hostname: arx-prod-01
    datadog_service: arx-core
    datadog_batch_size: 200
    datadog_flush_interval: 2s
    datadog_gzip: true
```

mTLS example (rare case — corporate TLS-inspecting proxy in front
of the Datadog intake that intercepts and re-signs the TLS
connection with an internal CA):

```yaml
sinks:
  - plugin: datadog
    datadog_url: https://http-intake.logs.datadoghq.com
    datadog_api_key: <your-datadog-api-key>
    datadog_tls_cert: /etc/arx/tls/client.crt
    datadog_tls_key:  /etc/arx/tls/client.key
    datadog_ca_cert:  /etc/arx/tls/corp-proxy-ca.crt
```

Note: in the common case (Datadog's public regional intake endpoints
serving publicly-trusted certs), `datadog_ca_cert` is **not**
required — see *TLS status* above. The mTLS example is a rare
configuration, not the default.

## Regional URL table

> **⚠️ Footgun (Decision 13): picking the wrong region for your
> account silently accepts the push with a `2xx` response, but the
> logs are not queryable from your actual account region.** Datadog
> does not return an error on a cross-region push — your push
> succeeds, the response is happy, and your logs are simply not
> visible from the region your API key belongs to. This is a
> real, documented operational footgun, not a hypothetical. If the
> exact "silently-accepts" behaviour cannot be confirmed against
> current Datadog documentation, treat the warning conservatively:
> a wrong region may accept your logs without error, and you will
> not be able to query them from your account region. Either way,
> the warning is real and the regional table below is the
> authoritative reference for which URL belongs to which Datadog
> site.

| Region | Site | Intake URL |
|---|---|---|
| US | `datadoghq.com` | `https://http-intake.logs.datadoghq.com` |
| EU | `datadoghq.eu` | `https://http-intake.logs.datadoghq.eu` |
| AP1 | `ap1.datadoghq.com` | `https://http-intake.logs.ap1.datadoghq.com` |
| AP2 | `ap2.datadoghq.com` | `https://http-intake.logs.ap2.datadoghq.com` |
| UK1 | `uk1.datadoghq.com` | `https://http-intake.logs.uk1.datadoghq.com` |
| US2 (Gov) | `us2.ddog-gov.com` | `https://http-intake.logs.us2.ddog-gov.com` |
| US3 | `us3.datadoghq.com` | `https://http-intake.logs.us3.datadoghq.com` |
| US5 | `us5.datadoghq.com` | `https://http-intake.logs.us5.datadoghq.com` |

All eight URLs were enumerated during the flow-010 research and
cross-checked against Datadog's own regional documentation pages.
The sink itself does not validate "URL matches API key region" —
that check is not possible from the client side (Datadog does not
expose a key→region lookup), and the operator is responsible for
matching `datadog_url` to the region of the Datadog account that
issued the API key.

## Future work

- **Retry / requeue on failed flush.** The current contract is
  "failed batch is lost" — `dropped` and `errors` are incremented,
  no replay. A future phase may introduce a bounded retry loop with
  exponential backoff, or a spill-to-disk queue for back-pressure.
- **Min-TLS-version and verify-mode knobs.** The sink takes whatever
  `crypto/tls` negotiates by default. Operators with strict
  compliance requirements may want to pin a minimum version
  (`MinVersion: tls.VersionTLS12`) — that belongs in a future config
  field, not the current release.
- **Datadog Logs API v1 is explicitly out of scope for this sink**
  (Decision 8). The current sink targets the v2 endpoint
  (`POST /api/v2/logs`) only. v1 is deprecated by Datadog and adds
  no useful surface over v2 — a future addition is not anticipated.

## Dependencies

- Standard library only — no third-party dependencies. This is a
  deliberate contrast with `pkg/sink/mqtt`, which requires
  `github.com/eclipse/paho.golang v0.23.0` for the MQTT client.
  Specifically the Datadog sink uses:
  - `net/http` — HTTP client and request building.
  - `compress/gzip` — request body compression.
  - `crypto/tls`, `crypto/x509` — TLS / mTLS / custom CA wiring.
  - `encoding/json` — JSON-array body encoding.
  - `context`, `sync`, `sync/atomic`, `time`, `bytes`, `strconv`,
    `os`, `fmt` — the usual suspects.
- `github.com/mr-addams/arx-core/pkg/plugin` — `Manifest`, `Event`,
  `SinkStats`, `RoleSink`, `TypeScoredEvent`, `TypeNone`.
- `github.com/mr-addams/arx-core/pkg/sink` — sink registry.
- `github.com/mr-addams/arx-core/pkg/sink/format` — `Formatter`
  interface.

## See also

- [Datadog Logs API reference](https://docs.datadoghq.com/api/latest/logs/)
  — the canonical spec for `POST /api/v2/logs` (body shape, the
  `DD-API-KEY` custom header, response codes, the optional
  millisecond `timestamp` field, the `ddsource` / `ddtags` /
  `hostname` / `service` static scalars).
- [`pkg/sink/splunk`](../../splunk/) — sibling sink. Reading the
  two READMEs side-by-side makes the contrast in wire framing
  (Splunk's concatenated JSON objects vs. this sink's top-level
  JSON array) and timestamp encoding (Splunk's mandatory JSON
  number in fractional seconds vs. this sink's optional JSON
  number in milliseconds) explicit.
- [`pkg/sink/loki`](../../loki/) — sibling sink. Reading the two
  READMEs side-by-side makes the contrast in wire framing
  (Loki's `{"streams":[...]}` envelope vs. this sink's top-level
  JSON array) and timestamp encoding (Loki's mandatory JSON
  string in nanoseconds vs. this sink's optional JSON number in
  milliseconds) explicit. **This sink completes the fleet's
  "three distinct framings" trio** — Loki (envelope), Splunk
  (concatenated unwrapped objects), Datadog (top-level JSON
  array) — together with the matching "three distinct timestamp
  encodings" trio — Loki (mandatory string), Splunk (mandatory
  number), Datadog (optional number). A future reader porting
  code across any two of the three sinks should read all three
  READMEs together for the fullest contrast.
- [`docs/architecture.md`](../../../../docs/architecture.md) §9 —
  the end-to-end picture of source → `Chain` → sink, the place of
  this sink in the pipeline, and how the Formatter boundary keeps
  the core sink product-agnostic.
