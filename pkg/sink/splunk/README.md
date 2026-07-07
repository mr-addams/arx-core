# pkg/sink/splunk — Splunk HEC HTTP push sink (egress)

`Sink` publishes pipeline events to a Splunk HTTP Event Collector (HEC)
instance over `POST {url}/services/collector/event` using Go's stdlib
`net/http` client. Serialization is delegated to an injected Formatter
(`pkg/sink/format.Formatter`); the sink owns the HTTP client lifecycle,
the batching buffer, the flush loop, the statistics counters, and the
optional TLS / HEC-token / gzip wiring.

The pipeline calls `Write` for every scored event that reaches the sink
stage. Like the Loki sink — and unlike MQTT, where every `Write`
becomes one `Publish` — the Splunk sink buffers events in memory and
flushes them as a single batched event-stream when **either** the
batch-size threshold is reached **or** the flush-interval timer fires,
whichever comes first. A final flush is performed in `Close()` so
buffered events are not lost on shutdown.

Splunk HEC is documented at
<https://help.splunk.com/en/splunk-enterprise/get-data-in/http-event-collector>
and
<https://help.splunk.com/en/splunk-enterprise/get-data-in/http-event-collector/format-events-for-http-event-collector>.

## Plugin identity

| Field | Value |
|---|---|
| `PluginID` | `"splunk"` |
| `PluginVersion` | `0.1.0` |
| `Role` | `plugin.RoleSink` |
| `Input` | `plugin.TypeScoredEvent` |
| `Output` | `plugin.TypeNone` |
| `Tags` | `["splunk", "sink", "egress", "observability", "logs"]` |

The input is `TypeScoredEvent` (same as `pkg/sink/file`,
`pkg/sink/loki`, and `pkg/sink/mqtt`) — the engine feeds scored events
to the sink stage. The output is `TypeNone`: the sink is terminal.

## Package layout

```
pkg/sink/splunk/
├── config.go                  # parseConfig — validates URL + HEC token, applies defaults
├── register.go                # init() registration and factory
├── sink.go                    # Sink struct, NewSink, Write, Close, Manifest, Stats
├── sink_test.go               # unit tests (httptest-backed mock HEC, no real Splunk)
├── sink_integration_test.go   # integration tests, gated by -tags integration
└── README.md                  # this file
```

`config.go` is a pure data shape — it parses and validates
`pkgsink.SinkConfig` into `parsedConfig` and is independent of
networking. `sink.go` owns the `*http.Client`, the batch buffer, the
flush goroutine, the HEC-token / gzip / TLS wiring, and the public
API. `register.go` is the `init()`-based self-registration. Tests split
into `httptest`-backed unit tests and `-tags integration` tests against
a real HEC endpoint (Docker / testcontainers), mirroring the loki
convention from flow 009.

## Configuration

The sink reads its configuration from the `Splunk*` fields on
`pkgsink.SinkConfig`. All field names below are the Go struct names
(`SplunkURL`, `SplunkToken`, …); in the YAML pipeline the matching
snake_case keys are used (`splunk_url`, `splunk_token`, …).

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `SplunkURL` | string | **yes** | — | Base URL of the Splunk HEC endpoint, e.g. `"https://splunk.example.com:8088"`. Must start with `http://` or `https://`. |
| `SplunkToken` | string | **yes** | — | HEC token, sent as `Authorization: Splunk <token>`. Without it Splunk rejects every request with `403 Forbidden`. |
| `SplunkSourceType` | string | no | — | Optional static `sourcetype` value stamped on every event. Empty → field omitted from the event body. |
| `SplunkSource` | string | no | — | Optional static `source` value stamped on every event. Empty → field omitted. |
| `SplunkIndex` | string | no | — | Optional static `index` value stamped on every event. Empty → field omitted (HEC token defaulting / routing rules apply). |
| `SplunkHost` | string | no | — | Optional static `host` value stamped on every event. Empty → field omitted. |
| `SplunkBatchSize` | int | no | `100` | Max events per push request. `0` → default `100`. Negative → error at `parseConfig`. |
| `SplunkFlushInterval` | string (duration) | no | `5s` | Max time between flushes. Parsed via `time.ParseDuration` (e.g. `"5s"`, `"250ms"`). Empty → default `5s`. |
| `SplunkGzip` | bool | no | `false` | When `true`, the request body is gzipped and `Content-Encoding: gzip` is set. HEC supports this natively on the JSON-mode endpoint. |
| `SplunkTLSCert` | string | no | — | Path to client TLS certificate (PEM) for mTLS. **Must be set together with `SplunkTLSKey`.** |
| `SplunkTLSKey` | string | no | — | Path to client TLS private key (PEM) for mTLS. **Must be set together with `SplunkTLSCert`.** |
| `SplunkCACert` | string | no | — | Path to CA certificate (PEM) used to verify Splunk's certificate. Independent of `SplunkTLSCert` / `SplunkTLSKey` — an operator can pin a private CA without enabling client-cert auth, and vice versa. |

Validation, enforced in `parseConfig`:

- `SplunkURL != ""` and must start with `http://` or `https://`. Any
  other scheme is rejected.
- `SplunkToken != ""` — the HEC token is mandatory. Without it the
  `Authorization` header cannot be populated and Splunk rejects every
  request with `403`. **This replaces Loki's "non-empty labels map"
  requirement** — Splunk HEC has no equivalent of Loki's stream labels,
  and the token is the sole auth credential.
- `SplunkBatchSize >= 0`. `0` falls back to the default `100`; negative
  is a hard error.
- `SplunkFlushInterval`, if non-empty, must parse as a `time.Duration`.
- **Coupled fields — both or neither:** `SplunkTLSCert` /
  `SplunkTLSKey`. Setting only one of the pair is a configuration
  error (a half-configured client cert is always a typo, never the
  operator's intent) and is rejected at `parseConfig` time.
- `SplunkCACert` is **independent** of the client-cert pair — pinning a
  private CA does not require enabling mTLS. This is in fact the
  common case for HEC deployments behind a self-signed-cert reverse
  proxy (see *TLS status* below).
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
  `buildHTTPClient`; an unreachable HEC endpoint only surfaces once
  events start flowing. After construction, a background goroutine
  `flushLoop` is started, which fires every `cfg.flushInterval` and
  drives time-triggered flushes.
- **Batching model.** `Write(ctx, event)` calls the injected Formatter
  to render the event into a byte payload, then appends a
  `{tsSeconds, line}` tuple to an in-memory buffer guarded by a single
  `sync.Mutex`. The buffer is drained (`s.buffer = nil`) and POSTed as
  a single event-stream when **either** trigger fires:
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

- **Timestamp encoding — CRITICAL.** Each event object's `time` field
  is a **JSON number** representing the event timestamp as a fractional
  unix-epoch in seconds, formatted with **3 decimal places** of
  precision. The encoding is
  `strconv.FormatFloat(tsSeconds, 'f', 3, 64)` wrapped in
  `json.Number` so `json.Marshal` emits an unquoted numeric literal
  (e.g. `"time":1717777777.123`). There is no codepath in this sink
  that emits a quoted string timestamp.

  **This is the OPPOSITE of `pkg/sink/loki`'s timestamp encoding
  (Decision 2 there) — do not assume string timestamps generalize
  across arx-core sinks.** Loki's `values` tuple timestamp is a JSON
  *string* (Loki rejects `400 Bad Request` on a JSON number); Splunk
  HEC's `time` field is a JSON *number* (HEC rejects events with a
  quoted-string `time`). A future reader porting code between the two
  sinks needs to invert the encoding convention.

- **Event-stream framing.** Each batch is POSTed as **N concatenated
  JSON event objects back-to-back, with no wrapping array, no
  commas, and no newlines between them** — exactly:

  ```
  {"time":1717777777.123,"event":"<line-1>"}{"time":1717777777.124,"event":"<line-2>"}{"time":1717777777.125,"event":"<line-3>"}
  ```

  This is **explicitly different from `pkg/sink/loki`'s envelope
  format**, which wraps everything in a top-level `{"streams":[...]}`
  object. HEC's JSON-mode event endpoint accepts the concatenated
  object form; a future reader porting code between the two sinks
  must not assume a single framing convention generalizes.

  Per-event, the body is:

  ```json
  {
    "time":  1717777777.123,
    "event": "<formatter-output-line>"
  }
  ```

  with the optional `sourcetype`, `source`, `index`, and `host`
  fields appended when their corresponding `Splunk*` config values
  are non-empty. The `Content-Type` is always `application/json`. When
  `SplunkGzip` is true, the body is gzipped and `Content-Encoding:
  gzip` is set; HEC transparently decompresses it.

- **Headers.**
  - `Content-Type: application/json` (always).
  - `Content-Encoding: gzip` (only when `SplunkGzip` is true).
  - `Authorization: Splunk <token>` (always — the literal keyword
    `Splunk` precedes the token, **not** `Bearer` and **not**
    `Basic`). This literal keyword is the HEC wire convention; a
    future reader must not generalize from `pkg/sink/loki`'s
    `Basic` auth or the typical `Bearer` OAuth header.

- **Response handling.** Any non-2xx status code is treated as an
  error. The body is consumed and closed via `defer resp.Body.Close()`,
  but the contents are not parsed — the error returned to the pipeline
  is the status code. A typical HEC failure response is JSON of the
  form `{"text":"Invalid token","code":4}`; this sink does not decode
  it (out of scope — see *Future work*).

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
> rejected by `parseConfig` — the Splunk sink has real, working TLS
> support out of the box.** This is not a "TLS knobs exposed, wiring
> pending" story. Read on for what is actually implemented.

The Splunk sink builds a `*http.Client` in `buildHTTPClient(parsed)`
exactly once at `NewSink` time:

- **No TLS material configured.** A plain
  `&http.Client{Timeout: 30 * time.Second}` is returned. Crucially,
  this is **not** a downgrade of HTTPS — the Go `http.Client` falls
  through to `http.DefaultTransport` when no `Transport` is supplied,
  and `http.DefaultTransport.TLSClientConfig` is non-nil. So an
  `https://splunk.example.com:8088` URL still gets:
  - Automatic TLS handshake by `crypto/tls`.
  - Certificate validation against the system trust store.
  - Modern cipher suite negotiation (no `InsecureSkipVerify`).

  In other words, `https://` is fully supported with **zero**
  configuration: the system CA pool handles verification.

- **mTLS configured (`SplunkTLSCert` + `SplunkTLSKey`).**
  `tls.LoadX509KeyPair` reads the PEM cert + key and the resulting
  `tls.Certificate` is installed in
  `tlsConfig.Certificates`. The sink will then present the client
  certificate during the TLS handshake.

- **Custom CA configured (`SplunkCACert`).** The PEM is read with
  `os.ReadFile`, fed through `x509.NewCertPool().AppendCertsFromPEM`
  (rejected if no valid cert is found), and installed in
  `tlsConfig.RootCAs`. **This is the field operators will reach for
  FIRST in practice** — Splunk's default install uses a self-signed
  certificate, and HEC is frequently deployed behind a self-signed-cert
  reverse proxy. Unlike the more general "one TLS option among
  several" reading in `pkg/sink/loki`'s README, pinning a CA is
  Splunk's primary real-world need. The same config knob works
  without enabling mTLS.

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
MQTT is that the embedded paho-client has its own dialer that has to
be taught TLS by hand, and exposing TLS configuration ahead of
enforcement was a real footgun (silently downgrading an intended
encrypted connection to plaintext). For Splunk, the Go stdlib's
`net/http` already speaks TLS out of the box, and `tls.Config`
construction is cheap enough to wire up here directly, with no
"config knob ahead of enforcement" trap.

## Formatter injection

The sink accepts a `format.Formatter` on `NewSink`. The same Formatter
contract is used by every other core sink (file, stdout, sentinel,
mqtt, loki) — see `pkg/sink/format/format.go` for the boundary.

Product code supplies a concrete Formatter at pipeline assembly time.
For example, to ship JSON envelopes to Splunk HEC:

```go
import "github.com/mr-addams/arx-core/pkg/sink/splunk"
import "github.com/mr-addams/arx-core/pkg/sink/format"  // for the interface

formatter := jsonFormatter{} // product-side implementation
sink, err := splunk.NewSink(pkgsink.SinkConfig{
    Type:            "splunk",
    SplunkURL:       "https://splunk.internal:8088",
    SplunkToken:     "00000000-0000-0000-0000-000000000000",
    SplunkSourceType: "arxsentinel:json",
    SplunkIndex:     "main",
    SplunkBatchSize: 200,
    SplunkGzip:      true,
    Formatter:       formatter,
})
```

The sink never inspects `event.Payload` — the Formatter owns the
type-assertion on its side (Gate B / Flow 083 / RESOLVED-D). The core
sink stays free of product knowledge.

## Registration

```go
func init() {
    pkgsink.Register("splunk", factory)
    pkgsink.RegisterManifest("splunk", manifest)
}
// factory: NewSink(cfg, cfg.Formatter)
// manifest: (&Sink{}).Manifest()
```

The `init()` function registers both the factory and the manifest with
the central sink registry (`pkg/sink`). **No build-tag** is used: the
sink is a plain HTTP client (stdlib `net/http`), so it is always
compiled in — same as `pkg/sink/loki` and `pkg/sink/mqtt` (Decision 5
there gates only the embedded-broker source side, not the client-egress
sink side).

Unlike the MQTT sink, factory construction is purely local: it does
not perform a network round-trip. A misconfigured or unreachable Splunk
HEC instance therefore only surfaces once events start flowing (on the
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
  - plugin: splunk
    splunk_url: https://splunk.internal:8088
    splunk_token: 00000000-0000-0000-0000-000000000000
```

Full example with batching, gzip, and all optional static scalars:

```yaml
sinks:
  - plugin: splunk
    splunk_url: https://splunk.internal:8088
    splunk_token: 00000000-0000-0000-0000-000000000000
    splunk_sourcetype: arxsentinel:json
    splunk_source: arx-core
    splunk_index: main
    splunk_host: arx-prod-01
    splunk_batch_size: 200
    splunk_flush_interval: 2s
    splunk_gzip: true
```

mTLS example (operator presents a client certificate to a Splunk HEC
instance behind a private CA):

```yaml
sinks:
  - plugin: splunk
    splunk_url: https://splunk.internal:8088
    splunk_token: 00000000-0000-0000-0000-000000000000
    splunk_tls_cert: /etc/arx/tls/client.crt
    splunk_tls_key:  /etc/arx/tls/client.key
    splunk_ca_cert:  /etc/arx/tls/splunk-internal-ca.crt
```

Note: in many real-world Splunk deployments the HEC endpoint is
fronted by a self-signed cert, in which case the `splunk_ca_cert`
field alone (without mTLS) is the more common configuration — see
*TLS status* above.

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
- **`/services/collector/raw` endpoint support is explicitly out of
  scope for this sink** (flow 010, Decision 1). The current sink
  targets the JSON-mode `/services/collector/event` endpoint only.
  Adding `raw` mode (which accepts a single line of pre-formatted text
  and assigns timestamp on the HEC side) is a possible future
  addition — not a gap in this sink's correctness, just a different
  surface that would need its own framing, headers, and tests.

## Dependencies

- Standard library only — no third-party dependencies. This is a
  deliberate contrast with `pkg/sink/mqtt`, which requires
  `github.com/eclipse/paho.golang v0.23.0` for the MQTT client.
  Specifically the Splunk sink uses:
  - `net/http` — HTTP client and request building.
  - `compress/gzip` — request body compression.
  - `crypto/tls`, `crypto/x509` — TLS / mTLS / custom CA wiring.
  - `encoding/json` — event-stream body encoding.
  - `context`, `sync`, `sync/atomic`, `time`, `bytes`, `strconv`,
    `os`, `fmt` — the usual suspects.
- `github.com/mr-addams/arx-core/pkg/plugin` — `Manifest`, `Event`,
  `SinkStats`, `RoleSink`, `TypeScoredEvent`, `TypeNone`.
- `github.com/mr-addams/arx-core/pkg/sink` — sink registry.
- `github.com/mr-addams/arx-core/pkg/sink/format` — `Formatter`
  interface.

## See also

- [Splunk HEC — Set up and use HTTP Event Collector](https://help.splunk.com/en/splunk-enterprise/get-data-in/http-event-collector)
  — the canonical setup guide for the HEC endpoint
  (`/services/collector/event`), token issuance, indexer
  acknowledgment, and the `Authorization: Splunk <token>` header
  convention.
- [Splunk HEC — Format events for HTTP Event Collector](https://help.splunk.com/en/splunk-enterprise/get-data-in/http-event-collector/format-events-for-http-event-collector)
  — the JSON event object schema, the numeric `time` field, and the
  concatenated-JSON event-stream body format this sink targets.
- [`pkg/sink/loki`](../../loki/) — the closest sibling: also an
  external network sink with batched HTTP egress and the same TLS
  posture. Reading the two READMEs side-by-side makes the contrast in
  wire framing (Loki's `{"streams":[...]}` envelope vs. this sink's
  concatenated JSON objects with no array wrapper) and timestamp
  encoding (Loki's JSON-string nanosecond timestamp vs. this sink's
  JSON-number fractional seconds) explicit.
- [`docs/architecture.md`](../../../../docs/architecture.md) §9 — the
  end-to-end picture of source → `Chain` → sink, the place of this
  sink in the pipeline, and how the Formatter boundary keeps the
  core sink product-agnostic.
