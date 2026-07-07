// ========================== Module pkg/sink/registry ==================================
//   Central registry for named sink factories.
//   Each sink implementation registers itself via init() so the pipeline can
//   instantiate sinks by name from YAML config without a hard-coded factory list.
//
//   WHAT IS HERE:
//     SinkConfig      — runtime config passed to Factory (independent type, not from internal/)
//     Factory         — constructor signature: (ctx, SinkConfig) → Sink
//     Register        — called from init() of each sink file
//     Build           — instantiate by cfg.Type, propagating ctx
//     Names           — sorted list of registered names
//
//   WHAT IS NOT HERE:
//     Sink implementations (file.go, stdout.go, ...) — each self-registers via init()
//     main.go bridging — main.go converts config.SinkConfig → SinkConfig
//
//   DEPENDENCY RULE:
//     This package imports only pkg/plugin, pkg/pluginregistry and stdlib.
//     No import from internal/ — external developers must be able to use this package.
//
//   GENERIC CORE (Flow 070 / Task 1.1.3):
//     Store + mutex + Register/Get/Names/Manifest* are delegated to a singleton
//     *pluginregistry.Registry[Factory, plugin.Manifest]. The thin Build() wrapper
//     stays here because its signature is sink-specific (ctx propagation,
//     lookup by cfg.Type) — this is the "variadic logic stays in wrappers"
//     rule from Decision 2. The public API is preserved byte-for-byte: every
//     package-level function still has the same signature, so plugin init()
//     call-sites (stdout, file, exec, sentinel) compile unchanged.

package sink

import (
	"context"
	"fmt"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/pluginregistry"
	"github.com/mr-addams/arx-core/pkg/sink/format"
)

// SinkConfig — runtime config for a single sink instance.
//
// Type field specifies the sink type (e.g. "file", "stdout").
// Path is used by type="file"; ignored by other types.
// Format is the human-readable format hint (e.g. "fail2ban", "json") used
// by product code to pick a concrete Formatter. Formatter is the resolved
// serializer injected at pipeline assembly; sinks that need serialization
// (file, stdout, sentinel-threat) read Formatter and ignore Format.
//
// Phase 2.2 (Flow 083 / RESOLVED-Z12): Format stays as a hint for the
// product to pick a Formatter. Sinks depend only on the Formatter
// interface (pkg/sink/format), not on any concrete product type.
//
// Flow 008 / Phase 6: MQTT fields (MQTT*) added for type="mqtt" sinks
// (client-publish egress). brokerURL and topic are required for MQTT mode;
// the remaining fields are optional with sensible defaults in pkg/sink/mqtt.
// TLS parameters (TLSCert/TLSKey/CACert) are present in the config as a
// TD-08 surface; verify-mode and min-TLS-version enforcement are deferred
// (see README pkg/sink/mqtt).
//
// This type is independent of internal/config to avoid import cycles.
type SinkConfig struct {
	Type      string           // "file", "stdout", "sentinel-threat", "mqtt", etc.
	Name      string           // for type="sentinel-threat"; named channel binding
	Path      string           // for type="file"; ignored for others
	Format    string           // "fail2ban", "json", etc. — product hint.
	Formatter format.Formatter // injected by product code; sinks read this, not Format.
	Exec      string           // path to exec plugin binary; used when type="exec"

	// MQTT-sink fields (Flow 008, Phase 6). Populated by host-side YAML for
	// type="mqtt" sinks. Used only by pkg/sink/mqtt; ignored by other sinks.
	//
	// These fields are kept on SinkConfig (not on InputConfig) because the
	// sink-side config surface is intentionally separate from the source-side
	// surface (Decision 2: sink is a separate package, lifecycle and
	// configuration differ). Mirrors the separation: pkg/source.InputConfig
	// holds MQTT* fields for the source, pkg/sink.SinkConfig holds them for
	// the sink.
	MQTTBrokerURL string // full URL with scheme, e.g. "tcp://broker:1883" or "ssl://broker:8883". Required for type="mqtt".
	MQTTTopic     string // target topic for published events. Required for type="mqtt".
	MQTTQoS       int    // publish QoS: 0, 1, or 2. Default 0.
	MQTTClientID  string // client identifier; empty = broker-assigned per MQTT spec.
	MQTTTLSCert   string // path to client TLS certificate (PEM). Optional; mTLS-style wiring. TD-08.
	MQTTTLSKey    string // path to client TLS private key (PEM). Optional. TD-08.
	MQTTCACert    string // path to CA certificate (PEM) used to verify the broker. Optional. TD-08.
	MQTTUsername  string // optional credentials; paho sends as MQTT CONNECT username.
	MQTTPassword  string // optional credentials; paho sends as MQTT CONNECT password.

	// Loki-sink fields (Flow 009, Phase 1: SinkConfig extension).
	// Populated by host-side YAML for type="loki" sinks. Used only by
	// pkg/sink/loki; ignored by other sinks.
	//
	// Flow 009 / Decision 1: Loki Push API (JSON) is the only transport.
	// Flow 009 / Decision 4: stream labels are a single static set on the
	// sink (no per-event dynamic labels).
	// Flow 009 / Decision 9: defaults (batch_size, flush_interval) live
	// inside pkg/sink/loki, NOT in SinkConfig — same pattern as MQTT QoS
	// default handled in mqtt package.
	//
	// Duration fields (LokiFlushInterval) are kept as strings here and
	// parsed via time.ParseDuration inside pkg/sink/loki/config.go; mirrors
	// the primitive-only style of the MQTT-sink fields above.
	LokiURL           string            // base URL of Loki push endpoint, e.g. "https://loki.example.com:3100". Required for type="loki".
	LokiLabels        map[string]string // static set of stream labels, e.g. {"job":"arxsentinel"}. Required (non-empty) for type="loki" — Loki rejects streams without at least one label.
	LokiBatchSize     int               // max number of log lines per push request. No default here; pkg/sink/loki applies its own default if zero.
	LokiFlushInterval string            // max time between flushes (e.g. "5s"); parsed via time.ParseDuration in pkg/sink/loki/config.go. No default here; pkg/sink/loki applies its own default if empty.
	LokiTenantID      string            // optional value for the X-Scope-OrgID header (multi-tenant Loki).
	LokiUsername      string            // optional HTTP Basic Auth username (Grafana Cloud convention: instance ID). LokiPassword must also be set.
	LokiPassword      string            // optional HTTP Basic Auth password (Grafana Cloud convention: API key). LokiUsername must also be set.
	LokiGzip          bool              // optional; if true, request body is gzipped and Content-Encoding: gzip is set.
	LokiTLSCert       string            // path to client TLS certificate (PEM). Optional; mTLS-style wiring. TD-08.
	LokiTLSKey        string            // path to client TLS private key (PEM). Optional. TD-08.
	LokiCACert        string            // path to CA certificate (PEM) used to verify Loki. Optional. TD-08.

	// Splunk-sink fields (Flow 010, Phase 1: SinkConfig extension).
	// Populated by host-side YAML for type="splunk" sinks. Used only by
	// pkg/sink/splunk; ignored by other sinks.
	//
	// Flow 010 / Decision 1: only the HEC JSON-mode endpoint
	// (POST {url}/services/collector/event) is implemented. Raw mode is
	// out of scope.
	// Flow 010 / Decision 2: the per-event `time` field is encoded as a
	// JSON NUMBER (fractional epoch seconds, opposite of Loki's string).
	// Flow 010 / Decision 4: the body is a concatenation of N JSON
	// objects — NOT a JSON array and NOT the Loki streams-envelope.
	// Flow 010 / Decision 5: auth is the literal "Authorization: Splunk
	// <token>" header — not Basic, not Bearer.
	// Flow 010 / Decision 6: source/sourcetype/index/host are static
	// per-sink scalar strings, NOT a map (contrast with LokiLabels).
	//
	// Flow 010 / Decision 9: defaults (batch_size, flush_interval) live
	// inside pkg/sink/splunk, NOT in SinkConfig — same pattern as
	// Loki/MQTT (Loki Decision 9, MQTT precedent).
	//
	// Gzip: HEC's /services/collector/event (JSON-mode) endpoint DOES
	// support Content-Encoding: gzip (confirmed against Splunk community
	// docs and real-world tooling, e.g. Vector's splunk_hec_logs sink,
	// which compresses this exact endpoint) — wired the same way as
	// Loki's LokiGzip.
	//
	// Duration fields (SplunkFlushInterval) are kept as strings here and
	// parsed via time.ParseDuration inside pkg/sink/splunk/config.go;
	// mirrors the primitive-only style of the MQTT/Loki fields above.
	SplunkURL           string // base URL of the Splunk HEC endpoint, e.g. "https://splunk-host:8088". Required for type="splunk".
	SplunkToken         string // HEC token, sent as "Authorization: Splunk <token>". Required for type="splunk".
	SplunkSourceType    string // optional static sourcetype value applied to every event.
	SplunkSource        string // optional static source value applied to every event.
	SplunkIndex         string // optional static index name applied to every event.
	SplunkHost          string // optional static host value applied to every event.
	SplunkBatchSize     int    // max number of events per push request. No default here; pkg/sink/splunk applies its own default if zero.
	SplunkFlushInterval string // max time between flushes (e.g. "5s"); parsed via time.ParseDuration in pkg/sink/splunk/config.go. No default here.
	SplunkGzip          bool   // optional; if true, request body is gzipped and Content-Encoding: gzip is set. HEC's JSON-mode endpoint supports this.
	SplunkTLSCert       string // path to client TLS certificate (PEM). Optional; mTLS-style wiring.
	SplunkTLSKey        string // path to client TLS private key (PEM). Optional.
	SplunkCACert        string // path to CA certificate (PEM) used to verify Splunk (HEC is commonly deployed with a self-signed cert). Optional.

	// Datadog Logs API v2 sink fields (Flow 010, Task 10.8: SinkConfig
	// extension). Populated by host-side YAML for type="datadog" sinks.
	// Used only by pkg/sink/datadog; ignored by other sinks.
	//
	// Flow 010 / Decision 8: Logs API v2 (POST {url}/api/v2/logs,
	// JSON-array framing) is the only transport; v1 is out of scope.
	// Flow 010 / Decision 9: auth is the custom "DD-API-KEY: <key>"
	// header — distinct from Splunk's "Authorization: Splunk <token>"
	// and Loki's Basic Auth.
	// Flow 010 / Decision 10: DatadogBatchSize > 1000 (Datadog's hard
	// external limit on logs per request) is rejected at parseConfig
	// (clamp, not a silent multi-POST split) — see
	// pkg/sink/datadog/config.go.
	// Flow 010 / Decision 11: gzip is operator opt-in (default false),
	// matching Loki/Splunk's pattern, even though Datadog recommends it.
	// Flow 010 / Decision 13: DatadogURL carries the FULL base URL
	// including region (e.g. "https://http-intake.logs.datadoghq.com"
	// for US, ".eu" for EU, etc.) — this type does not hardcode a
	// region; picking the wrong one silently sends logs to a region the
	// operator cannot query from (see pkg/sink/datadog/README.md).
	DatadogURL           string // full base URL of the Datadog Logs intake endpoint, including region, e.g. "https://http-intake.logs.datadoghq.com". Required for type="datadog".
	DatadogAPIKey        string // Datadog API key, sent as "DD-API-KEY: <key>" header. Required for type="datadog".
	DatadogSource        string // optional static ddsource value applied to every log.
	DatadogTags          string // optional static ddtags value applied to every log; single comma-separated string (e.g. "env:prod,team:sre"), not a map — Datadog's own wire format.
	DatadogHostname      string // optional static hostname value applied to every log.
	DatadogService       string // optional static service value applied to every log.
	DatadogBatchSize     int    // max number of logs per push request; must be <= 1000 (Datadog's hard limit — pkg/sink/datadog/config.go rejects values above it). No default here; pkg/sink/datadog applies its own default if zero.
	DatadogFlushInterval string // max time between flushes (e.g. "5s"); parsed via time.ParseDuration in pkg/sink/datadog/config.go. No default here.
	DatadogGzip          bool   // optional; if true, request body is gzipped and Content-Encoding: gzip is set. Datadog recommends this for production; default is operator opt-in (false).
	DatadogTLSCert       string // path to client TLS certificate (PEM). Optional; mTLS-style wiring — uncommon for Datadog's public endpoints.
	DatadogTLSKey        string // path to client TLS private key (PEM). Optional.
	DatadogCACert        string // path to CA certificate (PEM) used to verify Datadog. Optional — Datadog's public endpoints use publicly-trusted certs; this is for corporate TLS-inspecting proxies.
}

// Factory — constructor function for a named sink.
//
// Called by Build() to instantiate a sink by name. Receives the application
// context (Build's first argument) so sinks that perform blocking
// initialization (e.g. spawning a subprocess) can honour shutdown signals
// from the start.
// Returns an error if the config is invalid or initialization fails.
type Factory func(ctx context.Context, cfg SinkConfig) (plugin.Sink, error)

// defaultReg — package singleton holding all sink factories and manifests.
// Lives across test runs in a single binary, which is why tests need a way to
// unregister their injected names (see unregisterForTest in registry_test.go).
var defaultReg = pluginregistry.NewRegistry[Factory, plugin.Manifest]()

// Register registers a Factory under name.
// Panics on duplicate registration — duplication is a programmer error caught at startup.
// Called from init() in each sink file.
func Register(name string, f Factory) {
	defaultReg.Register(name, f)
}

// Build creates a sink by name using the registered factory.
//
// ctx is propagated to the factory so blocking initialization (e.g. spawning
// a subprocess) can honour shutdown signals from the start. Pass the
// application context, not context.Background().
//
// Returns error when name is not registered or the factory fails.
func Build(ctx context.Context, cfg SinkConfig) (plugin.Sink, error) {
	f, ok := defaultReg.Get(cfg.Type)
	if !ok {
		return nil, fmt.Errorf("pkg/sink: unknown sink %q; registered: %v", cfg.Type, Names())
	}
	return f(ctx, cfg)
}

// RegisterManifest stores a static Manifest under name, parallel to Register.
// Lets the validator read a sink's data contract without constructing it
// (file/exec sinks require a path that is unavailable at validation time).
// Called from init() alongside Register in each sink implementation.
func RegisterManifest(name string, m plugin.Manifest) {
	defaultReg.RegisterManifest(name, m)
}

// ManifestByName returns the static Manifest registered for name.
// Safe to call concurrently. No side-effects — does not construct any sink.
func ManifestByName(name string) (plugin.Manifest, bool) {
	return defaultReg.ManifestByName(name)
}

// Names returns a sorted list of all registered sink names.
// Safe to call concurrently.
func Names() []string {
	return defaultReg.Names()
}

// unregister removes the factory and manifest registered under name.
// Test-only helper: production code never deletes — Register/RegisterManifest
// are designed to be called once per name from init(), panicking on duplicates.
// Counterpart lives here (not in the generic core) because deletion is not
// part of the registry's public contract; only tests need it for idempotency
// under `go test -count>1`. Returns silently if name is not registered.
func unregister(name string) {
	defaultReg.Delete(name)
}
