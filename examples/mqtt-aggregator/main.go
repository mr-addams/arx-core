// mqtt-aggregator — example main, gated by the `with_mqtt_broker`
// build tag. Without the tag, main_stub.go is the program's entry
// point and prints a build hint. With the tag, this file is
// compiled and wires:
//
//   embedded broker (pkg/source/mqtt, mode="broker")
//      ↓ raw bytes
//   mqttdecode.Processor (pkg/processor/mqttdecode, topic → codec map)
//      ↓ decoded JSON map[string]any
//   SourceClassifier (filter.go — example-owned routing)
//      ↓ *SensorReading
//   TypedSink (typed_sink.go — example-owned multi-sink router)
//      ↓ 4 × *pkgsinkmqtt.Sink
//   4 × out/<type> topics on the same broker
//
// Startup order (staged — see the "Staged startup" block in main for the
// full rationale): the embedded broker's listener only comes up inside
// runtime.Run (Merge → BrokerSource.Run → Broker.Serve); it is not
// listening at construction time. HA Discovery and the 4 typed sinks are
// internal CLIENTS of that same broker (they dial "localhost:<port>" from
// inside this same process) and MUST NOT be attempted before the listener
// is confirmed up — dialing too early fails with connection-refused, and
// for the sinks (built eagerly via pkg/sink/mqtt.NewSink) that failure is
// fatal. runtime.Run is therefore launched in a background goroutine
// FIRST, behind a placeholder TypedSink (see typed_sink.go's SetRoutes
// doc-comment for why the router itself must exist before runtime.Run
// starts even though the sinks it will route to do not exist yet); once a
// TCP-level readiness poll confirms the broker accepts connections,
// Discovery publishes its retained config messages (still before any
// sensor data flows, so HA's entities are configured from message one),
// then the 4 real sinks are built and wired into the router.
//
//go:build with_mqtt_broker

package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/processor"
	"github.com/mr-addams/arx-core/pkg/processor/mqttdecode"
	"github.com/mr-addams/arx-core/pkg/runtime"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
	pkgsinkmqtt "github.com/mr-addams/arx-core/pkg/sink/mqtt"
	pkgsource "github.com/mr-addams/arx-core/pkg/source"
	pkgsourcemqtt "github.com/mr-addams/arx-core/pkg/source/mqtt"

	// Blank-import wires the sink plugin factory via its package init()
	// hook. Without it, sink.Build(ctx, {Type: "mqtt", ...}) returns an
	// "unknown" error. pkg/source/mqtt is imported by name above (not
	// blank) because main also references pkgsourcemqtt.BrokerHooks for
	// the custom ACL below — the import itself still runs the package's
	// init() registration, a named import is not "quieter" than a blank
	// one for that purpose.
	// The codecs (json, plain) register themselves on their own init().
	_ "github.com/mr-addams/arx-core/pkg/sink/mqtt"

	// Codecs — json for the simulator payloads, plain kept available
	// for the broker-mode default. mqttdecode.Processor looks up
	// codec names in pkg/codec; without the init() the registry
	// is empty.
	_ "github.com/mr-addams/arx-core/pkg/codec"
)

// egressSubscribeACL is the example-owned pkg/source/mqtt.ACLChecker that
// opens exactly the two topic namespaces this demo's real external
// consumers (mosquitto_sub × 4, Home Assistant) need to SUBSCRIBE to:
//
//   - "out/" — the 4 republished, typed channels (out/temperature, ...).
//     The whole point of TypedSink (Decision 26) is that something
//     downstream reads these; a subscribe-denied broker would make the
//     example's own consumer-* containers useless.
//   - "homeassistant/" — the MQTT Discovery config namespace
//     (discovery.go publishes retained config messages there); Home
//     Assistant's own MQTT integration subscribes back to it as part of
//     its normal Discovery protocol, independent of the out/* topics.
//
// Every other topic (crucially the raw sensors/* ingest path) stays
// subscribe-denied, same as pkg/source/mqtt.DefaultIngestOnlyACL — this
// type only WIDENS the default, it does not replace its posture.
// CheckPublish is unrestricted, mirroring DefaultIngestOnlyACL's own
// "publish policy is the operator's choice" stance (hooks.go).
type egressSubscribeACL struct{}

func (egressSubscribeACL) CheckPublish(clientID, topic string) bool { return true }

func (egressSubscribeACL) CheckSubscribe(clientID, topic string) bool {
	return strings.HasPrefix(topic, "out/") || strings.HasPrefix(topic, "homeassistant/")
}

func main() {
	listen := flag.String("listen", "0.0.0.0:1883", "MQTT broker listen address (host:port)")
	codecDefault := flag.String("codec-default", "json", "default codec for topics not in the routing map")
	qos := flag.Int("qos", 1, "publish QoS for the 4 typed sinks (0, 1, or 2)")
	skipDiscovery := flag.Bool("skip-discovery", false, "skip HA Discovery (useful for local debugging without HA)")
	// TLS wiring (Task 9.10.5a, Decision 12): when EITHER flag is
	// non-empty, the embedded broker starts in TLS mode (server side —
	// it presents its cert, no client cert required) AND every internal
	// client (HA Discovery publisher + 4 typed sinks) connects with
	// ssl:// + a CA bundle pointing at the server's own self-signed
	// cert. There is no separate -tls-ca flag for the server side —
	// the broker only proves its own identity, never verifies clients.
	tlsCert := flag.String("tls-cert", "", "path to server TLS certificate (PEM); empty = plain TCP")
	tlsKey := flag.String("tls-key", "", "path to server TLS private key (PEM); empty = plain TCP")
	flag.Parse()

	// brokerScheme is derived from the TLS flags and reused by every
	// internal client (Discovery + 4 sinks) to pick tcp:// vs ssl://
	// without re-deriving the boolean in three places.
	tlsEnabled := *tlsCert != "" || *tlsKey != ""
	brokerScheme := "tcp"
	if tlsEnabled {
		brokerScheme = "ssl"
	}

	logFn := func(tag, msg, level string) {
		fmt.Fprintf(os.Stderr, "[%s] %s %s %s\n", tag, level, time.Now().Format(time.RFC3339), msg)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// ── 1. Source — embedded broker on *listen. The codecDefault
	//    is "json" (the simulator publishes JSON); the per-topic
	//    map covers all 8 simulator topics with explicit json
	//    assignments (Decision 11: explicit map beats default
	//    fallback when the default would be the same choice).
	topicCodecMap := map[string]string{
		"sensors/+/temp":     "json",
		"sensors/+/humidity": "json",
		// "sensors/co-1"/"sensors/co-2"/"sensors/lux-1"/"sensors/lux-2" are
		// single-level topics (see sensors/sensors-co.json,
		// sensors/sensors-lux.json) — "+" must occupy a whole level per the
		// MQTT topic-filter grammar, so "sensors/co+"/"sensors/lux+" (no
		// separating "/") were invalid filters that crashed mqttdecode.New
		// at startup. One "sensors/+" filter covers both sensor families,
		// since they share the same codec.
		"sensors/+": "json",
	}

	src, err := pkgsource.Build("mqtt", pkgsource.InputConfig{
		Type:              "mqtt",
		MQTTMode:          "broker",
		MQTTListenAddr:    *listen,
		MQTTCodecDefault:  *codecDefault,
		MQTTTopicCodecMap: topicCodecMap,
		TLSCert:           *tlsCert,
		TLSKey:            *tlsKey,
	}, pkgsource.BuildOptions{
		LogFn: logFn,
		// The library default (DefaultIngestOnlyACL) rejects every
		// SUBSCRIBE — correct for a pure ingest path, but this demo's
		// whole point is real external consumers (mosquitto_sub, Home
		// Assistant) subscribing to the 4 out/* republish topics and to
		// HA's own discovery/status namespace. egressSubscribeACL below
		// opens exactly those two prefixes; everything else (including
		// the raw sensors/* ingest topics) stays subscribe-denied.
		Extra: &pkgsourcemqtt.BrokerHooks{ACL: egressSubscribeACL{}},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "source build:", err)
		os.Exit(1)
	}
	defer src.Close()

	// ── 2. Processor — Chain of (mqttdecode → SourceClassifier).
	//    Order matters: decode must run before classification so
	//    the classifier sees a map[string]any, not raw bytes.
	//
	//    runtime.Run requires a SINGLE LineProcessorFactory whose
	//    value ALSO implements LineProcessor (engine.go:84). The
	//    factory is the SourceClassifier (it already satisfies
	//    both interfaces — see filter.go), and the chain is what
	//    the classifier's Process dispatches to. We compose the
	//    chain lazily inside a thin wrapper (processWrapper)
	//    so runtime.Run sees a single LineProcessor/Factory
	//    type that owns the per-pipeline state.
	decodeFactory := mqttdecode.New(mqttdecode.Config{
		DefaultCodec:  *codecDefault,
		TopicCodecMap: topicCodecMap,
	})
	decodeState, err := decodeFactory.Build("mqtt-aggregator", "main", 0, runtime.SharedResources{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "decode build:", err)
		os.Exit(1)
	}
	classifierFactory := &SourceClassifier{}
	classifierState, err := classifierFactory.Build("mqtt-aggregator", "main", 0, runtime.SharedResources{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "classifier build:", err)
		os.Exit(1)
	}
	chain := processor.New([]processor.Step{
		{P: decodeFactory, State: decodeState},
		{P: classifierFactory, State: classifierState},
	})

	// processWrapper is the LineProcessor/Factory the runtime
	// sees. Its Process delegates to the chain; its Build/Reload
	// keep the chain pointer alive (stateless — chain is built
	// once, used forever).
	processor := &processWrapper{chain: chain}

	// ── 3. Staged startup — launch runtime.Run FIRST, behind a
	//    placeholder TypedSink with no routes yet (see typed_sink.go's
	//    SetRoutes doc-comment for why the router must exist before
	//    runtime.Run starts even though its underlying sinks do not).
	//    This is what actually brings the broker's listener up
	//    (Merge → BrokerSource.Run → Broker.Serve, run in Merge's own
	//    goroutine) — nothing before this point has started listening.
	typedSink := NewTypedSink(nil)
	defer typedSink.Close()

	spec := runtime.StreamSpec{
		Name:          "mqtt-aggregator",
		BufferSize:    1000,
		StatsInterval: 30 * time.Second,
		Pipelines: []runtime.PipelineSpec{
			{
				Name:    "main",
				Idx:     0,
				Sources: []plugin.Source{src},
				Sinks:   []plugin.Sink{typedSink},
			},
		},
	}

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- runtime.Run(ctx, spec, processor, runtime.SharedResources{}, nil, logFn)
	}()

	// ── 4. Wait for the broker to actually accept connections before
	//    any internal client (Discovery, the 4 sinks) dials it.
	//    mochi-mqtt's Server.Serve() returns almost immediately after
	//    AddListener succeeds (it just spawns goroutines), so this
	//    poll typically succeeds on its first or second attempt — but
	//    "almost immediately" is not a guarantee, hence the poll
	//    instead of a fixed sleep.
	if !waitForBrokerListening("localhost:"+extractPort(*listen), 10*time.Second) {
		fmt.Fprintln(os.Stderr, "broker did not start listening within 10s")
		os.Exit(1)
	}

	// ── 5. HA Discovery — now safe: the broker is confirmed listening.
	//    Published before any sensor data flows so HA's entities are
	//    configured from message one, not created bare on first data
	//    and backfilled later.
	if !*skipDiscovery {
		// CA reuse for loopback clients: in this single-node demo
		// the broker's self-signed leaf cert IS the trust anchor —
		// clients connecting to localhost just need to trust the
		// exact cert the broker is presenting, so we pass the
		// server cert path itself as the CA. This is a demo
		// shortcut, NOT the right pattern for a real multi-host
		// deployment where the CA and the leaf cert are normally
		// different files (the operator would pass the CA bundle
		// path here instead).
		dp := NewDiscoveryPublisher(brokerScheme+"://localhost:"+extractPort(*listen), "arx-core-discovery", *tlsCert)
		if err := dp.Publish(ctx); err != nil {
			// Graceful degradation — log and continue. The
			// data-pipeline still works; HA simply will not
			// auto-create the entities.
			logFn("MQTT-AGG", fmt.Sprintf("HA Discovery failed (continuing without it): %v", err), "warn")
		} else {
			logFn("MQTT-AGG", "HA Discovery: published 4 retained config messages", "info")
		}
	} else {
		logFn("MQTT-AGG", "HA Discovery skipped (--skip-discovery)", "info")
	}

	// ── 6. Sinks — 4 × *pkgsinkmqtt.Sink, one per Type. Now safe to
	//    dial eagerly (pkg/sink/mqtt.NewSink connects at construction
	//    time): the broker has been confirmed listening since step 4.
	//    brokerScheme picks tcp:// vs ssl:// from the TLS flags (top of
	//    main). MQTTCACert reuses the server cert as its own trust
	//    anchor — see the Discovery block above for the rationale.
	brokerURL := brokerScheme + "://localhost:" + extractPort(*listen)
	formatter := &JSONFormatter{}

	routes := make([]routeMapping, 0, len(discoveryObjects))
	for _, obj := range discoveryObjects {
		// obj.stateTopic is "out/<type>" — reuse the discovery
		// list as the source of truth so a rename in one place
		// propagates everywhere.
		topic := obj.stateTopic
		s, err := pkgsinkmqtt.NewSink(pkgsink.SinkConfig{
			Type:          "mqtt",
			MQTTBrokerURL: brokerURL,
			MQTTTopic:     topic,
			MQTTQoS:       *qos,
			MQTTCACert:    *tlsCert,
			Formatter:     formatter,
		}, formatter)
		if err != nil {
			fmt.Fprintln(os.Stderr, fmt.Sprintf("sink build (%s):", topic), err)
			os.Exit(1)
		}
		routes = append(routes, routeMapping{
			typ:  obj.objectID[len("arx_"):], // "arx_temperature" -> "temperature"
			sink: s,
		})
	}
	typedSink.SetRoutes(routes)

	// ── 7. Block until runtime.Run finishes (ctx cancellation on
	//    SIGINT/SIGTERM, or a pipeline error). The deferred Close
	//    calls above then run in LIFO order: typedSink first, src
	//    second — same shutdown order as before this staged-startup
	//    change, just reached via a channel receive instead of a
	//    direct blocking call.
	if err := <-runErrCh; err != nil {
		fmt.Fprintln(os.Stderr, "runtime:", err)
		os.Exit(1)
	}
}

// waitForBrokerListening probes addr with a raw TCP dial every 20ms
// until it accepts a connection or timeout elapses. addr must be a
// dialable host:port (e.g. "localhost:1883") — *listen itself is
// typically "0.0.0.0:1883", a valid bind address but not a reliably
// dialable destination across platforms, so callers pass the same
// "localhost:<port>" form the internal clients (Discovery, the 4
// sinks) actually connect to. Used to confirm the embedded broker's
// listener (started asynchronously inside runtime.Run, see the
// staged-startup block above) is actually up before any internal
// client dials it. Mirrors the identically-named pattern in the
// integration tests (waitForTCPListener,
// pkg/source/mqtt/broker_integration_test.go) — duplicated rather
// than shared because that helper lives in a _test.go file in a
// different package.
func waitForBrokerListening(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// extractPort splits "host:port" and returns the port substring.
// Default to "1883" if no port is present. Used to build the
// downstream sink's broker URL from the listen address without
// forcing the operator to repeat the port on two flags.
func extractPort(addr string) string {
	// We do not pull in net.SplitHostPort to keep the helper tiny
	// (the input shape is fixed by the listen flag).
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[i+1:]
		}
	}
	return "1883"
}

// processWrapper is the runtime-facing adapter. It implements
// both runtime.LineProcessor and runtime.LineProcessorFactory
// (the engine does a type-assert on the factory value, requiring
// both) and delegates Process to a *processor.Chain built at
// construction. The wrapper is the example-owned answer to
// "Chain doesn't implement LineProcessorFactory" — Chain is
// intentionally a runtime helper, not a lifecycle owner (Decision
// 8), so the example wraps it in a type that the engine accepts.
type processWrapper struct {
	chain *processor.Chain
}

// Compile-time interface checks — both must hold for runtime.Run.
var (
	_ runtime.LineProcessor        = (*processWrapper)(nil)
	_ runtime.LineProcessorFactory = (*processWrapper)(nil)
)

// Build returns the wrapper itself as opaque state — the wrapper
// is stateless apart from its chain, so the same value is
// returned every time. The runtime ignores the stream/pipe
// arguments (the chain is pre-built, no per-pipeline state).
func (p *processWrapper) Build(streamName, pipeName string, pipeIdx int, shared runtime.SharedResources) (runtime.ProcessorState, error) {
	return p, nil
}

// Reload returns the previous state unchanged — the wrapper has
// no hot-reload semantics in the example (a config change
// requires a process restart).
func (p *processWrapper) Reload(old runtime.ProcessorState, ctx context.Context) (runtime.ProcessorState, error) {
	return old, nil
}

// Process delegates to the inner chain. The runtime passes its
// own *plugin.Event; we hand it to the chain unchanged.
func (p *processWrapper) Process(ctx context.Context, entry *plugin.Event, state runtime.ProcessorState, evctx runtime.EventContext) runtime.Action {
	return p.chain.Process(ctx, entry, state, evctx)
}
