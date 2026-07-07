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
// Order on startup: HA Discovery (discovery.go, one-shot paho client)
// → runtime.Run (the pipeline above). Discovery MUST publish
// first; otherwise HA auto-creates entities on the first
// data event but without a retained config message, and
// configuration drifts.
//
//go:build with_mqtt_broker

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/processor"
	"github.com/mr-addams/arx-core/pkg/processor/mqttdecode"
	"github.com/mr-addams/arx-core/pkg/runtime"
	pkgsink "github.com/mr-addams/arx-core/pkg/sink"
	pkgsinkmqtt "github.com/mr-addams/arx-core/pkg/sink/mqtt"
	pkgsource "github.com/mr-addams/arx-core/pkg/source"

	// Blank-imports wire the source/sink plugin factories via
	// their package init() hooks. Without these, source.Build("mqtt", ...)
	// and sink.Build(ctx, {Type: "mqtt", ...}) return "unknown" errors.
	// The codecs (json, plain) register themselves on their own init().
	_ "github.com/mr-addams/arx-core/pkg/sink/mqtt"
	_ "github.com/mr-addams/arx-core/pkg/source/mqtt"

	// Codecs — json for the simulator payloads, plain kept available
	// for the broker-mode default. mqttdecode.Processor looks up
	// codec names in pkg/codec; without the init() the registry
	// is empty.
	_ "github.com/mr-addams/arx-core/pkg/codec"
)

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

	// ── 1. HA Discovery — published BEFORE runtime.Run so HA
	//    auto-creates the 4 entities on its first MQTT connect.
	//    The publisher is a one-shot paho client; it does not
	//    interfere with the pipeline that follows.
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

	// ── 2. Source — embedded broker on *listen. The codecDefault
	//    is "json" (the simulator publishes JSON); the per-topic
	//    map covers all 8 simulator topics with explicit json
	//    assignments (Decision 11: explicit map beats default
	//    fallback when the default would be the same choice).
	topicCodecMap := map[string]string{
		"sensors/+/temp":     "json",
		"sensors/+/humidity": "json",
		"sensors/co+":        "json",
		"sensors/lux+":       "json",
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
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "source build:", err)
		os.Exit(1)
	}
	defer src.Close()

	// ── 3. Processor — Chain of (mqttdecode → SourceClassifier).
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

	// ── 4. Sink — 4 × *pkgsinkmqtt.Sink, one per Type, plus
	//    TypedSink as the router. The downstream broker is the
	//    embedded one on *listen (single-node, Decision 20).
	//    brokerScheme picks tcp:// vs ssl:// from the TLS flags
	//    (see top of main). MQTTCACert reuses the server cert
	//    as its own trust anchor — see the Discovery block above
	//    for the self-signed-reuse rationale.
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
	typedSink := NewTypedSink(routes)
	defer typedSink.Close()

	// ── 5. runtime.Run — the engine drives source → chain → sink.
	//    factory is the Chain itself (engine does a type-assert
	//    on the factory; Chain implements both LineProcessor and
	//    LineProcessorFactory in one type).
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

	if err := runtime.Run(ctx, spec, processor, runtime.SharedResources{}, nil, logFn); err != nil {
		fmt.Fprintln(os.Stderr, "runtime:", err)
		os.Exit(1)
	}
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
