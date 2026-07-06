// ========================== pkg/processor/mqttdecode — runnable example =================
//   Demonstrates how mqttdecode composes with a downstream step via
//   pkg/processor.Chain (Flow 008 / Phase 1). The decode step is
//   chained with a trivial "gate" step (a passthrough LineProcessor
//   defined inline) to show that:
//     - the two steps are completely independent of each other
//     - Chain hands the decoded Event to the gate step as its input
//     - the gate's state is whatever the caller put in Step.State
//     - the chain's final Action is the gate's Action
//
//   This file uses Go's standard `func Example` mechanism with an
//   `// Output:` comment, which `go test` runs and diffs against the
//   captured stdout. There is no examples/ directory precedent in
//   arx-core for narrow per-package demos; an in-package example
//   function is the idiomatic Go alternative (Decision 17:
//   prefer existing conventions over inventing new ones).

package mqttdecode_test

import (
	"context"
	"fmt"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/processor"
	"github.com/mr-addams/arx-core/pkg/processor/mqttdecode"
	"github.com/mr-addams/arx-core/pkg/runtime"
)

// Note: the "plain"/"json" codecs used below self-register via init() as a
// side effect of importing pkg/processor/mqttdecode (which imports
// pkg/codec) — no separate blank import of pkg/codec is needed here.

// trivialGate is a self-contained LineProcessor that drops events
// when its "drop" state flag is true and passes them through
// otherwise. It exists solely to demonstrate composition: it does
// NOT pull in any rule-engine dependency (which lives in a separate
// flow and would couple this example to product-policy surface).
//
// Per the runnable-example brief, this stands in for "the next
// step in the chain" — in a real pipeline, that step would be a
// rule-engine-gate, a sink-router, or any other LineProcessor.
type trivialGate struct {
	drop bool
}

func (g *trivialGate) Build(streamName, pipeName string, pipeIdx int, shared runtime.SharedResources) (runtime.ProcessorState, error) {
	return g, nil
}

func (g *trivialGate) Reload(old runtime.ProcessorState, ctx context.Context) (runtime.ProcessorState, error) {
	return g, nil
}

func (g *trivialGate) Process(ctx context.Context, entry *plugin.Event, state runtime.ProcessorState, evctx runtime.EventContext) runtime.Action {
	if g.drop {
		return runtime.Action{Skip: true}
	}
	return runtime.Action{Payload: entry}
}

// Example demonstrates the mqttdecode processor chained with a
// trivial gate via pkg/processor.Chain. The MQTT topic
// "sensors/room1/temp" matches the wildcard rule "sensors/+/temp",
// which selects the "json" codec; the gate does not drop, so the
// event reaches the chain's output as a decoded map[string]any.
//
// The test passes because the example only runs when the built-in
// "json" and "plain" codecs are present (they self-register in
// pkg/codec/json.go and pkg/codec/plain.go init()).
//
// Function name uses the bare `Example` form (no `Type_` or
// `Type_Method` suffix) because this file is in a `_test` package
// with no exported type to anchor a method-style example, and
// Go's `go vet` rule treats `ExampleType_Method` as a method
// example of `Type` — which would fail in a test package that
// has no `Type`. The bare form is the idiomatic choice for
// "example of this package".
func Example() {
	// Build the decode processor (the mqttdecode.Processor doubles
	// as a LineProcessorFactory — the same value is passed to Chain
	// as Step.P and to Build/Reload as the factory).
	decodeFactory := mqttdecode.New(mqttdecode.Config{
		DefaultCodec: "plain",
		TopicCodecMap: map[string]string{
			"sensors/+/temp": "json",
		},
	})
	decodeState, err := decodeFactory.Build("sensors", "pipeline-a", 0, runtime.SharedResources{})
	if err != nil {
		fmt.Println("build failed:", err)
		return
	}

	// Build the trivial gate. Its state is the same *trivialGate
	// value; this is a stand-in for whatever real gate product
	// code would attach to a rule-engine result or a config flag.
	gate := &trivialGate{drop: false}
	gateState, err := gate.Build("sensors", "pipeline-a", 1, runtime.SharedResources{})
	if err != nil {
		fmt.Println("gate build failed:", err)
		return
	}

	// Compose: decode → gate.
	chain := processor.New([]processor.Step{
		{P: decodeFactory, State: decodeState},
		{P: gate, State: gateState},
	})

	// A simulated MQTT publish: the source populates the metadata
	// key "mqtt.topic" with the publish topic, and the Payload with
	// the raw bytes off the wire.
	entry := &plugin.Event{
		Envelope: plugin.Envelope{
			Stream: "sensors",
			Metadata: map[string]string{
				"mqtt.topic": "sensors/room1/temp",
			},
		},
		Payload: []byte(`{"value":21.5,"unit":"C"}`),
	}

	action := chain.Process(context.Background(), entry, nil, runtime.EventContext{
		StreamName:   "sensors",
		PipelineName: "pipeline-a",
		SourceName:   "mqtt-broker",
		SourceType:   "mqtt",
		PipelineIdx:  0,
	})

	if action.Skip {
		fmt.Println("dropped")
		return
	}

	// The output Payload is the JSON-decoded value, NOT the raw
	// bytes: this is the whole point of the decode step.
	decoded, ok := action.Payload.Payload.(map[string]any)
	if !ok {
		fmt.Printf("unexpected payload type %T\n", action.Payload.Payload)
		return
	}
	fmt.Printf("decoded: value=%v unit=%q\n", decoded["value"], decoded["unit"])

	// Output:
	// decoded: value=21.5 unit="C"
}
