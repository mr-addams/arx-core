// TypedSink — example-owned multi-sink router for the mqtt-aggregator
// demo. It implements plugin.Sink and dispatches each event to one of
// N downstream *pkgsinkmqtt.Sink instances, one per logical sensor
// type. The Type field on the *SensorReading payload is the routing
// key.
//
// RATIONALE (Decision 26):
//
//	pkg/sink/mqtt is a single-topic-per-instance sink — the contract
//	documented in pkg/sink/mqtt/README.md and the public API
//	(NewSink, Write, Close). Per-event topic routing would require
//	adding either a `topicMetadataKey` knob (product-policy decision
//	in generic code) or a `WriteWithTopic` method (api-bloat). Both
//	were explicitly rejected in Decision 26.
//
//	TypedSINK is the example-owned router: it holds a map
//	type → *pkgsinkmqtt.Sink, built once at startup, and dispatches
//	per Write. The router itself is small and the routing logic
//	(which Type maps to which Sink) is a single switch statement
//	the operator can grep. This is the canonical pattern for
//	multi-topic egress without expanding pkg/sink/mqtt's public API.
//
// UNKNOWN-TYPE POLICY (brief T14.4 explicit ask):
//
//	An event whose Type is "" (e.g. a pass-through from the
//	classifier on an unknown topic) is DROPPED, with Errors++
//	incremented. Rationale: the example is meant to demonstrate
//	clean fan-out; an event with Type == "" is either a
//	misconfiguration upstream (the classifier hit an unknown
//	topic) or a payload that the previous step could not
//	interpret. Routing it to a default sink would mask the bug.
//	The choice is documented in the godoc above Write so a
//	reviewer can see the trade-off without reading the code.
package main

import (
	"context"
	"fmt"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// routeMapping pairs a Type value (the routing key) with the
// downstream sink that publishes events of that Type to its own
// MQTT topic. The mapping is built once at TypedSink construction
// and read on every Write.
//
// The sink field is the generic plugin.Sink interface, not a
// concrete *pkgsinkmqtt.Sink — this lets unit tests inject a
// mockSink (see typed_sink_test.go) without spinning a real paho
// connection. In production wiring (main.go), each route's sink
// is a real *pkgsinkmqtt.Sink built via NewSink.
type routeMapping struct {
	typ  string
	sink plugin.Sink
}

// TypedSink is the plugin.Sink adapter. It owns a fixed list of
// routes (one per logical sensor type) and dispatches each Write
// to the route whose Type matches the event's payload Type.
//
// Concurrency: the routes slice is read-only after construction
// (Go field-immutability-by-convention); no internal mutex is
// needed for the dispatch path. The downstream Sinks own their
// own internal serialisation (see pkg/sink/mqtt/sink.go for the
// write/disconnect mutex).
type TypedSink struct {
	name   string
	routes []routeMapping

	// ready is closed once routes are populated. Write blocks on it
	// (see the staged-startup rationale below) instead of racing a
	// mutex-guarded read against SetRoutes — Go's memory model gives a
	// happens-before edge for "write before close(ready)" / "read
	// after <-ready", so routes needs no separate lock.
	ready chan struct{}
}

// Compile-time interface check — runtime/engine dispatches on this.
var _ plugin.Sink = (*TypedSink)(nil)

// NewTypedSink builds a TypedSink from a slice of (type, sink) pairs.
// The slice order is irrelevant — lookups are by Type. Each Sink
// must be pre-configured with its own brokerURL and topic; the
// TypedSink does not touch the per-sink config.
//
// NewTypedSink does NOT call Open on the downstream Sinks — that
// happens inside NewSink (or the test's mockSink constructor), which
// the caller invoked before passing the plugin.Sink in. The TypedSink
// only owns the close lifecycle (Close) and the dispatch path.
//
// Passing routes here (as every existing test does) marks the router
// ready immediately — Write never blocks. Passing nil/empty defers
// readiness to a later SetRoutes call — see SetRoutes for why main.go
// needs this staged-construction path.
func NewTypedSink(routes []routeMapping) *TypedSink {
	t := &TypedSink{
		name:  "mqtt-aggregator:typed",
		ready: make(chan struct{}),
	}
	if len(routes) > 0 {
		t.routes = append([]routeMapping(nil), routes...)
		close(t.ready)
	}
	return t
}

// SetRoutes populates the router's routes after construction and
// unblocks any Write call waiting on them. At most one call is
// expected (a second call panics on close-of-closed-channel — misuse,
// not a runtime condition worth handling gracefully).
//
// WHY THIS EXISTS (staged startup — main.go):
// The embedded broker's listener only starts inside runtime.Run (via
// coreinput.Merge → BrokerSource.Run → Broker.Serve); it is not up at
// construction time. But pkg/sink/mqtt.NewSink dials its broker
// EAGERLY, so the 4 real sinks this router routes to cannot be built
// until the broker is already listening — a circular constraint,
// since runtime.Run also needs its Sinks (this router, among them)
// fully built BEFORE it can start. main.go breaks the cycle by
// constructing this router empty (NewTypedSink(nil)), starting
// runtime.Run in the background (which brings the listener up),
// waiting for it to accept connections, and only THEN building the 4
// real sinks and calling SetRoutes. Any event that reaches Write
// before that point blocks (does not drop) until routes exist.
func (t *TypedSink) SetRoutes(routes []routeMapping) {
	t.routes = append([]routeMapping(nil), routes...)
	close(t.ready)
}

// Name returns the sink identifier for logs and metrics.
func (t *TypedSink) Name() string { return t.name }

// Write dispatches event to the route whose Type matches
// event.Payload.(*SensorReading).Type. The match is a single linear
// scan over routes — there are at most 4 in the demo, so the
// simplicity beats a map for this use case.
//
// On a successful Write, the underlying sink increments its
// EventsWritten counter; the TypedSink itself does not maintain
// a separate counter (it is a router, not a publisher).
//
// On an unknown Type: drop the event (return nil) and increment
// the FIRST matching route's Errors counter — it is the one that
// would have published it. (There is no matching route, so we
// increment the router-level "errors" semantic via the underlying
// sink's Errors counter is wrong. Instead we return a clear error
// to the engine and let the engine's metrics pick it up. See
// UNKNOWN-TYPE POLICY in the package doc.)
func (t *TypedSink) Write(ctx context.Context, event *plugin.Event) error {
	select {
	case <-t.ready:
	case <-ctx.Done():
		return ctx.Err()
	}
	if event == nil {
		return fmt.Errorf("typed sink: nil event")
	}
	reading, ok := event.Payload.(*SensorReading)
	if !ok {
		// Defensive: an unexpected payload type at the sink boundary
		// indicates a misconfigured chain. Return an error so the
		// engine counts it; do not panic.
		return fmt.Errorf("typed sink: payload is %T, expected *SensorReading", event.Payload)
	}
	if reading.Type == "" {
		// Pass-through from the classifier on an unknown topic. The
		// brief's policy: drop with error (counted as Errors in the
		// pipeline metrics). Documented at the package header.
		return fmt.Errorf("typed sink: drop event with empty Type from topic %q", reading.SourceTopic)
	}
	for _, r := range t.routes {
		if r.typ == reading.Type {
			return r.sink.Write(ctx, event)
		}
	}
	return fmt.Errorf("typed sink: no route for Type=%q", reading.Type)
}

// Close closes every downstream Sink in turn. The first error is
// returned; subsequent errors are not surfaced. Idempotent at the
// downstream-sink level (each *pkgsinkmqtt.Sink has its own
// closeOnce guard).
func (t *TypedSink) Close() error {
	var firstErr error
	for _, r := range t.routes {
		if err := r.sink.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Manifest returns a static manifest for the TypedSink. The
// plugin.PluginID is "mqtt-aggregator-typed" to make the demo's
// composite sink distinguishable from the underlying
// pkg/sink/mqtt in a metrics export. Tags include "router" so a
// metrics-driven UI can group composite vs primitive sinks.
func (t *TypedSink) Manifest() plugin.Manifest {
	return plugin.Manifest{
		PluginID:      "mqtt-aggregator-typed",
		PluginVersion: "0.1.0",
		Role:          plugin.RoleSink,
		InputType:     plugin.TypeScoredEvent,
		OutputType:    plugin.TypeNone,
		Tags:          []string{"mqtt", "router", "fan-out", "iot", "telemetry"},
	}
}

// Stats returns a SUM of the per-route Stats. The router has no
// own counters; this is the canonical "what did this composite
// sink actually do" view. Safe to call concurrently.
func (t *TypedSink) Stats() plugin.SinkStats {
	var total plugin.SinkStats
	for _, r := range t.routes {
		s := r.sink.Stats()
		total.EventsWritten += s.EventsWritten
		total.Dropped += s.Dropped
		total.Errors += s.Errors
	}
	return total
}
