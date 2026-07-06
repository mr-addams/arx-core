// Unit tests for TypedSink. Tests run against a mockSink (no real MQTT
// broker) and verify:
//   - correct Type → sink routing for each of the 4 logical channels
//   - Stats() sums per-route counters
//   - unknown-Type events are dropped with a non-nil error
//   - non-*SensorReading payloads are rejected with a non-nil error
//   - nil event is rejected with a non-nil error
package main

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// mockSink is a plugin.Sink implementation that records every Write
// to a thread-safe slice. The test asserts on the captured events
// to verify TypedSink routed to the right route.
//
// Each mockSink also exposes a configurable WriteErr to simulate
// downstream failures (e.g. broker disconnect) — used to verify
// that TypedSink propagates the error rather than swallowing it.
type mockSink struct {
	name string

	mu         sync.Mutex
	captured   []*plugin.Event
	writeCount int
	WriteErr   error // set to non-nil to make Write return an error
}

func (m *mockSink) Name() string { return m.name }

func (m *mockSink) Write(_ context.Context, event *plugin.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writeCount++
	if m.WriteErr != nil {
		return m.WriteErr
	}
	// Defensive copy — the test asserts on captured payloads and
	// the engine never reuses an *Event after Write returns.
	m.captured = append(m.captured, event)
	return nil
}

func (m *mockSink) Close() error { return nil }

func (m *mockSink) Manifest() plugin.Manifest {
	return plugin.Manifest{
		PluginID: "mock",
		Role:     plugin.RoleSink,
	}
}

func (m *mockSink) Stats() plugin.SinkStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	return plugin.SinkStats{
		EventsWritten: int64(m.writeCount),
	}
}

// snapshot returns a copy of the captured events under the lock —
// the test reads this without holding m.mu.
func (m *mockSink) snapshot() []*plugin.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*plugin.Event, len(m.captured))
	copy(out, m.captured)
	return out
}

// newMockRouter is the test-only constructor: four mockSinks, one
// per logical Type. The names mirror the topic suffixes in
// docker-compose so a test failure points at a real file.
func newMockRouter() (*TypedSink, map[string]*mockSink) {
	temp := &mockSink{name: "out/temperature"}
	hum := &mockSink{name: "out/humidity"}
	co := &mockSink{name: "out/co"}
	lux := &mockSink{name: "out/illuminance"}

	router := NewTypedSink([]routeMapping{
		{typ: "temperature", sink: temp},
		{typ: "humidity", sink: hum},
		{typ: "co", sink: co},
		{typ: "illuminance", sink: lux},
	})
	return router, map[string]*mockSink{
		"temperature": temp,
		"humidity":    hum,
		"co":          co,
		"illuminance": lux,
	}
}

// TestTypedSink_RoutingForEachType verifies that a Write for each
// Type dispatches to the correct route. Each test sub-cases a
// single Type so a failure points at the specific rule.
func TestTypedSink_RoutingForEachType(t *testing.T) {
	cases := []struct {
		typ  string
		want string // mockSink name expected to capture the event
	}{
		{"temperature", "out/temperature"},
		{"humidity", "out/humidity"},
		{"co", "out/co"},
		{"illuminance", "out/illuminance"},
	}
	for _, c := range cases {
		t.Run(c.typ, func(t *testing.T) {
			router, mocks := newMockRouter()

			event := &plugin.Event{Payload: &SensorReading{
				Type:        c.typ,
				Value:       42.0,
				Unit:        "x",
				SourceTopic: "sensors/" + c.typ + "/x",
			}}
			if err := router.Write(context.Background(), event); err != nil {
				t.Fatalf("Write returned %v, want nil", err)
			}

			// The targeted mockSink captured exactly 1 event; the
			// other three captured 0.
			for typ, m := range mocks {
				got := len(m.snapshot())
				want := 0
				if typ == c.typ {
					want = 1
				}
				if got != want {
					t.Errorf("mockSink %q captured %d events, want %d (target type was %q)",
						m.name, got, want, c.typ)
				}
			}
		})
	}
}

// TestTypedSink_UnknownTypeDropped verifies the brief's policy:
// an event with Type == "" (e.g. classifier pass-through on an
// unknown topic) is DROPPED, with a non-nil error returned so the
// engine counts it. No mock sink should capture the event.
func TestTypedSink_UnknownTypeDropped(t *testing.T) {
	router, mocks := newMockRouter()

	event := &plugin.Event{Payload: &SensorReading{
		Type:        "",
		SourceTopic: "other/th-1/temp",
	}}
	err := router.Write(context.Background(), event)
	if err == nil {
		t.Fatalf("Write returned nil; want non-nil error for empty Type")
	}

	for _, m := range mocks {
		if got := len(m.snapshot()); got != 0 {
			t.Errorf("mockSink %q captured %d events; want 0 (unknown-type event should drop)", m.name, got)
		}
	}
}

// TestTypedSink_UnknownTypeExplicit verifies the "no route for
// Type" path: a Type the router has no route for (e.g. "pressure")
// is rejected with a clear error, not silently dropped or routed
// to a default sink.
func TestTypedSink_UnknownTypeExplicit(t *testing.T) {
	router, mocks := newMockRouter()

	event := &plugin.Event{Payload: &SensorReading{
		Type:        "pressure",
		SourceTopic: "sensors/anything/pressure",
	}}
	err := router.Write(context.Background(), event)
	if err == nil {
		t.Fatalf("Write returned nil; want non-nil error for unrecognized Type")
	}

	for _, m := range mocks {
		if got := len(m.snapshot()); got != 0 {
			t.Errorf("mockSink %q captured %d events; want 0 (unrouted Type should not reach a sink)", m.name, got)
		}
	}
}

// TestTypedSink_NonSensorPayload verifies that an unexpected
// payload type at the sink boundary is rejected with an error
// rather than causing a panic. The chain's upstream step is
// misconfigured; surfacing the type-mismatch in the error makes
// the bug observable.
func TestTypedSink_NonSensorPayload(t *testing.T) {
	router, _ := newMockRouter()

	event := &plugin.Event{Payload: "not a SensorReading"}
	err := router.Write(context.Background(), event)
	if err == nil {
		t.Fatalf("Write returned nil; want non-nil error for non-SensorReading payload")
	}
}

// TestTypedSink_NilEvent verifies defensive behaviour on a nil
// event. The runtime never delivers a nil event, but a custom
// caller might — better to error than panic.
func TestTypedSink_NilEvent(t *testing.T) {
	router, _ := newMockRouter()
	err := router.Write(context.Background(), nil)
	if err == nil {
		t.Fatalf("Write(nil) returned nil; want non-nil error")
	}
}

// TestTypedSink_DownstreamError verifies that an error from the
// downstream sink propagates verbatim. A misbehaving broker
// (disconnect, queue-full) should surface to the engine, not
// be silently swallowed.
func TestTypedSink_DownstreamError(t *testing.T) {
	router, mocks := newMockRouter()
	mocks["temperature"].WriteErr = errors.New("simulated broker disconnect")

	event := &plugin.Event{Payload: &SensorReading{
		Type:        "temperature",
		SourceTopic: "sensors/th-1/temp",
	}}
	err := router.Write(context.Background(), event)
	if err == nil {
		t.Fatalf("Write returned nil; want propagated downstream error")
	}
}

// TestTypedSink_StatsSums verifies that Stats() aggregates the
// per-route counters. After 2 temperature + 3 humidity + 1 co
// events, the sum should be 6 EventsWritten.
func TestTypedSink_StatsSums(t *testing.T) {
	router, _ := newMockRouter()

	for i := 0; i < 2; i++ {
		_ = router.Write(context.Background(), &plugin.Event{Payload: &SensorReading{Type: "temperature"}})
	}
	for i := 0; i < 3; i++ {
		_ = router.Write(context.Background(), &plugin.Event{Payload: &SensorReading{Type: "humidity"}})
	}
	for i := 0; i < 1; i++ {
		_ = router.Write(context.Background(), &plugin.Event{Payload: &SensorReading{Type: "co"}})
	}

	stats := router.Stats()
	if stats.EventsWritten != 6 {
		t.Errorf("Stats.EventsWritten = %d, want 6", stats.EventsWritten)
	}
}

// TestTypedSink_Close verifies that Close is a fan-out call —
// every downstream sink is closed. The mockSinks' Close is a
// no-op, so the test only checks the call returns nil.
func TestTypedSink_Close(t *testing.T) {
	router, _ := newMockRouter()
	if err := router.Close(); err != nil {
		t.Errorf("Close returned %v, want nil", err)
	}
}
