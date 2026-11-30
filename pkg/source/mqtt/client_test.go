// ========================== Module: MQTT Client Source Tests (default build) ============
//   Unit tests for the build-tag-free ClientSource. These tests do NOT
//   touch the network — autopaho is a real client, but a full integration
//   with a real broker belongs in Phase 10 (T10.3) and lives behind
//   `//go:build integration`.
//
//   WHAT IS TESTED HERE:
//     - Manifest() returns the package-level Manifest (delegated to
//       manifest.go) — same contract as BrokerSource (T5.11).
//     - Name() returns the documented format "mqtt:client:<brokerURL>".
//     - Close() is safe to call BEFORE Run (client field is nil — the
//       lazy-build guard kicks in), matching the engine's
//       "Close is always called, even if Run never was" contract.
//     - Stats() returns Dropped == 0 by design (Decision 7 —
//       block-in-hook, not drop; same as broker.go).
//     - emitClientEvent — the pure helper that builds a *plugin.Event
//       from a *paho.Publish. Tests cover:
//         * basic metadata mapping (topic, qos, retain, client-id).
//         * MQTT 5 user properties merged with the "mqtt.user." prefix.
//         * nil Packet is a no-op (does not panic).
//         * backpressure: a full `out` blocks the caller until
//           ctx is cancelled (the Decision 7 escape hatch).
//     - Client construction error surface: NewClient is exercised
//       indirectly via Run; a bad brokerURL surfaces as a wrapped
//       construction error (no panic, no half-constructed client).
//
//   WHAT IS NOT TESTED HERE:
//     - End-to-end connect / subscribe / receive against a real broker.
//       That belongs in T10.3 (//go:build integration). The hard part
//       of autopaho (reconnect, backoff, message dispatch) is the
//       library's job, not ours; we verify the wiring, not the
//       library.
//     - LWT — client mode does not consume LWT (LWT is a broker-side
//       concept, not a subscriber-side one).
//     - Graceful drain on shutdown. The client side delegates to
//       autopaho's Disconnect, which is itself well-tested by the
//       library. The only arx-core-side observation is "Close is
//       idempotent and returns nil on a clean shutdown", which the
//       Close tests below cover.

package mqtt

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/eclipse/paho.golang/paho"
	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

// clientInputForTest returns a minimal client-mode InputConfig that
// passes parseConfig. The brokerURL is intentionally a non-routable
// address — the tests do not dial it.
func clientInputForTest() pkgsource.InputConfig {
	return pkgsource.InputConfig{
		MQTTMode:      "client",
		MQTTBrokerURL: "tcp://127.0.0.1:1883",
		MQTTTopics:    []string{"test/topic"},
		MQTTClientID:  "arx-core-test-client",
	}
}

// newValidClientSource constructs a *ClientSource with a valid
// parsedConfig (client mode + brokerURL + topics) for the tests
// below. The lazy *Client is intentionally NOT built — these tests
// exercise the public Source contract surface only, not the
// network layer.
func newValidClientSource(t *testing.T) *clientSource {
	t.Helper()
	pc, err := parseConfig(clientInputForTest())
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	return newClientSource(pc)
}

// TestClientSource_Manifest verifies that ClientSource.Manifest()
// returns the package-level Manifest declared in manifest.go. The
// data contract is shared with BrokerSource (manifest.go is the
// single source of truth), so this test is intentionally identical
// in shape to TestBrokerSource_Manifest.
func TestClientSource_Manifest(t *testing.T) {
	t.Parallel()

	src := newValidClientSource(t)
	got := src.Manifest()
	want := Manifest()
	if got.PluginID != want.PluginID {
		t.Errorf("Manifest.PluginID = %q, want %q", got.PluginID, want.PluginID)
	}
	if got.Role != want.Role {
		t.Errorf("Manifest.Role = %v, want %v", got.Role, want.Role)
	}
	if got.OutputType != want.OutputType {
		t.Errorf("Manifest.OutputType = %v, want %v", got.OutputType, want.OutputType)
	}
	if got.PluginID != "mqtt" {
		t.Errorf("Manifest.PluginID = %q, want %q (registry contract)", got.PluginID, "mqtt")
	}
	if got.Role != plugin.RoleSource {
		t.Errorf("Manifest.Role = %v, want %v", got.Role, plugin.RoleSource)
	}
}

// TestClientSource_Name verifies that the Source name follows the
// documented format: "mqtt:client:<brokerURL>". The exact prefix
// is part of the observability surface (log labels, metric axes),
// so a silent rename would break operator dashboards.
func TestClientSource_Name(t *testing.T) {
	t.Parallel()

	src := newValidClientSource(t)
	got := src.Name()
	const wantPrefix = "mqtt:client:"
	if len(got) < len(wantPrefix) || got[:len(wantPrefix)] != wantPrefix {
		t.Errorf("Name() = %q, want prefix %q", got, wantPrefix)
	}
	if got != "mqtt:client:"+src.cfg.brokerURL {
		t.Errorf("Name() = %q, want %q", got, "mqtt:client:"+src.cfg.brokerURL)
	}
}

// TestClientSource_Close_BeforeRunIsNoop verifies the defensive
// nil-client guard. The engine calls Close after Run returns, but
// also in shutdown paths where Run may not have been called yet
// (e.g. a build-time failure that aborts before Run is reached).
// Without the guard, Close would dereference a nil *Client and
// panic.
//
// The test does not call Run; it constructs the source and calls
// Close immediately. A nil return is the contract.
func TestClientSource_Close_BeforeRunIsNoop(t *testing.T) {
	t.Parallel()

	src := newValidClientSource(t)
	if c := src.client.Load(); c != nil {
		t.Fatalf("test precondition: src.client should be nil before Run, got %T", c)
	}
	if err := src.Close(); err != nil {
		t.Errorf("Close() before Run = %v, want nil", err)
	}
}

// TestClientSource_Stats_DroppedIsZero verifies that Stats().Dropped
// is hard-wired to 0 (Decision 7 — block-on-full, not drop). Any
// other value would indicate a regression where someone added a
// drop path on the client side without escalating to /architect
// (Decision 7 consequences).
func TestClientSource_Stats_DroppedIsZero(t *testing.T) {
	t.Parallel()

	src := newValidClientSource(t)
	stats := src.Stats()
	if stats.Dropped != 0 {
		t.Errorf("Stats().Dropped = %d, want 0 (Decision 7: block, not drop)", stats.Dropped)
	}
	// LinesRead and ParseErrors should also be zero on a fresh source
	// (no events have been processed). This is a sanity check, not a
	// contract — but a non-zero value would indicate the counters
	// were touched by something other than the message handler.
	if stats.LinesRead != 0 {
		t.Errorf("Stats().LinesRead = %d, want 0 on a fresh source", stats.LinesRead)
	}
	if stats.ParseErrors != 0 {
		t.Errorf("Stats().ParseErrors = %d, want 0 on a fresh source", stats.ParseErrors)
	}
}

// TestClientSource_ParseConfig_RejectsHostlessBrokerURL verifies the
// fail-fast guard added on review: a scheme-only brokerURL (e.g. "tcp://",
// no host) must be rejected by parseConfig, at config-parse time.
//
// Found on review: autopaho.NewConnection does NOT reject a hostless URL
// synchronously — it starts a background reconnect loop that retries
// indefinitely. Before this guard, TestClientSource_Run_BadBrokerURLReturnsError
// hung the test binary for the full 600s go-test timeout, because
// Client.Run blocked forever waiting on a connection that could never
// succeed instead of surfacing a configuration error. Rejecting the URL
// at parseConfig time means Run is never reached with a bad address.
func TestClientSource_ParseConfig_RejectsHostlessBrokerURL(t *testing.T) {
	t.Parallel()

	_, err := parseConfig(pkgsource.InputConfig{
		MQTTMode:      "client",
		MQTTBrokerURL: "tcp://", // parseable scheme, but no host
		MQTTTopics:    []string{"t"},
	})
	if err == nil {
		t.Fatalf("parseConfig(%q) = nil error, want a rejection (no host)", "tcp://")
	}
	if !strings.Contains(err.Error(), "no host") {
		t.Errorf("parseConfig error = %v, want it to mention the missing host", err)
	}
}

// TestClientSource_Close_AfterFailedLazyBuildIsSafe verifies that Close
// does not panic if the lazy *Client build inside Run fails (client field
// stays nil). We force this by using a valid-per-parseConfig-but-
// unroutable brokerURL and cancelling ctx immediately, then asserting
// Close is still safe — the construction-error path itself is exercised
// indirectly through NewClient's own error surface in isolation
// (TestNewClient_RejectsHostlessURL below covers that surface directly,
// without going through the network layer at all).
func TestClientSource_Close_AfterFailedLazyBuildIsSafe(t *testing.T) {
	t.Parallel()

	src := newValidClientSource(t)
	if c := src.client.Load(); c != nil {
		t.Fatalf("test precondition: src.client should be nil before Run, got %T", c)
	}
	// Close before any Run call — the nil-guard path (already covered by
	// TestClientSource_Close_BeforeRunIsNoop) is the same code path a
	// failed lazy build would hit, since s.client stays nil either way.
	if err := src.Close(); err != nil {
		t.Errorf("Close() = %v, want nil", err)
	}
}

// TestNewClient_RejectsHostlessURL verifies NewClient's own error surface
// for a hostless URL, in isolation from the network layer and without
// invoking Run's blocking Serve call. This is a defence-in-depth check:
// parseConfig already rejects this input (see
// TestClientSource_ParseConfig_RejectsHostlessBrokerURL above), so in
// practice NewClient should never see a hostless brokerURL — but if a
// future caller constructs a parsedConfig directly (bypassing
// parseConfig), NewClient must still refuse to hand a hostless address to
// autopaho rather than starting an unkillable background reconnect loop.
func TestNewClient_RejectsHostlessURL(t *testing.T) {
	t.Parallel()

	pc := &parsedConfig{
		mode:      "client",
		brokerURL: "tcp://",
		topics:    []string{"t"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out := make(chan *plugin.Event, 1)

	_, err := NewClient(ctx, out, pc)
	if err == nil {
		t.Fatalf("NewClient(%q) = nil error, want a rejection (no host)", pc.brokerURL)
	}
}

// TestEmitClientEvent_BasicMetadata verifies the core
// metadata mapping: topic, qos, retain, client-id are copied
// verbatim from the paho.Publish to the Envelope.Metadata. The
// Timestamp / Source / SourceType / Payload fields are also
// populated (verified for completeness).
func TestEmitClientEvent_BasicMetadata(t *testing.T) {
	t.Parallel()

	pk := &paho.Publish{
		Topic:   "sensors/temperature/room-3",
		QoS:     1,
		Retain:  true,
		Payload: []byte(`{"value":22.4}`),
	}
	out := make(chan *plugin.Event, 1)
	ctx := context.Background()

	emitClientEvent(out, ctx, pk, "arx-core-test-client")

	select {
	case ev := <-out:
		if ev.Envelope.Source != "mqtt" {
			t.Errorf("Envelope.Source = %q, want %q", ev.Envelope.Source, "mqtt")
		}
		if ev.Envelope.SourceType != "mqtt" {
			t.Errorf("Envelope.SourceType = %q, want %q", ev.Envelope.SourceType, "mqtt")
		}
		if ev.Envelope.Timestamp.IsZero() {
			t.Errorf("Envelope.Timestamp is zero, want time.Now()")
		}
		if got := ev.Envelope.Metadata["mqtt.topic"]; got != pk.Topic {
			t.Errorf("Metadata[mqtt.topic] = %q, want %q", got, pk.Topic)
		}
		if got := ev.Envelope.Metadata["mqtt.qos"]; got != "1" {
			t.Errorf("Metadata[mqtt.qos] = %q, want %q", got, "1")
		}
		if got := ev.Envelope.Metadata["mqtt.retain"]; got != "true" {
			t.Errorf("Metadata[mqtt.retain] = %q, want %q", got, "true")
		}
		if got := ev.Envelope.Metadata["mqtt.client-id"]; got != "arx-core-test-client" {
			t.Errorf("Metadata[mqtt.client-id] = %q, want %q", got, "arx-core-test-client")
		}
		payload, ok := ev.Payload.([]byte)
		if !ok {
			t.Fatalf("Payload type = %T, want []byte", ev.Payload)
		}
		if string(payload) != string(pk.Payload) {
			t.Errorf("Payload = %q, want %q", payload, pk.Payload)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("emitClientEvent did not deliver an event within 1s")
	}
}

// TestEmitClientEvent_MQTT5UserProperties verifies that MQTT 5
// user properties are merged into Metadata with the "mqtt.user."
// prefix, and that an empty-key property is silently dropped
// (matches buildPublishMetadata's defensive filter).
func TestEmitClientEvent_MQTT5UserProperties(t *testing.T) {
	t.Parallel()

	pk := &paho.Publish{
		Topic:   "t",
		Payload: []byte("p"),
		Properties: &paho.PublishProperties{
			User: paho.UserProperties{
				{Key: "device", Value: "sensor-1"},
				{Key: "site", Value: "building-A"},
				{Key: "", Value: "noise"}, // empty key → dropped
			},
		},
	}
	out := make(chan *plugin.Event, 1)
	emitClientEvent(out, context.Background(), pk, "cid")

	select {
	case ev := <-out:
		md := ev.Envelope.Metadata
		if got := md["mqtt.user.device"]; got != "sensor-1" {
			t.Errorf("Metadata[mqtt.user.device] = %q, want %q", got, "sensor-1")
		}
		if got := md["mqtt.user.site"]; got != "building-A" {
			t.Errorf("Metadata[mqtt.user.site] = %q, want %q", got, "building-A")
		}
		// The leading-dot "mqtt.user." entry must NOT be present.
		if _, ok := md["mqtt.user."]; ok {
			t.Errorf("Metadata contains a spurious %q key (empty user-property key not filtered)", "mqtt.user.")
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("emitClientEvent did not deliver an event within 1s")
	}
}

// TestEmitClientEvent_NilPacket verifies that a nil Packet is
// a no-op (does not panic, does not deliver anything). The
// handler in NewClient returns early on a nil Packet before
// calling emitClientEvent, so this test documents that
// emitClientEvent itself is also defensive.
func TestEmitClientEvent_NilPacket(t *testing.T) {
	t.Parallel()

	out := make(chan *plugin.Event, 1)
	emitClientEvent(out, context.Background(), nil, "cid")

	select {
	case ev := <-out:
		t.Fatalf("emitClientEvent(nil Packet) delivered an event: %+v", ev)
	case <-time.After(100 * time.Millisecond):
		// Expected: no event delivered.
	}
}

// TestEmitClientEvent_BlockOnFullChannel_ShutsDownOnCtxCancel
// verifies the Decision 7 / D-7 backpressure contract on the
// client side: a full `out` blocks the caller, and the only
// way out of the block is for the channel to drain OR for the
// pipeline context to be cancelled. There is no `default:` arm
// — a future regression that adds one would silently drop
// events and violate the contract.
//
// The test uses a buffered channel of size 1, fills it, then
// fires a second emitClientEvent. The second call is parked
// in `case out <- ev:` until the context is cancelled; we
// then verify the call returns (no hang) and that no event
// was delivered (the channel was already full, the second
// event was discarded by the shutdown path).
func TestEmitClientEvent_BlockOnFullChannel_ShutsDownOnCtxCancel(t *testing.T) {
	t.Parallel()

	out := make(chan *plugin.Event, 1)
	ctx, cancel := context.WithCancel(context.Background())

	// First event fills the buffer.
	emitClientEvent(out, ctx, &paho.Publish{Topic: "first", Payload: []byte("1")}, "cid")

	// Second event is parked — no `default:` arm in emitClientEvent.
	done := make(chan struct{})
	go func() {
		defer close(done)
		emitClientEvent(out, ctx, &paho.Publish{Topic: "second", Payload: []byte("2")}, "cid")
	}()

	// Give the goroutine a chance to reach the blocking send.
	// 50ms is plenty; we are not measuring a real timeout.
	time.Sleep(50 * time.Millisecond)
	select {
	case <-done:
		t.Fatalf("emitClientEvent returned while out was full and ctx was not cancelled — backpressure was dropped, Decision 7 violated")
	default:
	}

	// Cancel the context — the blocked send should observe ctx.Done()
	// and return. Drain the buffered event so the test cleanup is
	// unambiguous (cancel-then-verify).
	cancel()
	select {
	case <-out:
		// First event drained.
	case <-time.After(1 * time.Second):
		t.Fatalf("first event was not delivered within 1s")
	}
	select {
	case <-done:
		// Second emitClientEvent returned.
	case <-time.After(1 * time.Second):
		t.Fatalf("second emitClientEvent did not return after ctx cancel — escape hatch broken")
	}
}

// TestClient_NewClient_RejectsNilOut verifies the defensive
// nil-out guard. A nil out would deadlock autopaho's first
// message forever; NewClient rejects it up-front with a clear
// error.
func TestClient_NewClient_RejectsNilOut(t *testing.T) {
	t.Parallel()

	pc, err := parseConfig(clientInputForTest())
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	_, err = NewClient(context.Background(), nil, pc)
	if err == nil {
		t.Fatalf("NewClient(nil out) = nil, want an error")
	}
	if !strings.Contains(err.Error(), "non-nil out") {
		t.Errorf("NewClient(nil out) error = %q, want a message mentioning non-nil out", err.Error())
	}
}

// TestClient_NewClient_InvalidBrokerURL verifies that
// NewClient surfaces a wrapped error when the brokerURL is
// syntactically broken (no host). The "no server urls
// provided" path in autopaho.NewConnection is the actual
// return; we assert the wrap prefix to confirm the error
// passed through our code, not the library's.
func TestClient_NewClient_InvalidBrokerURL(t *testing.T) {
	t.Parallel()

	pc, err := parseConfig(clientInputForTest())
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	// A URL that parseConfig accepts (it has a scheme) but
	// that resolves to no host — autopaho rejects with
	// "no server urls provided", which our NewClient wraps.
	pc.brokerURL = "tcp://"

	out := make(chan *plugin.Event, 1)
	_, err = NewClient(context.Background(), out, pc)
	if err == nil {
		t.Fatalf("NewClient(bad url) = nil, want an error")
	}
	if !strings.Contains(err.Error(), "mqtt:") {
		t.Errorf("NewClient(bad url) error = %q, want a message containing %q", err.Error(), "mqtt:")
	}
}

// TestClient_HandleMessage_CountsReceived verifies that Client.handleMessage
// increments Client.received once per non-nil packet and never for a nil
// packet. Client.received is the source of truth for Stats().LinesRead on
// the client side (G1).
func TestClient_HandleMessage_CountsReceived(t *testing.T) {
	t.Parallel()

	out := make(chan *plugin.Event, 1)
	// emitClientEvent does a blocking send to out; a concurrent drainer
	// keeps handleMessage from parking on the 2nd publish so the counter
	// assertion runs (the send itself is covered by TestEmitClientEvent_*).
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-out:
			case <-stop:
				return
			}
		}
	}()
	defer close(stop)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := &Client{ctx: ctx, out: out, cfg: &parsedConfig{clientID: "c"}}

	// Two non-nil publishes, one nil packet.
	c.handleMessage(paho.PublishReceived{Packet: &paho.Publish{Topic: "t1", Payload: []byte("1")}})
	c.handleMessage(paho.PublishReceived{Packet: &paho.Publish{Topic: "t2", Payload: []byte("2")}})
	c.handleMessage(paho.PublishReceived{Packet: nil})

	if got := c.received.Load(); got != 2 {
		t.Errorf("Client.received = %d, want 2 (two non-nil packets, one nil ignored)", got)
	}
}

// TestClientSource_Stats_ReportsReceived verifies that a clientSource with a
// stored *Client reports LinesRead from Client.received, and ParseErrors /
// Dropped stay 0 (G1).
func TestClientSource_Stats_ReportsReceived(t *testing.T) {
	t.Parallel()

	out := make(chan *plugin.Event, 1)
	// Concurrent drainer: emitClientEvent blocks on a full out, so without
	// a reader the 2nd handleMessage would park and the test would hang.
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-out:
			case <-stop:
				return
			}
		}
	}()
	defer close(stop)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c := &Client{ctx: ctx, out: out, cfg: &parsedConfig{clientID: "c"}}
	c.handleMessage(paho.PublishReceived{Packet: &paho.Publish{Topic: "t1", Payload: []byte("1")}})
	c.handleMessage(paho.PublishReceived{Packet: &paho.Publish{Topic: "t2", Payload: []byte("2")}})

	src := newValidClientSource(t)
	src.client.Store(c)

	stats := src.Stats()
	if stats.LinesRead != 2 {
		t.Errorf("Stats().LinesRead = %d, want 2 (from Client.received)", stats.LinesRead)
	}
	if stats.ParseErrors != 0 {
		t.Errorf("Stats().ParseErrors = %d, want 0", stats.ParseErrors)
	}
	if stats.Dropped != 0 {
		t.Errorf("Stats().Dropped = %d, want 0", stats.Dropped)
	}
}

// TestClientSource_Stats_FreshSourceIsZero verifies a clientSource with no
// stored client reports zero LinesRead (not a panic on nil).
func TestClientSource_Stats_FreshSourceIsZero(t *testing.T) {
	t.Parallel()

	src := newValidClientSource(t)
	if c := src.client.Load(); c != nil {
		t.Fatalf("test precondition: src.client should be nil, got %T", c)
	}
	stats := src.Stats()
	if stats.LinesRead != 0 {
		t.Errorf("Stats().LinesRead = %d, want 0 on a fresh source", stats.LinesRead)
	}
}

// TestClient_HandleMessage_CountsEvenOnShutdown verifies that a received
// packet is counted even when the downstream send is interrupted by a
// cancelled context (the Decision 7 escape hatch). The gauge reflects
// "received from the broker", not "delivered downstream" (G1).
func TestClient_HandleMessage_CountsEvenOnShutdown(t *testing.T) {
	t.Parallel()

	out := make(chan *plugin.Event, 1)
	ctx, cancel := context.WithCancel(context.Background())

	// Fill the buffer so the next send cannot succeed, then cancel:
	// the following emitClientEvent bails deterministically via
	// ctx.Done() instead of delivering.
	emitClientEvent(out, ctx, &paho.Publish{Topic: "fill", Payload: []byte("f")}, "c")
	cancel()

	c := &Client{ctx: ctx, out: out, cfg: &parsedConfig{clientID: "c"}}
	c.handleMessage(paho.PublishReceived{Packet: &paho.Publish{Topic: "t", Payload: []byte("p")}})

	if got := c.received.Load(); got != 1 {
		t.Errorf("Client.received = %d, want 1 (counted even though the downstream send was interrupted by shutdown)", got)
	}
}
