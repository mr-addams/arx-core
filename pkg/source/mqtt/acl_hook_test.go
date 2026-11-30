// ========================== Module: ACL Hook Tests (build-tagged) ========================
//   Unit tests for the build-tag-gated aclHook defined in acl_hook.go.
//
//   WHY BUILD TAG:
//     These tests import github.com/mochi-mqtt/server/v2 (to construct a
//     *mochimqtt.Client and packets.Packet) so they must live behind the
//     same `with_mqtt_broker` build tag as the file under test (Decision 5).
//
//   WHAT IS TESTED HERE:
//     - Provides() returns true for the four hook constants we override
//       (authenticate, ACL, connect, publish), and false for everything else.
//     - OnACLCheck delegates to ACLChecker.CheckSubscribe/CheckPublish based
//       on the `write` discriminator (Decision 3 — real ACL path).
//     - OnConnectAuthenticate returns true when no Authenticator is supplied
//       (Decision 4 — no product policy in arx-core), and delegates
//       to a custom Authenticator when one is supplied.
//     - OnConnect enforces a per-remote connection-rate limit (TD-07 / D-9).
//     - rateBucket's window-reset behaviour: a second window does not
//       carry over the count from the previous window.
//     - OnPublish (T5.6): emits *plugin.Event with the expected Envelope
//       shape, merges MQTT 5 user properties into Metadata, blocks on a
//       full destination channel, and returns ctx.Err() on shutdown
//       (D-7 block-in-hook backpressure contract).
//
//   WHAT IS NOT TESTED HERE:
//     End-to-end SUBACK vs Disconnect behaviour with a real network
//     client, and full pipeline delivery of an Event through
//     pkg/source.Merge into a sink. Those are integration-level
//     (Task 10.1 and Phase 8). Here we test the hook surface
//     directly, which is the contract T10.1 will exercise indirectly.

//go:build with_mqtt_broker

package mqtt

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mochimqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// recordingACL is a test double that captures every CheckPublish/CheckSubscribe
// call so tests can assert on the call sequence and arguments. The
// publishAllow / subscribeAllow fields control the return values.
type recordingACL struct {
	mu             sync.Mutex
	calls          []aclCall
	publishAllow   bool
	subscribeAllow bool
}

type aclCall struct {
	clientID string
	topic    string
	publish  bool
}

func (a *recordingACL) CheckPublish(clientID, topic string) bool {
	a.mu.Lock()
	a.calls = append(a.calls, aclCall{clientID: clientID, topic: topic, publish: true})
	a.mu.Unlock()
	return a.publishAllow
}

func (a *recordingACL) CheckSubscribe(clientID, topic string) bool {
	a.mu.Lock()
	a.calls = append(a.calls, aclCall{clientID: clientID, topic: topic, publish: false})
	a.mu.Unlock()
	return a.subscribeAllow
}

func (a *recordingACL) snapshot() []aclCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]aclCall, len(a.calls))
	copy(out, a.calls)
	return out
}

// recordingAuth captures Authenticate calls and returns a configured verdict.
type recordingAuth struct {
	mu    sync.Mutex
	calls []authCall
	allow bool
}

type authCall struct {
	clientID string
	username string
	password []byte
}

func (a *recordingAuth) Authenticate(clientID, username string, password []byte) bool {
	a.mu.Lock()
	a.calls = append(a.calls, authCall{clientID: clientID, username: username, password: append([]byte(nil), password...)})
	a.mu.Unlock()
	return a.allow
}

func (a *recordingAuth) snapshot() []authCall {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]authCall, len(a.calls))
	copy(out, a.calls)
	return out
}

// newClient is a tiny test helper that builds a *mochimqtt.Client with the
// given id and remote address. The fields not relevant to the unit tests
// (Properties, State, etc.) are left zero-valued — the hook only reads
// cl.ID, cl.Net.Remote, and cl.Properties.Username.
func newClient(id, remote string) *mochimqtt.Client {
	return &mochimqtt.Client{
		ID: id,
		Net: mochimqtt.ClientConnection{
			Remote: remote,
		},
	}
}

// ============================================================================
// Provides — library dispatch contract
// ============================================================================

func TestACLHook_Provides(t *testing.T) {
	h := newACLHook(nil, nil, 0, nil, nil)
	if !h.Provides(mochimqtt.OnConnectAuthenticate) {
		t.Error("Provides(OnConnectAuthenticate) = false, want true")
	}
	if !h.Provides(mochimqtt.OnACLCheck) {
		t.Error("Provides(OnACLCheck) = false, want true")
	}
	if !h.Provides(mochimqtt.OnConnect) {
		t.Error("Provides(OnConnect) = false, want true")
	}
	// T5.6: hook now also claims OnPublish so the library invokes our
	// per-publish Event emitter. The dedicated sanity test below
	// (TestACLHook_Provides_IncludesOnPublish) is the focused
	// assertion — here we only verify the four we override.
	if !h.Provides(mochimqtt.OnPublish) {
		t.Error("Provides(OnPublish) = false, want true (T5.6)")
	}
	// Sanity: an unrelated hook constant must not be claimed.
	if h.Provides(mochimqtt.OnDisconnect) {
		t.Error("Provides(OnDisconnect) = true, want false")
	}
}

// ============================================================================
// ACL delegation — Decision 3 real-ACL-path
// ============================================================================

func TestACLHook_OnACLCheck_DelegatesToACLChecker(t *testing.T) {
	// subscribeAllow=false (default) → SUBSCRIBE denied.
	// publishAllow=true → PUBLISH allowed.
	acl := &recordingACL{publishAllow: true}
	h := newACLHook(nil, acl, 0, nil, nil)
	cl := newClient("client-1", "10.0.0.1:1234")

	// SUBSCRIBE path (write == false) must call CheckSubscribe and return
	// the ACLChecker's verdict — this is the path that realises Decision 3.
	if h.OnACLCheck(cl, "sensors/+/temp", false) {
		t.Error("OnACLCheck(write=false) returned true with subscribeAllow=false; want false")
	}
	// PUBLISH path (write == true) must call CheckPublish and return its
	// verdict.
	if !h.OnACLCheck(cl, "sensors/+/temp", true) {
		t.Error("OnACLCheck(write=true) returned false with publishAllow=true; want true")
	}

	calls := acl.snapshot()
	if len(calls) != 2 {
		t.Fatalf("expected 2 ACL calls, got %d: %+v", len(calls), calls)
	}
	if calls[0].publish || calls[0].clientID != "client-1" || calls[0].topic != "sensors/+/temp" {
		t.Errorf("first call should be SUBSCRIBE: %+v", calls[0])
	}
	if !calls[1].publish || calls[1].clientID != "client-1" || calls[1].topic != "sensors/+/temp" {
		t.Errorf("second call should be PUBLISH: %+v", calls[1])
	}
}

// TestACLHook_OnACLCheck_NilACLDefaultsToIngestOnly is the critical
// Decision-3 acceptance assertion in unit form: with acl==nil the hook must
// fall back to DefaultIngestOnlyACL, so SUBSCRIBE is always rejected and
// PUBLISH is always allowed. This is what guarantees that
// `NewBroker(cfg, nil, nil)` produces a broker that does not allow
// exfiltration via subscribe (Decision 3's threat model).
func TestACLHook_OnACLCheck_NilACLDefaultsToIngestOnly(t *testing.T) {
	h := newACLHook(nil, nil, 0, nil, nil) // acl == nil → DefaultIngestOnlyACL
	cl := newClient("client-1", "10.0.0.1:1234")

	if h.OnACLCheck(cl, "sensors/+/temp", false) {
		t.Error("nil ACL must reject SUBSCRIBE (ingest-only contract)")
	}
	if !h.OnACLCheck(cl, "sensors/+/temp", true) {
		t.Error("nil ACL must allow PUBLISH (default policy)")
	}
	if h.OnACLCheck(cl, "$SYS/broker/clients/total", false) {
		t.Error("nil ACL must reject SUBSCRIBE for $SYS topics too")
	}
	if h.OnACLCheck(cl, "", false) {
		t.Error("nil ACL must reject SUBSCRIBE for empty topic filter")
	}
}

// ============================================================================
// Auth — Decision 4 (no product policy in arx-core)
// ============================================================================

func TestACLHook_OnConnectAuthenticate_NilAuthAllows(t *testing.T) {
	h := newACLHook(nil, nil, 0, nil, nil)
	cl := newClient("client-1", "10.0.0.1:1234")
	if !h.OnConnectAuthenticate(cl, packets.Packet{}) {
		t.Error("nil Authenticator must return true (no product policy)")
	}
}

func TestACLHook_OnConnectAuthenticate_Delegates(t *testing.T) {
	auth := &recordingAuth{allow: true}
	h := newACLHook(auth, nil, 0, nil, nil)
	cl := newClient("client-1", "10.0.0.1:1234")
	cl.Properties.Username = []byte("alice")
	pk := packets.Packet{}
	pk.Connect.Password = []byte("hunter2")

	if !h.OnConnectAuthenticate(cl, pk) {
		t.Error("OnConnectAuthenticate returned false with auth.allow=true")
	}

	calls := auth.snapshot()
	if len(calls) != 1 {
		t.Fatalf("expected 1 auth call, got %d", len(calls))
	}
	if calls[0].clientID != "client-1" || calls[0].username != "alice" || string(calls[0].password) != "hunter2" {
		t.Errorf("auth call payload mismatch: %+v", calls[0])
	}

	// Now flip the Authenticator to deny and confirm the hook returns false.
	auth.allow = false
	if h.OnConnectAuthenticate(cl, pk) {
		t.Error("OnConnectAuthenticate returned true with auth.allow=false")
	}
}

// ============================================================================
// OnConnect rate limit — TD-07 (Decision 9)
// ============================================================================

func TestACLHook_OnConnect_RateLimit(t *testing.T) {
	const limit = 3
	h := newACLHook(nil, nil, limit, nil, nil)
	cl := newClient("client-1", "10.0.0.1:1234")

	// The first `limit` connect attempts in the same second must succeed.
	for i := 0; i < limit; i++ {
		if err := h.OnConnect(cl, packets.Packet{}); err != nil {
			t.Errorf("OnConnect #%d: unexpected error %v", i+1, err)
		}
	}
	// The next one in the same second must be rejected.
	if err := h.OnConnect(cl, packets.Packet{}); err == nil {
		t.Error("OnConnect over rate limit: expected error, got nil")
	}
}

func TestACLHook_OnConnect_RateLimitIsPerRemote(t *testing.T) {
	const limit = 1
	h := newACLHook(nil, nil, limit, nil, nil)

	clA := newClient("a", "10.0.0.1:1234")
	clB := newClient("b", "10.0.0.2:5678")

	// A's first connect: allowed.
	if err := h.OnConnect(clA, packets.Packet{}); err != nil {
		t.Fatalf("A #1: %v", err)
	}
	// A's second connect in the same second: denied.
	if err := h.OnConnect(clA, packets.Packet{}); err == nil {
		t.Error("A #2 over limit: expected error")
	}
	// B is a different remote — must NOT be affected by A's bucket.
	if err := h.OnConnect(clB, packets.Packet{}); err != nil {
		t.Errorf("B #1 unexpectedly rate-limited: %v", err)
	}
}

func TestACLHook_OnConnect_RateLimitResetsAfterWindow(t *testing.T) {
	const limit = 1
	h := newACLHook(nil, nil, limit, nil, nil)
	cl := newClient("client-1", "10.0.0.1:1234")

	// First call fills the bucket.
	if err := h.OnConnect(cl, packets.Packet{}); err != nil {
		t.Fatalf("first: %v", err)
	}
	// Second call is denied within the same second.
	if err := h.OnConnect(cl, packets.Packet{}); err == nil {
		t.Fatal("expected rate-limit error within window")
	}
	// Wait just over a second so the bucket window expires.
	time.Sleep(1100 * time.Millisecond)
	if err := h.OnConnect(cl, packets.Packet{}); err != nil {
		t.Errorf("post-window call should be allowed: %v", err)
	}
}

func TestACLHook_OnConnect_ZeroLimitIsNoOp(t *testing.T) {
	// Zero limit must NOT block — it is the documented "disable per-remote
	// rate limit" knob. Global MaximumClients is still enforced by the
	// library itself (server.go:419).
	h := newACLHook(nil, nil, 0, nil, nil)
	cl := newClient("client-1", "10.0.0.1:1234")
	for i := 0; i < 1000; i++ {
		if err := h.OnConnect(cl, packets.Packet{}); err != nil {
			t.Fatalf("zero-limit should not block: call #%d err=%v", i+1, err)
		}
	}
}

func TestACLHook_OnConnect_EmptyRemoteSkipsLimit(t *testing.T) {
	// Empty remote is a defensive escape hatch (inline client / tests).
	// The hook must not panic and must not block.
	h := newACLHook(nil, nil, 1, nil, nil)
	cl := newClient("inline", "")
	for i := 0; i < 10; i++ {
		if err := h.OnConnect(cl, packets.Packet{}); err != nil {
			t.Errorf("empty remote must skip limit: call #%d err=%v", i+1, err)
		}
	}
}

// ============================================================================
// rateBucket — focused unit test for the window-reset logic
// ============================================================================

func TestRateBucket_AllowsUpToLimitThenDenies(t *testing.T) {
	b := &rateBucket{}
	const limit = 5
	for i := 0; i < limit; i++ {
		if !b.allow(limit) {
			t.Errorf("call #%d: expected allow", i+1)
		}
	}
	if b.allow(limit) {
		t.Error("call over limit: expected deny")
	}
}

func TestRateBucket_WindowReset(t *testing.T) {
	b := &rateBucket{}
	const limit = 1
	if !b.allow(limit) {
		t.Fatal("first call should allow")
	}
	if b.allow(limit) {
		t.Fatal("second call in same window should deny")
	}
	// Force the bucket into a new window by directly advancing the timestamp.
	b.windowStart.Store(time.Now().Unix() - 1)
	if !b.allow(limit) {
		t.Error("post-window call should allow")
	}
}

// ============================================================================
// Concurrency — the rate-limit path is on the hot handshake path. A
// correctness regression here would not show up in single-threaded tests.
// ============================================================================

func TestACLHook_OnConnect_RateLimitConcurrent(t *testing.T) {
	const (
		limit      = 50
		goroutines = 200
	)
	h := newACLHook(nil, nil, limit, nil, nil)
	cl := newClient("client-1", "10.0.0.1:1234")

	var allowed atomic.Int64
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			if err := h.OnConnect(cl, packets.Packet{}); err == nil {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()

	got := int(allowed.Load())
	if got != limit {
		t.Errorf("expected exactly %d allowed in one window, got %d", limit, got)
	}
}

// ============================================================================
// OnPublish — T5.6 / Decision 7 (block-in-hook backpressure)
// ============================================================================
//
// These tests exercise the OnPublish path that delivers an *plugin.Event
// into the pipeline. They cover:
//   - the Event structure (Envelope fields, Metadata keys, Payload type)
//   - MQTT 5 user-property merge into Metadata (D-6 / Decision 6)
//   - Provides() declaring OnPublish (so the library actually calls us)
//   - blocking send on a full channel (D-7 contract: no default arm)
//   - ctx-cancellation escape hatch (D-7 shutdown contract)
//   - nil-output-channel defensive error
//
// We construct a minimal *mochimqtt.Client and a packets.Packet directly
// (no real broker, no real network) — the hook is a plain function over
// those two arguments. The "real" library glue is covered by the
// integration tests in Phase 10.

// publishClient is a small helper that produces a *mochimqtt.Client for
// the OnPublish tests. The fields that OnPublish actually reads are
// cl.ID; cl.Net is left zero-valued because OnPublish does not consult
// it.
func publishClient(id string) *mochimqtt.Client {
	return &mochimqtt.Client{ID: id}
}

// publishPacket builds a PUBLISH packets.Packet with the given topic,
// payload, QoS, retain, and user properties. We use FixedHeader.Type =
// packets.Publish because the library sets that field on real packets
// (server.go:668 processPacket). The test does not exercise the
// library's packet parser — it goes straight to OnPublish — so the
// FixedHeader.Type is informational only.
func publishPacket(topic string, payload []byte, qos byte, retain bool, userProps []packets.UserProperty) packets.Packet {
	pk := packets.Packet{
		FixedHeader: packets.FixedHeader{
			Type:      packets.Publish,
			Qos:       qos,
			Retain:    retain,
			Remaining: len(payload),
		},
		TopicName: topic,
		Payload:   payload,
		Properties: packets.Properties{
			User: userProps,
		},
	}
	return pk
}

func TestACLHook_Provides_IncludesOnPublish(t *testing.T) {
	h := newACLHook(nil, nil, 0, nil, nil)
	if !h.Provides(mochimqtt.OnPublish) {
		t.Error("Provides(OnPublish) = false, want true (T5.6 — hook must claim OnPublish so the library calls it)")
	}
}

func TestACLHook_OnPublish_EmitsEventWithExpectedShape(t *testing.T) {
	out := make(chan *plugin.Event, 1)
	h := newACLHook(nil, nil, 0, out, context.Background())
	cl := publishClient("client-42")
	pk := publishPacket("sensors/temp", []byte("21.5"), 1, false, nil)

	returned, err := h.OnPublish(cl, pk)
	if err != nil {
		t.Fatalf("OnPublish returned unexpected error: %v", err)
	}
	if returned.TopicName != pk.TopicName || !bytes.Equal(returned.Payload, pk.Payload) {
		t.Errorf("OnPublish mutated the packet: got %+v, want %+v", returned, pk)
	}

	select {
	case ev := <-out:
		if ev == nil {
			t.Fatal("OnPublish emitted a nil event")
		}
		if ev.Source != "mqtt" || ev.SourceType != "mqtt" {
			t.Errorf("Envelope.Source/SourceType = (%q,%q), want (\"mqtt\",\"mqtt\")", ev.Source, ev.SourceType)
		}
		if ev.Stream != "" {
			t.Errorf("Envelope.Stream = %q, want empty (engine fills it)", ev.Stream)
		}
		if ev.Timestamp.IsZero() {
			t.Error("Envelope.Timestamp is zero, want time.Now() at OnPublish time")
		}
		payload, ok := ev.Payload.([]byte)
		if !ok {
			t.Fatalf("Event.Payload is %T, want []byte", ev.Payload)
		}
		if !bytes.Equal(payload, pk.Payload) {
			t.Errorf("Event.Payload = %q, want %q", payload, pk.Payload)
		}
		// Required metadata keys (T5.6 brief).
		if got := ev.Metadata["mqtt.topic"]; got != "sensors/temp" {
			t.Errorf("Metadata[mqtt.topic] = %q, want \"sensors/temp\"", got)
		}
		if got := ev.Metadata["mqtt.client-id"]; got != "client-42" {
			t.Errorf("Metadata[mqtt.client-id] = %q, want \"client-42\"", got)
		}
		if got := ev.Metadata["mqtt.qos"]; got != "1" {
			t.Errorf("Metadata[mqtt.qos] = %q, want \"1\"", got)
		}
		if got := ev.Metadata["mqtt.retain"]; got != "false" {
			t.Errorf("Metadata[mqtt.retain] = %q, want \"false\"", got)
		}
	case <-time.After(time.Second):
		t.Fatal("OnPublish did not emit an event within 1s")
	}
}

func TestACLHook_OnPublish_RetainIsTrueWhenSet(t *testing.T) {
	out := make(chan *plugin.Event, 1)
	h := newACLHook(nil, nil, 0, out, context.Background())
	cl := publishClient("c")
	pk := publishPacket("t", []byte("p"), 0, true, nil)
	if _, err := h.OnPublish(cl, pk); err != nil {
		t.Fatalf("OnPublish: %v", err)
	}
	ev := <-out
	if got := ev.Metadata["mqtt.retain"]; got != "true" {
		t.Errorf("Metadata[mqtt.retain] = %q, want \"true\"", got)
	}
}

func TestACLHook_OnPublish_MergesMQTT5UserProperties(t *testing.T) {
	out := make(chan *plugin.Event, 1)
	h := newACLHook(nil, nil, 0, out, context.Background())
	cl := publishClient("c")
	up := []packets.UserProperty{
		{Key: "device-id", Val: "abc-123"},
		{Key: "site", Val: "warehouse-1"},
	}
	pk := publishPacket("t", []byte("p"), 0, false, up)
	if _, err := h.OnPublish(cl, pk); err != nil {
		t.Fatalf("OnPublish: %v", err)
	}
	ev := <-out
	if got := ev.Metadata["mqtt.user.device-id"]; got != "abc-123" {
		t.Errorf("Metadata[mqtt.user.device-id] = %q, want \"abc-123\"", got)
	}
	if got := ev.Metadata["mqtt.user.site"]; got != "warehouse-1" {
		t.Errorf("Metadata[mqtt.user.site] = %q, want \"warehouse-1\"", got)
	}
}

func TestACLHook_OnPublish_SkipsEmptyUserPropertyKey(t *testing.T) {
	// Defensive: a real broker should never produce an empty Key, but
	// if one slips through we must not produce a leading-dot
	// "mqtt.user." entry that pollutes downstream metadata. Such
	// entries would also fail any strict key-pattern validation the
	// decode-processor might add later.
	out := make(chan *plugin.Event, 1)
	h := newACLHook(nil, nil, 0, out, context.Background())
	cl := publishClient("c")
	up := []packets.UserProperty{
		{Key: "", Val: "ignored"},
		{Key: "real", Val: "kept"},
	}
	pk := publishPacket("t", []byte("p"), 0, false, up)
	if _, err := h.OnPublish(cl, pk); err != nil {
		t.Fatalf("OnPublish: %v", err)
	}
	ev := <-out
	if _, ok := ev.Metadata["mqtt.user."]; ok {
		t.Error("empty Key produced a leading-dot entry mqtt.user.")
	}
	if got := ev.Metadata["mqtt.user.real"]; got != "kept" {
		t.Errorf("Metadata[mqtt.user.real] = %q, want \"kept\"", got)
	}
}

func TestACLHook_OnPublish_BlocksOnFullChannel(t *testing.T) {
	// D-7 / Decision 7: the send has NO `default:` arm, so a full
	// destination channel blocks the calling goroutine. We verify
	// that the call does not return until a consumer drains the
	// channel.
	out := make(chan *plugin.Event) // unbuffered — guaranteed full
	h := newACLHook(nil, nil, 0, out, context.Background())
	cl := publishClient("c")
	pk := publishPacket("t", []byte("p"), 0, false, nil)

	done := make(chan struct{})
	go func() {
		if _, err := h.OnPublish(cl, pk); err != nil {
			t.Errorf("OnPublish returned error while blocked: %v", err)
		}
		close(done)
	}()

	// The OnPublish goroutine should still be blocked — neither
	// `done` should be closed yet, nor should OnPublish have returned.
	select {
	case <-done:
		t.Fatal("OnPublish returned while the channel was full (no block)")
	case <-time.After(50 * time.Millisecond):
		// Expected: still blocked.
	}

	// Drain the channel — OnPublish should now return.
	ev := <-out
	if ev == nil {
		t.Fatal("emitted nil event")
	}
	select {
	case <-done:
		// Expected: OnPublish unblocks and returns.
	case <-time.After(time.Second):
		t.Fatal("OnPublish did not unblock after the channel was drained")
	}
}

func TestACLHook_OnPublish_ReturnsCtxErrOnShutdown(t *testing.T) {
	// D-7 shutdown contract: when the run-context is cancelled while
	// we are blocked on a full channel, the hook returns ctx.Err() to
	// the broker so the publisher goroutine unblocks and the broker
	// can drop the packet cleanly.
	out := make(chan *plugin.Event) // unbuffered — guaranteed full
	ctx, cancel := context.WithCancel(context.Background())
	h := newACLHook(nil, nil, 0, out, ctx)
	cl := publishClient("c")
	pk := publishPacket("t", []byte("p"), 0, false, nil)

	type result struct {
		err error
	}
	resCh := make(chan result, 1)
	go func() {
		_, err := h.OnPublish(cl, pk)
		resCh <- result{err: err}
	}()

	// Confirm we are blocked first.
	time.Sleep(50 * time.Millisecond)
	select {
	case r := <-resCh:
		t.Fatalf("OnPublish returned prematurely: %+v", r)
	default:
	}

	// Cancel the context — the blocked select should pick the
	// ctx.Done() arm and return ctx.Err().
	cancel()
	select {
	case r := <-resCh:
		if r.err == nil {
			t.Error("OnPublish returned nil error on ctx cancel; want non-nil")
		}
	case <-time.After(time.Second):
		t.Fatal("OnPublish did not return after ctx cancel")
	}
}

func TestACLHook_OnPublish_RejectsNilOutputChannel(t *testing.T) {
	// Defensive contract: if a host somehow constructs the hook
	// without an output channel (e.g. a test that exercises the
	// constructor in isolation), OnPublish must surface a clear
	// error rather than panic on a nil-channel send.
	h := newACLHook(nil, nil, 0, nil, context.Background())
	cl := publishClient("c")
	pk := publishPacket("t", []byte("p"), 0, false, nil)

	_, err := h.OnPublish(cl, pk)
	if err == nil {
		t.Fatal("OnPublish with nil out returned nil; want error")
	}
}

func TestACLHook_OnPublish_NilContextDefaultsToBackground(t *testing.T) {
	// Defensive: a nil ctx passed to newACLHook must be replaced by
	// context.Background so the first ctx.Done() evaluation does not
	// panic. The hook should behave normally for a successful send.
	out := make(chan *plugin.Event, 1)
	h := newACLHook(nil, nil, 0, out, nil)
	cl := publishClient("c")
	pk := publishPacket("t", []byte("p"), 0, false, nil)
	if _, err := h.OnPublish(cl, pk); err != nil {
		t.Fatalf("OnPublish with nil-ctx replaced by Background returned error: %v", err)
	}
	select {
	case <-out:
		// Expected: event arrived.
	case <-time.After(time.Second):
		t.Fatal("OnPublish did not emit with Background ctx")
	}
}

// TestACLHook_Received_CountsPublishAndWill verifies that aclHook.received
// counts every packet that reaches emit — both OnPublish and OnWillSent —
// so Stats().LinesRead reflects all received packets (G1).
func TestACLHook_Received_CountsPublishAndWill(t *testing.T) {
	// Buffer 3: the test does 3 sends (2× OnPublish + 1× OnWillSent)
	// and never drains, so a smaller buffer would block the 3rd send
	// forever on a non-cancellable Background ctx.
	out := make(chan *plugin.Event, 3)
	h := newACLHook(nil, nil, 0, out, context.Background())
	cl := publishClient("c")

	if _, err := h.OnPublish(cl, publishPacket("t1", []byte("1"), 0, false, nil)); err != nil {
		t.Fatalf("OnPublish: %v", err)
	}
	if _, err := h.OnPublish(cl, publishPacket("t2", []byte("2"), 0, false, nil)); err != nil {
		t.Fatalf("OnPublish: %v", err)
	}
	h.OnWillSent(cl, publishPacket("will", []byte("w"), 0, false, nil))

	if got := h.received.Load(); got != 3 {
		t.Errorf("aclHook.received = %d, want 3 (two publishes + one LWT)", got)
	}
}

// TestACLHook_Received_NilOutCountsNothing verifies that a nil out channel
// counts nothing — the increment is guarded by h.out != nil, so "received"
// reflects packets that actually reached the send path (G1).
func TestACLHook_Received_NilOutCountsNothing(t *testing.T) {
	h := newACLHook(nil, nil, 0, nil, context.Background())
	cl := publishClient("c")

	if _, err := h.OnPublish(cl, publishPacket("t", []byte("p"), 0, false, nil)); err == nil {
		t.Fatal("OnPublish with nil out should return an error")
	}

	if got := h.received.Load(); got != 0 {
		t.Errorf("aclHook.received = %d, want 0 (nil out never reaches the increment)", got)
	}
}
