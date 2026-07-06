// ========================== Module: ACL Hook Tests (build-tagged) ========================
//   Unit tests for the build-tag-gated aclHook defined in acl_hook.go.
//
//   WHY BUILD TAG:
//     These tests import github.com/mochi-mqtt/server/v2 (to construct a
//     *mochimqtt.Client and packets.Packet) so they must live behind the
//     same `with_mqtt_broker` build tag as the file under test (Decision 5).
//
//   WHAT IS TESTED HERE:
//     - Provides() returns true for the three hook constants we override,
//       and false for everything else (so the library's dispatch is correct).
//     - OnACLCheck delegates to ACLChecker.CheckSubscribe/CheckPublish based
//       on the `write` discriminator (Decision 3 — real ACL path).
//     - OnConnectAuthenticate returns true when no Authenticator is supplied
//       (Decision 4 — no product policy in arx-core), and delegates
//       to a custom Authenticator when one is supplied.
//     - OnConnect enforces a per-remote connection-rate limit (TD-07 / D-9).
//     - rateBucket's window-reset behaviour: a second window does not
//       carry over the count from the previous window.
//
//   WHAT IS NOT TESTED HERE:
//     End-to-end SUBACK vs Disconnect behaviour with a real network
//     client. That is integration-level and is owned by Task 10.1
//     (`broker_integration_test.go`, build tag `integration &&
//     with_mqtt_broker`). Here we only test the hook surface directly,
//     which is the contract Task 10.1 will exercise indirectly.

//go:build with_mqtt_broker

package mqtt

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mochimqtt "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/packets"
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
	h := newACLHook(nil, nil, 0)
	if !h.Provides(mochimqtt.OnConnectAuthenticate) {
		t.Error("Provides(OnConnectAuthenticate) = false, want true")
	}
	if !h.Provides(mochimqtt.OnACLCheck) {
		t.Error("Provides(OnACLCheck) = false, want true")
	}
	if !h.Provides(mochimqtt.OnConnect) {
		t.Error("Provides(OnConnect) = false, want true")
	}
	// Sanity: an unrelated hook constant must not be claimed.
	if h.Provides(mochimqtt.OnPublish) {
		t.Error("Provides(OnPublish) = true, want false (hook does not implement OnPublish)")
	}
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
	h := newACLHook(nil, acl, 0)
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
	h := newACLHook(nil, nil, 0) // acl == nil → DefaultIngestOnlyACL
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
	h := newACLHook(nil, nil, 0)
	cl := newClient("client-1", "10.0.0.1:1234")
	if !h.OnConnectAuthenticate(cl, packets.Packet{}) {
		t.Error("nil Authenticator must return true (no product policy)")
	}
}

func TestACLHook_OnConnectAuthenticate_Delegates(t *testing.T) {
	auth := &recordingAuth{allow: true}
	h := newACLHook(auth, nil, 0)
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
	h := newACLHook(nil, nil, limit)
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
	h := newACLHook(nil, nil, limit)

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
	h := newACLHook(nil, nil, limit)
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
	h := newACLHook(nil, nil, 0)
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
	h := newACLHook(nil, nil, 1)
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
	h := newACLHook(nil, nil, limit)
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
