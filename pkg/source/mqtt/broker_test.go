// ========================== Module: MQTT Broker Source Tests (default build) ============
//   Unit tests for the build-tag-free BrokerSource that exercise the
//   public Source contract against the *Broker stub implementation.
//
//   WHY !with_mqtt_broker:
//     These tests must run in DEFAULT builds (no build tag), so they
//     explicitly tag themselves `!with_mqtt_broker`. The reason is
//     purely file-selection discipline: we want to test the source's
//     behaviour when the broker library is NOT linked, which is the
//     exact configuration a downstream consumer sees if they forget
//     `-tags with_mqtt_broker` in their build command. The same file
//     could be tagged `with_mqtt_broker` for the live-broker path,
//     but that work is done in acl_hook_test.go and (future) an
//     integration test in Phase 10 — keeping the two test populations
//     in separate files makes the build-tag matrix easier to reason
//     about.
//
//   WHAT IS TESTED HERE:
//     - Manifest() returns the expected Manifest (delegated to the
//       package-level manifest.go function).
//     - Name() returns the documented format "mqtt:broker:<listenAddr>".
//     - Run(ctx, out) in default build returns a clear error wrapping
//       errBrokerDisabled (read via errors.Is), rather than panicking
//       or hanging. The error is the contract the host sees if the
//       build tag is missing.
//     - Close() is safe to call BEFORE Run (the broker field is nil
//       at that point and the no-op guard kicks in) — the engine
//       calls Close unconditionally after Run returns, so a defensive
//       nil-check is part of the Source contract.
//
//   WHAT IS NOT TESTED HERE:
//     - End-to-end PUBLISH through a live broker with a real client.
//       That belongs in Phase 10's integration test (build-tag
//       `integration && with_mqtt_broker`).
//     - LWT event delivery. The OnWillSent path lives in acl_hook.go
//       (build-tag `with_mqtt_broker`) and is unit-tested in
//       acl_hook_test.go behind the same tag.
//     - Graceful drain (T5.9). The drain logic is in Broker.Serve
//       and only runs in a live broker; a unit test would require
//       constructing a *mochimqtt.Server, which is the integration
//       surface. The drain time constant defaultDrainTimeout is
//       referenced from a constant in hooks.go — if it changes the
//       test in hooks_test.go (or its equivalent) should be updated.

//go:build !with_mqtt_broker

package mqtt

import (
	"context"
	"errors"
	"testing"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

// brokerInputForTest returns a minimal broker-mode InputConfig sufficient
// for parseConfig to accept. The listenAddr is a local high-numbered
// port that the broker would normally bind to — we never bind here (the
// stub never reaches the listener path), so the value only has to pass
// net.SplitHostPort validation in parseConfig.
func brokerInputForTest() pkgsource.InputConfig {
	return pkgsource.InputConfig{
		MQTTMode:       "broker",
		MQTTListenAddr: "127.0.0.1:1883",
	}
}

// TestBrokerSource_Manifest verifies that BrokerSource.Manifest()
// returns the package-level Manifest declared in manifest.go.
//
// The test is build-tag-free: it does not import mochi-mqtt and
// exercises only the build-tag-free BrokerSource surface.
func TestBrokerSource_Manifest(t *testing.T) {
	t.Parallel()

	src, err := newValidBrokerSource(t)
	if err != nil {
		t.Fatalf("newValidBrokerSource: %v", err)
	}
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

// TestBrokerSource_Name verifies that the Source name follows the
// documented format: "mqtt:broker:<listenAddr>". The exact prefix
// is part of the observability surface (log labels, metric axes),
// so a silent rename would break operator dashboards.
func TestBrokerSource_Name(t *testing.T) {
	t.Parallel()

	src, err := newValidBrokerSource(t)
	if err != nil {
		t.Fatalf("newValidBrokerSource: %v", err)
	}
	got := src.Name()
	const wantPrefix = "mqtt:broker:"
	if len(got) < len(wantPrefix) || got[:len(wantPrefix)] != wantPrefix {
		t.Errorf("Name() = %q, want prefix %q", got, wantPrefix)
	}
	if got != "mqtt:broker:"+src.cfg.listenAddr {
		t.Errorf("Name() = %q, want %q", got, "mqtt:broker:"+src.cfg.listenAddr)
	}
}

// TestBrokerSource_Run_DefaultBuildReturnsError verifies that Run in
// a default (un-tagged) build returns an error wrapping
// errBrokerDisabled. The error must be readable (not nil, not a
// panic) so the host can surface a clear "rebuild with
// -tags with_mqtt_broker" message.
//
// Run is invoked in its own goroutine and waited on via a small
// channel pair so the test does not depend on a particular Run
// latency bound — Run is synchronous in the stub (NewBroker
// returns the error before any goroutine is spawned) so the
// channel simply receives the return value.
func TestBrokerSource_Run_DefaultBuildReturnsError(t *testing.T) {
	t.Parallel()

	src, err := newValidBrokerSource(t)
	if err != nil {
		t.Fatalf("newValidBrokerSource: %v", err)
	}

	out := make(chan *plugin.Event, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- src.Run(ctx, out)
	}()

	var runErr error
	select {
	case runErr = <-errCh:
	case <-ctx.Done():
		t.Fatalf("Run did not return; ctx expired before broker stub errored out")
	}

	if runErr == nil {
		t.Fatalf("Run() = nil, want an error wrapping errBrokerDisabled")
	}
	if !errors.Is(runErr, errBrokerDisabled) {
		t.Errorf("Run() = %v, want an error chain containing errBrokerDisabled", runErr)
	}
}

// TestBrokerSource_Close_BeforeRunIsNoop verifies the defensive
// nil-broker guard. The engine calls Close after Run returns, but
// also in shutdown paths where Run may not have been called yet
// (e.g. a build-time failure that aborts before Run is reached).
// Without the guard, Close would dereference a nil *Broker and
// panic.
//
// The test does not call Run; it constructs the source and calls
// Close immediately. A nil return is the contract.
func TestBrokerSource_Close_BeforeRunIsNoop(t *testing.T) {
	t.Parallel()

	src, err := newValidBrokerSource(t)
	if err != nil {
		t.Fatalf("newValidBrokerSource: %v", err)
	}
	if b := src.broker.Load(); b != nil {
		t.Fatalf("test precondition: src.broker should be nil before Run, got %T", b)
	}
	if err := src.Close(); err != nil {
		t.Errorf("Close() before Run = %v, want nil", err)
	}
}

// TestBrokerSource_Close_AfterRunIsIdempotent verifies that calling
// Close twice in a row does not panic and returns nil on both calls
// (the stub has no resources to release, so the first call already
// returns nil; the second call is the idempotency check).
func TestBrokerSource_Close_AfterRunIsIdempotent(t *testing.T) {
	t.Parallel()

	src, err := newValidBrokerSource(t)
	if err != nil {
		t.Fatalf("newValidBrokerSource: %v", err)
	}
	out := make(chan *plugin.Event, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Run will fail (stub), so we ignore the error and focus on Close.
	_ = src.Run(ctx, out)

	if err := src.Close(); err != nil {
		t.Errorf("first Close() = %v, want nil", err)
	}
	if err := src.Close(); err != nil {
		t.Errorf("second Close() = %v, want nil (idempotency)", err)
	}
}

// newValidBrokerSource constructs a *BrokerSource with a valid
// parsedConfig (broker mode + listenAddr) for the tests above.
//
// It deliberately uses a build-tag-free input path: it goes through
// the public InputConfig → parseConfig surface (config.go) so the
// tests exercise the same path a real host would take via the
// factory in register.go. This catches a regression where the
// factory wiring or parseConfig validation drifts away from what
// the tests assume.
func newValidBrokerSource(t *testing.T) (*BrokerSource, error) {
	t.Helper()
	pc, err := parseConfig(brokerInputForTest())
	if err != nil {
		return nil, err
	}
	return newBrokerSource(pc, nil, nil), nil
}
