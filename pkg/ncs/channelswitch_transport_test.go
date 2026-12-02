// ========================== pkg/ncs — channelswitch_transport_test.go =====
//   Tests for RegisterSinkFromConfig's QueueTypeTransport case (Flow 004 E8).

package ncs_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mr-addams/arx-core/pkg/executor/queue"
	"github.com/mr-addams/arx-core/pkg/logger"
	"github.com/mr-addams/arx-core/pkg/ncs"
	"github.com/mr-addams/arx-core/pkg/transport"
	"github.com/mr-addams/arx-core/pkg/transportbridge"
)

// runningTestTransport constructs and starts a real, disabled-nothing
// *transport.Transport in a temp dir, on loopback, with no peers. Enough for
// RegisterSinkFromConfig's transportbridge.GetDefault() lookup to succeed; no
// peer connectivity is exercised by these tests (that is
// pkg/executor/queue's own transport_queue_test.go's job).
func runningTestTransport(t *testing.T) *transport.Transport {
	t.Helper()
	tr, err := transport.New(transport.Config{
		Enabled:        true,
		IdentityPath:   filepath.Join(t.TempDir(), "node.key"),
		KnownNodesPath: filepath.Join(t.TempDir(), "known-nodes"),
		Listen:         "127.0.0.1:0",
		// Decision S2 of Flow 004 makes PairingSecret mandatory at
		// Enabled=true regardless of Peers (the listener accepts
		// first-contact dials even with no outbound peer), and requires a
		// hex value decoding to >= 32 bytes. This fixture has no peers, so
		// before S2 it needed no secret; now it needs one to get past
		// Validate. Value is arbitrary — no handshake is exercised here.
		PairingSecret: "c7689d02491de72d7fe33890d751d6aa8f563826292c26eb698818f860e90d0f",
	})
	if err != nil {
		t.Fatalf("transport.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { _ = tr.Run(ctx); close(runDone) }()
	t.Cleanup(func() {
		cancel()
		<-runDone
	})
	return tr
}

// TestRegisterSinkFromConfig_TypeTransport_Valid is the E8 happy path: a
// running transport registered via transportbridge + a valid mode=send
// config succeeds.
func TestRegisterSinkFromConfig_TypeTransport_Valid(t *testing.T) {
	tr := runningTestTransport(t)
	transportbridge.SetDefault(tr)
	t.Cleanup(func() { transportbridge.SetDefault(nil) })

	name := t.Name()
	cfg := &queue.QueueConfig{
		Type: queue.QueueTypeTransport,
		Peer: "peer.example:4097",
		Mode: "send",
	}

	if err := ncs.RegisterSinkFromConfig(name, cfg, logger.Nop); err != nil {
		t.Fatalf("RegisterSinkFromConfig(transport) error = %v, want nil", err)
	}

	src, err := ncs.AttachReader(name)
	if err != nil {
		t.Fatalf("AttachReader(%q): %v", name, err)
	}
	if src == nil {
		t.Fatal("AttachReader returned nil queue")
	}

	ncs.DetachWriter(name)
}

// TestRegisterSinkFromConfig_TypeTransport_NilTransportErrors is the E8
// "transport not enabled" case: transportbridge has no registered
// transport (never SetDefault'd, or reset to nil) — RegisterSinkFromConfig
// fails fast with an actionable error rather than surfacing a nil-pointer
// panic deep inside TransportQueue.
func TestRegisterSinkFromConfig_TypeTransport_NilTransportErrors(t *testing.T) {
	transportbridge.SetDefault(nil) // ensure a clean slate regardless of test order
	t.Cleanup(func() { transportbridge.SetDefault(nil) })

	name := t.Name()
	cfg := &queue.QueueConfig{Type: queue.QueueTypeTransport, Peer: "peer.example:4097", Mode: "send"}

	err := ncs.RegisterSinkFromConfig(name, cfg, logger.Nop)
	if err == nil {
		t.Fatal("RegisterSinkFromConfig(transport, no bridge default) expected error, got nil")
	}
	if !strings.Contains(err.Error(), "not enabled") {
		t.Errorf("error %q should mention transport not enabled", err.Error())
	}

	_, err = ncs.AttachReader(name)
	if err == nil {
		t.Fatal("AttachReader after failed register expected error, got nil")
	}
}

// TestRegisterSinkFromConfig_TypeTransport_MissingPeerErrors is the E8
// "peer required" case: mode != recv with an empty Peer is rejected before
// NewTransportQueue is even called.
func TestRegisterSinkFromConfig_TypeTransport_MissingPeerErrors(t *testing.T) {
	tr := runningTestTransport(t)
	transportbridge.SetDefault(tr)
	t.Cleanup(func() { transportbridge.SetDefault(nil) })

	name := t.Name()
	cfg := &queue.QueueConfig{Type: queue.QueueTypeTransport, Mode: "send"} // Peer left empty

	err := ncs.RegisterSinkFromConfig(name, cfg, logger.Nop)
	if err == nil {
		t.Fatal("RegisterSinkFromConfig(transport, missing peer) expected error, got nil")
	}
	if !strings.Contains(err.Error(), "peer") {
		t.Errorf("error %q should mention the missing peer", err.Error())
	}
}

// TestRegisterSinkFromConfig_TypeTransport_RecvModeWithoutPeerOK is the E8
// "broadcast topology" case: mode=recv with an empty Peer is valid — a
// receive-only queue has no outbound target.
func TestRegisterSinkFromConfig_TypeTransport_RecvModeWithoutPeerOK(t *testing.T) {
	tr := runningTestTransport(t)
	transportbridge.SetDefault(tr)
	t.Cleanup(func() { transportbridge.SetDefault(nil) })

	name := t.Name()
	cfg := &queue.QueueConfig{Type: queue.QueueTypeTransport, Mode: "recv"}

	if err := ncs.RegisterSinkFromConfig(name, cfg, logger.Nop); err != nil {
		t.Fatalf("RegisterSinkFromConfig(transport, mode=recv, no peer) = %v, want nil", err)
	}
	ncs.DetachWriter(name)
}
