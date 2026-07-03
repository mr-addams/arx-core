package queue

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// TestQueueConfigTransportYAMLRoundTrip is the E2 happy path: Peer
// and Mode survive a YAML marshal/unmarshal round-trip.
func TestQueueConfigTransportYAMLRoundTrip(t *testing.T) {
	cfg := QueueConfig{
		Type: QueueTypeTransport,
		Peer: "node-b.internal:4097",
		Mode: "send",
	}

	out, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}

	var decoded QueueConfig
	if err := yaml.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	if decoded.Peer != cfg.Peer {
		t.Errorf("decoded.Peer = %q, want %q", decoded.Peer, cfg.Peer)
	}
	if decoded.Mode != cfg.Mode {
		t.Errorf("decoded.Mode = %q, want %q", decoded.Mode, cfg.Mode)
	}
	if decoded.Type != cfg.Type {
		t.Errorf("decoded.Type = %q, want %q", decoded.Type, cfg.Type)
	}
}

// TestEffectivePeerPanicsOnEmptyUnlessRecvMode is the E2 fail-fast
// contract: EffectivePeer panics when Peer is empty, UNLESS Mode is
// "recv" (a receive-only queue legitimately has no outbound target).
func TestEffectivePeerPanicsOnEmptyUnlessRecvMode(t *testing.T) {
	t.Run("empty peer, mode both — panics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Error("EffectivePeer with empty Peer and mode \"both\" did not panic")
			}
		}()
		QueueConfig{Type: QueueTypeTransport, Mode: "both"}.EffectivePeer()
	})

	t.Run("empty peer, mode send — panics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Error("EffectivePeer with empty Peer and mode \"send\" did not panic")
			}
		}()
		QueueConfig{Type: QueueTypeTransport, Mode: "send"}.EffectivePeer()
	})

	t.Run("empty peer, mode recv — does not panic", func(t *testing.T) {
		got := QueueConfig{Type: QueueTypeTransport, Mode: "recv"}.EffectivePeer()
		if got != "" {
			t.Errorf("EffectivePeer(mode=recv, empty Peer) = %q, want empty string", got)
		}
	})

	t.Run("non-empty peer — never panics regardless of mode", func(t *testing.T) {
		got := QueueConfig{Type: QueueTypeTransport, Peer: "node-b:4097", Mode: "both"}.EffectivePeer()
		if got != "node-b:4097" {
			t.Errorf("EffectivePeer = %q, want %q", got, "node-b:4097")
		}
	})
}

// TestEffectiveModeDefaultsToBoth is the E2 default contract: an
// empty Mode is treated as "both" (parity with the other backends'
// implicit "readable and writable on the same name" behavior).
func TestEffectiveModeDefaultsToBoth(t *testing.T) {
	if got := (QueueConfig{}).EffectiveMode(); got != "both" {
		t.Errorf("EffectiveMode() on empty Mode = %q, want %q", got, "both")
	}
	if got := (QueueConfig{Mode: "recv"}).EffectiveMode(); got != "recv" {
		t.Errorf("EffectiveMode() on Mode=recv = %q, want %q", got, "recv")
	}
}

// TestValidateMode is the E2 validation contract: only "", "send",
// "recv", "both" are recognised.
func TestValidateMode(t *testing.T) {
	valid := []string{"", "send", "recv", "both"}
	for _, m := range valid {
		if !(QueueConfig{Mode: m}).ValidateMode() {
			t.Errorf("ValidateMode() for Mode=%q = false, want true", m)
		}
	}

	invalid := []string{"SEND", "sendrecv", "invalid", " "}
	for _, m := range invalid {
		if (QueueConfig{Mode: m}).ValidateMode() {
			t.Errorf("ValidateMode() for Mode=%q = true, want false", m)
		}
	}
}
