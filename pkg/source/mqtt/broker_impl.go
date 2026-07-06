// ========================== Module: Embedded MQTT Broker Implementation ==================
//   Build-tag-gated wrapper around the mochi-mqtt embedded broker library.
//
//   WHY BUILD TAG:
//     The embedded broker dependency is heavy (listeners, packets, hooks, stores).
//     Not every arx-core consumer wants an MQTT broker in its binary. The
//     `with_mqtt_broker` build tag keeps the dependency out of default builds
//     while preserving a stable public type for Task 5.7 (Decision 5).
//
//   WHAT IS HERE:
//     Broker — a thin wrapper around *mqtt.Server that exposes the configured
//     capabilities and the ACL/auth/rate-limit hook wired in NewBroker.
//
//   WHAT IS NOT HERE:
//     ListenAndServe, OnPublish payload emission, LWT → device-offline event,
//     graceful drain, Source-adapter lifecycle. Those are intentionally
//     deferred to Tasks 5.6, 5.7, 5.9, 5.10.

//go:build with_mqtt_broker

package mqtt

import (
	mochimqtt "github.com/mochi-mqtt/server/v2"
)

// Broker wraps an embedded mochi-mqtt broker instance.
//
// We expose a project-specific type rather than the raw *mochimqtt.Server so
// that the stub implementation (broker_impl_stub.go) can present an identical
// public API without importing the broker library. Task 5.7 will treat both
// variants interchangeably.
type Broker struct {
	server *mochimqtt.Server
	hook   *aclHook // retained so callers (Task 5.6) can observe hook state if needed
}

// NewBroker creates an embedded MQTT broker instance with:
//
//   - TD-07 DoS limits (Decision 9) applied via mochimqtt.Options.Capabilities
//     (MaximumClients / MaximumPacketSize / MaximumInflight from cfg).
//   - Per-remote connection-rate limit (cfg.connRateLimit) enforced inside
//     the same custom hook (no separate knob exists in the library).
//   - ACL/Auth wire-up: when acl is nil, DefaultIngestOnlyACL{} is used
//     (Decision 3 — CheckSubscribe unconditionally false, CheckPublish
//     unconditionally true). When auth is nil, the broker accepts every
//     connection at the credential layer (Decision 4 — no product policy
//     in arx-core).
//
// The signature mirrors broker_impl_stub.go (which returns errBrokerDisabled)
// so that downstream code can call NewBroker uniformly across build
// configurations. The error return is reserved for the stub today; the real
// constructor does not fail at construction time because mochimqtt.New does
// not return an error.
//
// Parameters:
//   - cfg:   parsed broker-mode config. Only the TD-07 limit fields and the
//     default-mode validation outcome matter here; other broker-mode
//     fields (TLS, listenAddr) are consumed by the upcoming Source
//     lifecycle (Task 5.7), not by construction.
//   - auth:  optional Authenticator. nil → accept all credentials (Decision 4).
//   - acl:   optional ACLChecker. nil → DefaultIngestOnlyACL{} (Decision 3).
func NewBroker(cfg *parsedConfig, auth Authenticator, acl ACLChecker) (*Broker, error) {
	opts := &mochimqtt.Options{
		Capabilities: &mochimqtt.Capabilities{
			MaximumClients:    int64(cfg.maxConnections),
			MaximumPacketSize: uint32(cfg.maxPacketSize),
			MaximumInflight:   uint16(cfg.maxInflightPerClient),
		},
	}

	server := mochimqtt.New(opts)

	hook := newACLHook(auth, acl, cfg.connRateLimit)
	if err := server.AddHook(hook, nil); err != nil {
		// server.AddHook (server.go:265) delegates to Hooks.Add (hooks.go:152)
		// which can fail if hook.Init returns an error. Our aclHook.Init
		// inherits the no-op default from HookBase (hooks.go:705), so this
		// branch is defensive — kept explicit so a future hook change that
		// adds a real Init() failure surface is handled, not silently
		// swallowed.
		return nil, err
	}

	return &Broker{server: server, hook: hook}, nil
}
