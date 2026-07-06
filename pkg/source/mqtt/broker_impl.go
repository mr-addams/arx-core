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
//     Broker — a thin wrapper around *mqtt.Server that subsequent tasks
//     (5.3, 5.6, 5.7) will populate with hooks, listeners, and lifecycle.
//
//   WHAT IS NOT HERE:
//     Run/Listen, OnPublish hook, ACL/auth wiring, rate-limit counters, or the
//     Source adapter. Those are intentionally deferred to later tasks.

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
}

// NewBroker creates a minimal embedded MQTT broker instance using the
// mochi-mqtt server library. This is only the construction step; wiring
// listeners, hooks, and lifecycle happens in later tasks.
//
// The signature is shared with broker_impl_stub.go (which returns
// errBrokerDisabled) so that downstream code can call NewBroker() uniformly
// without worrying about which build configuration is active (Decision 5).
// The error return is reserved for the stub today; the real constructor
// returns nil because mochimqtt.New itself does not fail at construction.
func NewBroker() (*Broker, error) {
	return &Broker{
		server: mochimqtt.New(nil),
	}, nil
}
