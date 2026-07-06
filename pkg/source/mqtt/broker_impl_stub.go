// ========================== Module: Embedded MQTT Broker Stub ==========================
//   Compile-time placeholder for the embedded MQTT broker when the
//   `with_mqtt_broker` build tag is absent.
//
//   WHY BUILD TAG:
//     Default builds must not link the mochi-mqtt/server/v2 dependency
//     (Decision 5). This stub preserves the same public type and constructor
//     signature as broker_impl.go so that downstream code compiles and fails
//     cleanly at runtime if broker mode is requested without the tag.
//
//   WHAT IS HERE:
//     Broker + NewBroker with the same signatures as the tag-gated
//     implementation. NewBroker returns errBrokerDisabled.

//go:build !with_mqtt_broker

package mqtt

import (
	"errors"
)

// errBrokerDisabled is returned when the host tries to use embedded-broker
// features without building with `with_mqtt_broker`. Kept as a package-level
// sentinel so callers can compare with errors.Is.
var errBrokerDisabled = errors.New("mqtt: broker mode requires build tag with_mqtt_broker")

// Broker is a placeholder type that mirrors the tag-gated Broker wrapper in
// broker_impl.go. It exists only so that later tasks can reference *Broker
// unconditionally while default builds remain free of the broker library.
type Broker struct{}

// NewBroker returns errBrokerDisabled because the real embedded broker is
// excluded from this build. Host code must compile with
// `-tags with_mqtt_broker` to obtain a functional broker.
func NewBroker() (*Broker, error) {
	return nil, errBrokerDisabled
}
