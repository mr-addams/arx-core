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
//     implementation. NewBroker ignores the auth/acl/parsedConfig arguments
//     (no real broker to wire up) and returns errBrokerDisabled.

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

// NewBroker mirrors the tag-gated signature but does not link the broker
// library, so it cannot honour parsedConfig, Authenticator, or ACLChecker.
// All three parameters are intentionally unused in the stub: their presence
// in the signature is purely to keep call sites identical across build
// configurations (Decision 5). Returns errBrokerDisabled so the host sees a
// clear, actionable error at registration/build time.
//
// Host code must compile with `-tags with_mqtt_broker` to obtain a
// functional broker.
func NewBroker(cfg *parsedConfig, auth Authenticator, acl ACLChecker) (*Broker, error) {
	_ = cfg
	_ = auth
	_ = acl
	return nil, errBrokerDisabled
}
