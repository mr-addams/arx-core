// ========================== Module: Embedded MQTT Broker Stub ==========================
//   Compile-time placeholder for the embedded MQTT broker when the
//   `with_mqtt_broker` build tag is absent.
//
//   WHY BUILD TAG:
//     Default builds must not link the mochi-mqtt/server/v2 dependency
//     (Decision 5). This stub preserves the same public type and
//     constructor / lifecycle signatures as broker_impl.go so that
//     downstream code (broker.go / BrokerSource) compiles and fails
//     cleanly at runtime if broker mode is requested without the tag.
//
//   WHAT IS HERE:
//     Broker + NewBroker + Serve + Close with the same signatures as the
//     tag-gated implementation. NewBroker returns errBrokerDisabled
//     (declared in hooks.go so both build variants share one sentinel),
//     and the lifecycle methods on the resulting *Broker{} no-op
//     (Close returns nil because there are no resources to release;
//     Serve is unreachable because NewBroker never returns a usable
//     instance).

//go:build !with_mqtt_broker

package mqtt

import (
	"context"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// Broker is a placeholder type that mirrors the tag-gated Broker wrapper in
// broker_impl.go. It exists only so that downstream code can reference
// *Broker unconditionally while default builds remain free of the broker
// library.
type Broker struct{}

// NewBroker mirrors the tag-gated signature but does not link the broker
// library, so it cannot honour parsedConfig, Authenticator, or ACLChecker.
// All five parameters are intentionally unused in the stub: their presence
// in the signature is purely to keep call sites identical across build
// configurations (Decision 5). Returns errBrokerDisabled so the host sees a
// clear, actionable error at registration/build time.
//
// Host code must compile with `-tags with_mqtt_broker` to obtain a
// functional broker.
func NewBroker(ctx context.Context, out chan<- *plugin.Event, cfg *parsedConfig, auth Authenticator, acl ACLChecker) (*Broker, error) {
	_ = ctx
	_ = out
	_ = cfg
	_ = auth
	_ = acl
	return nil, errBrokerDisabled
}

// Serve mirrors the tag-gated method. It is unreachable in default builds
// because NewBroker never returns a usable *Broker, but defining it keeps
// the call site in broker.go (which is also build-tag-free) compiling
// without conditional compilation. Returns errBrokerDisabled as a
// defensive measure in case a host bypasses NewBroker and constructs a
// Broker{} literal directly.
func (b *Broker) Serve(ctx context.Context, listenAddr, tlsCert, tlsKey string) error {
	_ = b
	_ = ctx
	_ = listenAddr
	_ = tlsCert
	_ = tlsKey
	return errBrokerDisabled
}

// Close mirrors the tag-gated method. The stub has no resources to
// release, so Close always returns nil.
func (b *Broker) Close() error {
	return nil
}

// received reports 0: the stub broker never processes packets, so
// BrokerSource.Stats().LinesRead is always 0 in default builds.
func (b *Broker) received() int64 {
	_ = b
	return 0
}
