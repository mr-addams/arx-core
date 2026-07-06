// ========================== Module: MQTT Source Registration ============================
//   init() registration of the MQTT source factory and manifest with pkg/source.
//
//   WHAT IS HERE:
//     - factory closure that parses InputConfig, dispatches on cfg.mode, and
//       returns the right plugin.Source implementation. mode=="broker" →
//       *BrokerSource (Phase 5). mode=="client" → *ClientSource (Phase 7).
//     - Manifest() registered under "mqtt" so the field-level validator can
//       read the data contract without constructing a source.
//
//   WHAT IS NOT HERE:
//     Concrete broker / client implementations — those live in broker.go
//     (Phase 5) and client.go (Phase 7). The factory here is a pure
//     dispatcher: parse the InputConfig, pick the right Source, return.
//
//   BUILD-TAG NOTE:
//     This file is build-tag-free: importing it is safe in both
//     default and with_mqtt_broker builds. The factory closes over
//     newBrokerSource (in broker.go) and newClientSource (in client.go)
//     — both build-tag-free. The *Broker is constructed lazily inside
//     Run, where the real ctx and out are available; the *Broker
//     resolves to the tagged implementation in with_mqtt_broker builds
//     and to the stub otherwise. The error returned from NewBroker in
//     stub builds is errBrokerDisabled — the host gets a clear,
//     actionable error instead of a nil broker.

package mqtt

import (
	"fmt"

	"github.com/mr-addams/arx-core/pkg/plugin"
	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

// factory is the source factory registered under the "mqtt" name. It is
// identical in shape to every other source factory in the project
// (see pkg/source/http/source.go for the reference). The BuildOptions
// are accepted but not consumed in the broker path yet — auth / acl
// are policy concerns owned by the host, not arx-core (Decision 4),
// and the host would pass them through a future option pattern. For
// now broker is the neutral default (DefaultIngestOnlyACL + nil
// authenticator, see hooks.go and Decision 3).
//
// Behaviour by parsed config mode:
//
//   - mode == "broker"  → constructs *BrokerSource via newBrokerSource
//     and returns it. The *Broker is built lazily inside Run so the
//     hook can be wired with the real ctx/out. This is the PRIMARY
//     ingest path (Decision 2). Requires build-tag
//     `with_mqtt_broker` to be operational; default builds return
//     errBrokerDisabled on first Run.
//   - mode == "client"  → constructs *ClientSource via newClientSource
//     and returns it. The *Client is built lazily inside Run so the
//     autopaho message handler can be wired with the real ctx/out.
//     This is the SECONDARY bridge to an external broker (ChirpStack /
//     zigbee2mqtt class scenarios, Decision 2). Requires NO build-tag:
//     autopaho is a lightweight client (Decision 5).
//   - any other value   → parseConfig already rejects it; the error
//     path here is defensive (a future refactor that bypasses
//     parseConfig would otherwise reach this branch).
func factory(cfg pkgsource.InputConfig, opts pkgsource.BuildOptions) (plugin.Source, error) {
	_ = opts // reserved for future BuildOptions-driven wiring (e.g. log fn).

	parsed, err := parseConfig(cfg)
	if err != nil {
		return nil, err
	}

	switch parsed.mode {
	case "broker":
		// Auth/ACL are policy concerns; in this build the host has
		// not yet been given a way to inject them via BuildOptions,
		// so the source uses the neutral defaults (nil auth,
		// DefaultIngestOnlyACL wired inside NewBroker when acl is
		// nil — see hooks.go and broker_impl.go).
		return newBrokerSource(parsed, nil, nil), nil
	case "client":
		// Phase 7 deliverable. The *Client is built lazily inside
		// Run so the autopaho OnPublishReceived closure can be
		// wired with the real ctx/out (the closure captures the
		// pipeline run-context for the Decision 7 block-in-hook
		// escape hatch). No build-tag required: autopaho is a
		// lightweight client (Decision 5).
		return newClientSource(parsed), nil
	default:
		// parseConfig should have rejected this; defensive guard.
		return nil, fmt.Errorf("mqtt source: unsupported mode %q after parseConfig", parsed.mode)
	}
}

func init() {
	pkgsource.Register("mqtt", factory)
	pkgsource.RegisterManifest("mqtt", Manifest())
}
