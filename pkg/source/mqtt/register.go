// ========================== Module: MQTT Source Registration ============================
//   init() registration of the MQTT source factory and manifest with pkg/source.
//
//   WHAT IS HERE:
//     - factory closure that parses InputConfig, dispatches on cfg.mode, and
//       returns the right plugin.Source implementation. mode=="broker" →
//       *BrokerSource (Phase 5). mode=="client" → explicit
//       "not yet implemented" error (Phase 7 follow-up; no panic, no
//       half-constructed source).
//     - Manifest() registered under "mqtt" so the field-level validator can
//       read the data contract without constructing a source.
//
//   WHAT IS NOT HERE:
//     Concrete client-side source (Phase 7). The factory intentionally
//     returns a clear error rather than a stub so a host that mistakenly
//     sets mode="client" today sees a precise pointer to the missing
//     work item.
//
//   BUILD-TAG NOTE:
//     This file is build-tag-free: importing it is safe in both
//     default and with_mqtt_broker builds. The factory closes over
//     newBrokerSource (in broker.go) which itself is build-tag-free;
//     the *Broker is constructed lazily inside Run, where the real
//     ctx and out are available. The *Broker resolves to the tagged
//     implementation in with_mqtt_broker builds and to the stub
//     otherwise. The error returned from NewBroker in stub builds is
//     errBrokerDisabled — the host gets a clear, actionable error
//     instead of a nil broker.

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
//     ingest path (Decision 2).
//   - mode == "client"  → returns a clear "not yet implemented" error
//     pointing at Phase 7 / T7.x. We do NOT panic and we do NOT
//     return a half-constructed source; a wrong mode should fail
//     loudly at registration, not silently at Run.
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
		// Phase 7 deliverable. Surface a precise error so a host that
		// sets mqtt_mode: client today sees exactly what is missing.
		return nil, fmt.Errorf("mqtt source: client mode is not yet implemented (see Flow 008 / Phase 7, T7.1–T7.5)")
	default:
		// parseConfig should have rejected this; defensive guard.
		return nil, fmt.Errorf("mqtt source: unsupported mode %q after parseConfig", parsed.mode)
	}
}

func init() {
	pkgsource.Register("mqtt", factory)
	pkgsource.RegisterManifest("mqtt", Manifest())
}
