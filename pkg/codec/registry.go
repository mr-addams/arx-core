// ========================== Module pkg/codec/registry ===================================
//   Named registry of codecs. Each codec implementation registers itself via
//   init() so a decode-processor (or future encode-sink) can pick a codec by
//   name from YAML config without a hard-coded switch.
//
//   Mirrors the pattern of pkg/source/http/adapters/registry.go
//   (Flow 070) and pkg/processor/registry.go (Flow 070 / Task 1.1.6) —
//   the generic core (store + mutex + Register/Get/Names) lives in
//   pkg/pluginregistry, the thin host wrapper here supplies the
//   codec-specific Names/Build/Has surface.
//
//   WHAT IS HERE:
//     Register  — called from init() of each codec file (json.go, plain.go).
//     Build     — instantiate a codec by name. Returns a Codec interface
//                 so the caller does not need to know whether the
//                 registration is a Codec, a Decoder-only, or an
//                 Encoder-only value.
//     Names     — sorted list of registered codec names.
//     Has       — boolean lookup (cheaper than Build for validation).
//
//   WHAT IS NOT HERE:
//     Codec implementations — each self-registers via init().
//     Per-topic routing, decode-failure drop policy, wildcard matching —
//     those live in pkg/processor/mqttdecode (Phase 8 of Flow 008).
//
//   DEPENDENCY RULE:
//     pkg/codec → stdlib + pkg/pluginregistry. No import of internal/ —
//     external developers must be able to add new codecs without touching
//     this package.

package codec

import (
	"fmt"

	"github.com/mr-addams/arx-core/pkg/pluginregistry"
)

// defaultReg is the package singleton holding all registered codec
// factories. It survives across test runs in a single binary; init()-
// registered names are stable because each codec registers exactly once
// per process and Register panics on duplicates. Tests that need to
// clean up the singleton use the unregister() helper.
//
// M is parameterised as struct{}: the codec registry does not expose a
// registry-level manifest API. Per-codec metadata (description, version,
// supported MIME types) can be exposed via methods on the codec value
// itself rather than via a separate manifest store, mirroring the
// processor-registry precedent (Flow 070 / Task 1.1.6).
var defaultReg = pluginregistry.NewRegistry[Codec, struct{}]()

// Register registers a Codec under name.
// Panics on duplicate registration — duplication is a programmer error
// caught at startup. Called from init() in each codec file.
func Register(name string, c Codec) {
	defaultReg.Register(name, c)
}

// Build returns the codec registered under name.
//
// Returns an error when name is not registered. Returned values are
// typed as Codec so the caller can use Decode and/or Encode through the
// same value; the caller may type-assert to Decoder or Encoder when it
// needs only half the surface.
func Build(name string) (Codec, error) {
	c, ok := defaultReg.Get(name)
	if !ok {
		return nil, fmt.Errorf("pkg/codec: unknown codec %q; registered: %v", name, Names())
	}
	return c, nil
}

// Names returns a sorted list of all registered codec names.
// Safe to call concurrently.
func Names() []string {
	return defaultReg.Names()
}

// Has reports whether a codec is registered under name. Cheaper than
// Build when only validation is needed (e.g. parseCodecName in a
// per-topic config).
func Has(name string) bool {
	_, ok := defaultReg.Get(name)
	return ok
}

// unregister removes the codec registered under name. Test-only helper:
// production code never deletes — Register is designed to be called once
// per name from init(), panicking on duplicates. Counterpart lives
// here, not in the generic core, because deletion is not part of the
// registry's public contract; only tests need it for idempotency under
// `go test -count>1`.
// Returns silently if name is not registered.
func unregister(name string) {
	defaultReg.Delete(name)
}
