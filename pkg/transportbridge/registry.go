// ========================== Module: transportbridge =============================
//   Package-level singleton registry for the process's one *transport.Transport
//   instance (Flow 004 D-5/E1). Named Channel Switch's transport-backed queue
//   (pkg/executor/queue/transport_queue.go) needs a *transport.Transport to call
//   SendToPeer/RegisterInboundQueue on, but the queue package cannot import
//   arxsentinel's product-side bootstrap — the bridge is the seam.
//
//   WHAT IS HERE:
//     SetDefault — the product bootstrap (main.go) calls this once, right after
//       transport.New, before any NCS transport-backend queue is registered.
//     GetDefault — pkg/executor/queue's transport backend calls this to obtain
//       the live *transport.Transport for SendToPeer / RegisterInboundQueue.
//     ErrNotConfigured — returned by GetDefault before the first SetDefault call
//       (or after SetDefault(nil) resets the registry).
//
//   WHAT IS NOT HERE:
//     Transport construction (transport.New, arx-core/pkg/transport) — the
//     bridge only holds a reference, it never creates one.
//     Config plumbing — the product owns cfg.Transport -> transport.Config
//     translation; this package has no opinion on config shape.
//
//   WHY A SINGLETON:
//     Same rationale as pkg/ncs's NamedChannelSwitch: one transport per process
//     on v0 (D-7 Flow 004), no DI framework, two call sites (product bootstrap
//     and the queue package) that must not import each other. A singleton is
//     the simplest correct bridge.
//
//   THREAD SAFETY:
//     RWMutex — SetDefault takes the write lock (called once at startup, cheap
//     to serialise); GetDefault takes the read lock (called on every transport-
//     backend queue construction and, indirectly, every Push/Pop-triggered
//     SendToPeer call inside that queue's own goroutines).
// ================================================================================

package transportbridge

import (
	"errors"
	"sync"

	"github.com/mr-addams/arx-core/pkg/transport"
)

// ErrNotConfigured is returned by GetDefault when no *transport.Transport has
// been registered yet (SetDefault was never called, or was last called with
// nil). A caller that gets this error should treat it as "transport is not
// enabled for this process" — the product bootstrap is expected to have
// validated that a transport-backend queue is only configured when
// cfg.Transport.Enabled is true (see arxsentinel Flow 093 E4), so reaching this
// error at runtime signals a wiring bug, not a normal operating state.
var ErrNotConfigured = errors.New("transportbridge: transport not configured")

var (
	defaultMu        sync.RWMutex
	defaultTransport *transport.Transport
)

// SetDefault registers tr as the process's transport instance. Called exactly
// once by the product bootstrap (arxsentinel main.go), immediately after
// transport.New succeeds and before any RegisterSinkFromConfig call that might
// construct a transport-backend queue.
//
// SetDefault(nil) resets the registry to the unconfigured state — GetDefault
// returns ErrNotConfigured afterwards. Production code has no reason to call
// this with nil (the transport lives for the process's lifetime once
// configured); it exists so tests can restore a clean registry between cases
// without relying on test execution order.
func SetDefault(tr *transport.Transport) {
	defaultMu.Lock()
	defaultTransport = tr
	defaultMu.Unlock()
}

// GetDefault returns the registered *transport.Transport, or ErrNotConfigured
// if SetDefault has not been called (or was last called with nil). Called by
// pkg/executor/queue's transport-backend queue constructor and, indirectly, by
// pkg/ncs.RegisterSinkFromConfig's transport case.
func GetDefault() (*transport.Transport, error) {
	defaultMu.RLock()
	defer defaultMu.RUnlock()
	if defaultTransport == nil {
		return nil, ErrNotConfigured
	}
	return defaultTransport, nil
}
