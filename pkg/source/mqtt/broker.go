// ========================== Module: MQTT Broker Source (plugin.Source) ==================
//   Wires the embedded *Broker wrapper into the generic plugin.Source contract.
//
//   WHAT IS HERE:
//     BrokerSource — implements plugin.Source for mode="broker". Owns the
//     parsed config, an atomic-initialised *Broker instance, the
//     Authenticator and ACLChecker (captured by the hook at NewBroker
//     time), and atomic source-counters. Run constructs the *Broker
//     lazily so the hook can be wired with the real ctx/out from
//     plugin.Source.Run; Close releases the broker.
//
//   WHAT IS NOT HERE:
//     Mode dispatch (broker vs client) — that lives in register.go. The
//     factory there parses InputConfig and constructs *BrokerSource only
//     for mode=="broker"; mode=="client" returns a clear "not yet
//     implemented" error pointing at Phase 7.
//
//   DEPENDENCY NOTE (build-tag discipline):
//     This file is BUILD-TAG-FREE on purpose: it does not import
//     github.com/mochi-mqtt/server/v2 directly. All broker-library
//     symbols are reached through the *Broker type, which is defined
//     in broker_impl.go (tagged) and broker_impl_stub.go (untagged).
//     The result: in default builds BrokerSource compiles, the Source
//     factory wires up, and Run returns errBrokerDisabled at first
//     contact. In with_mqtt_broker builds the same BrokerSource is
//     operational. The Source contract is honoured in both.
//
//   LAZY BROKER CONSTRUCTION (T5.7):
//     plugin.Source.Run(ctx, out) is where the engine supplies the
//     run-context and the output channel. The hook in acl_hook.go
//     captures ctx and out at construction time (it has no other
//     way to reach them — mochi-mqtt's OnPublish signature does not
//     take user data). So the *Broker MUST be created inside Run,
//     not in the factory, to bind the real ctx/out. We use a
//     sync.Once to make Run idempotent for the unusual case where
//     the engine restarts the source.
//
//   STATS COUNTERS:
//     The brief mandates Stats().Dropped == 0 by design (Decision 7 —
//     block-on-full, not drop). The counters struct therefore has no
//     `dropped` field. If a future requirement adds a drop path, this
//     file must escalate to /architect first (Decision 7 consequences).

package mqtt

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/mr-addams/arx-core/pkg/plugin"
)

// sourceCounters mirrors the pattern in pkg/source/http/source.go (T5.7
// brief). We track LinesRead (PUBLISH packets that successfully
// produced an Event) and ParseErrors (publish events we rejected
// because of a configuration error, e.g. a nil out channel inside the
// hook). Dropped is intentionally absent — see Decision 7.
//
// Counters use atomic.Int64 for lock-free reads from Stats() on the
// engine's metrics path. The publish-side increments happen inside
// OnPublish, which runs in a publisher goroutine; the atomic is
// required for the Stats() snapshot to be race-free under the -race
// detector.
type sourceCounters struct {
	linesRead   atomic.Int64
	parseErrors atomic.Int64
}

// BrokerSource is the plugin.Source adapter for mode="broker". It owns
// the validated parsed config, an atomic-initialised *Broker instance,
// the Authenticator and ACLChecker (captured by the hook at NewBroker
// time), and the atomic counters.
type BrokerSource struct {
	cfg *parsedConfig

	// auth / acl are kept on the source for observability: the engine
	// does not need them after construction (they are already wired
	// into the hook inside NewBroker) but having the fields here
	// makes the source's full configuration visible to a debugger.
	auth Authenticator
	acl  ACLChecker

	// brokerOnce guards lazy *Broker construction inside Run. After
	// the first Run the broker field is set (or brokerErr carries the
	// failure); subsequent Runs return the same outcome rather than
	// building a second listener-bound instance.
	//
	// broker is an atomic.Pointer, not a bare *Broker: sync.Once only
	// orders repeated calls to Do against each other, it does NOT
	// publish a happens-before edge to code that reads the field
	// without going through Do (e.g. Close(), or a test goroutine
	// reading src.broker directly after observing the listener is up
	// via a raw TCP dial). That was a real data race caught by
	// `go test -race` — the TCP-accept happened-after the write in
	// wall-clock time, but Go's memory model gave no such guarantee.
	// atomic.Pointer.Store/Load gives the missing cross-goroutine edge.
	brokerOnce sync.Once
	broker     atomic.Pointer[Broker]
	brokerErr  error

	// counters holds operational counters for Stats(). See the
	// sourceCounters comment for the Dropped-by-design note.
	counters sourceCounters
}

// newBrokerSource builds the source for a broker-mode parsed config.
// Constructed lazily — without a *Broker — so Run can bind the real
// ctx/out to the hook. The factory in register.go is the only caller
// in production; tests may construct one directly with a stub *Broker
// to exercise Close / Stats without spinning a listener.
func newBrokerSource(cfg *parsedConfig, auth Authenticator, acl ACLChecker) *BrokerSource {
	return &BrokerSource{
		cfg:  cfg,
		auth: auth,
		acl:  acl,
	}
}

// Name returns the source identifier for logs and metrics. The
// convention matches the brief: "mqtt:broker:<listenAddr>". The
// address is taken from the parsed config (not InputConfig) so it
// reflects the post-validation host:port.
func (s *BrokerSource) Name() string {
	return "mqtt:broker:" + s.cfg.listenAddr
}

// Manifest returns the static Manifest for this source. We delegate
// to the package-level Manifest() in manifest.go so the data contract
// stays in one place — manifest.go is the single source of truth for
// "what fields does the MQTT source promise to produce".
func (s *BrokerSource) Manifest() plugin.Manifest {
	return Manifest()
}

// Stats returns a point-in-time snapshot of the operational counters.
// It is safe to call concurrently with Run; the atomic loads give a
// race-free read. Dropped is hard-wired to 0 (Decision 7) — see the
// sourceCounters comment for the rationale.
func (s *BrokerSource) Stats() plugin.SourceStats {
	return plugin.SourceStats{
		LinesRead:   s.counters.linesRead.Load(),
		ParseErrors: s.counters.parseErrors.Load(),
		Dropped:     0,
	}
}

// Close releases the embedded broker. It is idempotent and safe to
// call after Run has returned (the engine does so unconditionally).
// Safe to call BEFORE Run as well — it is a no-op when the broker
// was never built. Returns the result of the underlying *Broker.Close
// — typically nil on a clean shutdown.
func (s *BrokerSource) Close() error {
	b := s.broker.Load()
	if b == nil {
		return nil
	}
	return b.Close()
}

// Run starts the broker and blocks until ctx is done. The contract
// from plugin.Source: "must return when ctx is Done; must not close
// out — the Merge function owns it." The first invocation builds the
// *Broker with this ctx and out (so the hook observes the real
// run-context and the real destination channel); subsequent
// invocations short-circuit to the cached broker (and the cached
// error if the first build failed).
//
// If the broker fails to start (e.g. the configured listenAddr is
// already in use, or the stub build is in use without the
// with_mqtt_broker tag), Serve returns an error and Run propagates
// it to the engine. The engine treats a non-nil Run return as a
// pipeline abort.
func (s *BrokerSource) Run(ctx context.Context, out chan<- *plugin.Event) error {
	s.brokerOnce.Do(func() {
		b, err := NewBroker(ctx, out, s.cfg, s.auth, s.acl)
		s.broker.Store(b)
		s.brokerErr = err
	})
	if s.brokerErr != nil {
		return fmt.Errorf("mqtt: broker construction failed: %w", s.brokerErr)
	}
	return s.broker.Load().Serve(ctx, s.cfg.listenAddr, s.cfg.tlsCert, s.cfg.tlsKey)
}
