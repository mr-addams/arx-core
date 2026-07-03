# pkg/transportbridge

A package-level singleton registry for the process's one
`*transport.Transport` instance (Flow 004). It exists to break an
import cycle: `pkg/executor/queue`'s transport-backed queue
(`queue.type: transport`, Flow 004 Group E) needs a live
`*transport.Transport` to call `SendToPeer` / `RegisterInboundQueue`
on, but the queue package cannot depend on `arxsentinel`'s product
bootstrap, and the product bootstrap is the only place that knows how
to build a `*transport.Transport` from `arxsentinel`'s config. This
package is the seam between the two.

## Public API

```go
// SetDefault registers tr as the process's transport instance.
// Called exactly once, by the product bootstrap, right after
// transport.New succeeds — before any queue.type: transport queue
// can be constructed.
func SetDefault(tr *transport.Transport)

// GetDefault returns the registered transport, or ErrNotConfigured
// if SetDefault has not been called yet (or was reset via
// SetDefault(nil)).
func GetDefault() (*transport.Transport, error)

var ErrNotConfigured = errors.New("transportbridge: transport not configured")
```

## Lifecycle

```
1. main.go parses config.
2. If cfg.Transport.Enabled:
     a. tr, err := transport.New(transportCfg)
     b. transportbridge.SetDefault(tr)        <- this package
     c. go tr.Run(ctx)
3. NCS sink/executor-source registration (pkg/ncs.RegisterSinkFromConfig)
   runs. Any queue.type: transport backend it constructs calls
   transportbridge.GetDefault() to get tr.
```

If `cfg.Transport.Enabled` is `false`, step 2 never runs — `SetDefault`
is never called, and any `queue.type: transport` entry in the config
fails fast at `RegisterSinkFromConfig` with a clear "transport not
enabled" error (see `pkg/ncs/channelswitch.go`) rather than a
confusing `ErrNotConfigured` surfacing three layers deep.

## Invariant: one transport per process (v0)

Flow 004 ships a single-transport design — there is one
`*transport.Transport` per `arxsentinel` process, and `SetDefault` is
called exactly once during startup. A future flow that wants multiple
independent transports (e.g. one per tenant in a multi-tenant process)
would need to replace this package-level singleton with a keyed
registry; that is explicitly out of scope for v0 (Karpathy #2 — no
speculative multi-tenancy support until a real use case asks for it).

## Thread safety

Both functions are safe for concurrent use (`sync.RWMutex`).
`SetDefault` takes the write lock; `GetDefault` takes the read lock —
appropriate given `SetDefault` is called once at startup and
`GetDefault` is called frequently (once per transport-backend queue
construction, and indirectly by every `Push`/`Pop`-triggered
`SendToPeer` call inside that queue's own goroutines).
