// ========================== Module pkg/processor/chain ===================================
//   Chain is a compositional helper that runs a sequence of LineProcessor steps
//   on a single event in one Process() call. It is the intra-pipeline
//   composition primitive for arx-core (see Flow 008 / Decision 8).
//
//   WHAT IS HERE:
//     - Step — pair of a LineProcessor and its per-step opaque state.
//     - Chain — holds []Step; implements runtime.LineProcessor itself.
//     - New — constructor that takes pre-built steps (NOT a LineProcessorFactory.Build
//             implementation; Chain is built once at config-load time, not per pipeline).
//
//   WHAT IS NOT HERE:
//     - State allocation: Chain never calls Build/Reload; the caller supplies
//       fully-constructed steps. This is by design (Decision 8) — Chain is a
//       runtime helper, not a lifecycle owner.
//     - Activation of pkg/pipeline/validator.go's Spine (explicitly out of scope).
//
//   TRUTH-TABLE (Decision 8 / Research note T0.2, verified against
//   pkg/runtime/engine.go:dispatchEntry, lines 257-296):
//     - step i returns Skip=true  → Chain returns Skip=true immediately;
//                                   steps i+1..N are NOT invoked.
//     - step i returns Skip=false with Payload=nil
//                                 → pass-through: next step receives the
//                                   ORIGINAL entry (i.e. the entry passed to
//                                   Chain.Process), with NO mutation. A nil
//                                   payload is the canonical "I have nothing
//                                   to add, continue" signal — it is NOT a
//                                   drop. (Engine at line 281-282 also treats
//                                   nil payload as "no event", but Chain is
//                                   the upstream caller here.)
//     - step i returns Skip=false with Payload!=nil
//                                 → next step receives that payload as the
//                                   new entry.
//
//   DEPENDENCY RULE:
//     pkg/processor/chain.go imports pkg/runtime (LineProcessor/Action/
//     ProcessorState/EventContext) and pkg/plugin (Event/Envelope types).
//     No imports from internal/ or product-domain packages.

package processor

import (
	"context"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/runtime"
)

// Step pairs a LineProcessor with its per-pipeline opaque state.
//
// State is owned by the caller: Chain does not allocate, clone, or free it.
// Each Step's state is passed verbatim to its LineProcessor.Process call.
// This is the per-step isolation guarantee from Decision 8 — no state sharing
// between steps, no implicit re-allocation.
type Step struct {
	// P is the processing step. Must be non-nil; the constructor does not
	// validate this because there is no useful recovery path for a nil
	// processor (config error caught at startup).
	P runtime.LineProcessor

	// State is the opaque per-step state, supplied by the caller.
	// Chain passes it to P.Process as-is; it is not interpreted.
	State runtime.ProcessorState
}

// Chain is a sequence of Steps that behaves as a single LineProcessor.
//
// Chain is value-semantic: copy on every read, no internal synchronisation.
// A Chain is built once at config-load time and then read concurrently by
// pipeline goroutines; the underlying []Step must not be mutated after
// construction.
type Chain struct {
	steps []Step
}

// New builds a Chain from a slice of pre-assembled steps.
//
// It does NOT implement runtime.LineProcessorFactory.Build — Chain is a
// runtime helper, not a per-pipeline state allocator. The caller is
// responsible for building the steps (each Step.P is a real processor and
// each Step.State is its already-allocated opaque state) and passing them in.
// This matches Decision 8: "конструктор берёт уже собранные пары Step".
//
// An empty/nil slice yields a valid Chain whose Process is a pass-through
// identity (returns Action{Skip:false, Payload:entry} as-is).
func New(steps []Step) *Chain {
	// Defensive copy: callers should not mutate the slice after passing it
	// in. This keeps Chain's value-semantic guarantee even if the caller
	// reuses the backing array.
	cp := make([]Step, len(steps))
	copy(cp, steps)
	return &Chain{steps: cp}
}

// Process runs entry through every Step in order, applying the truth-table
// rules documented at the package header.
//
// Pass-through rule: when a step returns Skip=false with Payload=nil, the
// NEXT step receives the ORIGINAL entry (i.e. the entry passed into Chain.
// Process), not a nil entry. A nil payload is the canonical "no change"
// signal — it is never treated as a drop here; it is the Engine's
// responsibility (dispatchEntry, line 281-282) to decide that a nil payload
// at the END of the chain means "no event to publish".
func (c *Chain) Process(ctx context.Context, entry *plugin.Event, _ runtime.ProcessorState, evctx runtime.EventContext) runtime.Action {
	// Iterate the pre-copied slice; the index `current` is the entry that
	// the next step will receive.
	current := entry

	for i := range c.steps {
		// Respect ctx cancellation between steps. This is cheap (single
		// channel receive) and prevents a chain from running to completion
		// after the pipeline has been asked to shut down.
		if err := ctx.Err(); err != nil {
			return runtime.Action{Skip: false, Payload: current}
		}

		step := c.steps[i]
		action := step.P.Process(ctx, current, step.State, evctx)

		// Terminal rule: Skip=true on any step ends the chain immediately.
		// The remaining steps are NOT invoked. This is the truth-table
		// row from T0.2 and matches the engine's Skip handling at
		// dispatchEntry line 277-278.
		if action.Skip {
			return runtime.Action{Skip: true}
		}

		// Pass-through rule: nil payload means "no change from this step".
		// We deliberately do NOT replace `current` with nil — that would
		// cause the NEXT step to receive a nil entry, which is not what
		// the truth-table promises. The original entry propagates.
		if action.Payload == nil {
			continue
		}

		// Non-nil payload: the next step sees this as its input.
		current = action.Payload
	}

	// Reached the end of the chain. Return the latest non-nil payload (or
	// the original entry if every step pass-through'd). Skip is always
	// false here — a Skip would have returned above.
	return runtime.Action{Skip: false, Payload: current}
}
