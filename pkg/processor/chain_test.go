// ========================== pkg/processor — Chain tests ==================================
//   Tests: New(zero steps) is a pass-through identity; a single step
//   returning Skip=true short-circuits the chain; a step returning
//   Payload=nil pass-throughs the ORIGINAL entry (not nil) to the next step;
//   per-step state is passed verbatim to its processor.
//
//   Test style follows pkg/processor/registry_test.go: the spy processor is a
//   small inline type that records what it received so each test can assert
//   on (called, received entry, received state) per step. No goroutines —
//   Chain.Process is single-goroutine by contract (mirrors dispatchEntry).

package processor

import (
	"context"
	"testing"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/runtime"
)

// ── Spy LineProcessor ────────────────────────────────────────────────────────────────

// spyProc is a configurable LineProcessor that records its call site and
// returns whatever the test set on it. `calls` doubles as an instance
// counter for the order-assertion tests.
type spyProc struct {
	name      string
	stateEcho runtime.ProcessorState // returned via the Process result
	// returnSkip / returnPayload / overridePayload drive the truth-table row under test.
	returnSkip    bool
	returnPayload *plugin.Event // when non-nil, the action payload is this
	// overridePayload, when non-nil, is what the spy REPLACES the entry
	// with (i.e. the spy returns Action{Payload: overridePayload} regardless
	// of the input entry). Used to test the "non-nil payload becomes next
	// step's input" branch.
	overridePayload *plugin.Event

	// Record-keeping
	calls     int
	gotEntry  *plugin.Event
	gotState  runtime.ProcessorState
	gotEvctx  runtime.EventContext
	gotCtxErr error // nil unless ctx was cancelled
}

func (s *spyProc) Process(ctx context.Context, entry *plugin.Event, state runtime.ProcessorState, evctx runtime.EventContext) runtime.Action {
	s.calls++
	s.gotEntry = entry
	s.gotState = state
	s.gotEvctx = evctx
	s.gotCtxErr = ctx.Err()

	// Honour cancellation up-front so the chain's ctx.Err() check at the
	// top of the loop has a chance to take effect.
	if err := ctx.Err(); err != nil {
		return runtime.Action{Skip: false, Payload: entry}
	}

	if s.returnSkip {
		return runtime.Action{Skip: true}
	}
	if s.overridePayload != nil {
		return runtime.Action{Skip: false, Payload: s.overridePayload}
	}
	if s.returnPayload != nil {
		return runtime.Action{Skip: false, Payload: s.returnPayload}
	}
	// Default: pass-through (Skip=false, Payload=nil). The chain interprets
	// this as "no change" and the next step sees the original entry.
	return runtime.Action{Skip: false}
}

// ── Helpers ──────────────────────────────────────────────────────────────────────────

// makeEntry returns a plugin.Event whose Envelope has a recognisable
// Stream value so tests can compare identity cheaply.
func makeEntry(stream string) *plugin.Event {
	return &plugin.Event{
		Envelope: plugin.Envelope{Stream: stream},
		Payload:  "original-payload",
	}
}

// makeEvctx returns a fixed EventContext for cross-step equality checks.
func makeEvctx() runtime.EventContext {
	return runtime.EventContext{
		StreamName:   "test-stream",
		PipelineName: "test-pipeline",
		SourceName:   "test-source",
		SourceType:   "test-type",
		PipelineIdx:  0,
	}
}

// ── Tests ────────────────────────────────────────────────────────────────────────────

// TestChain_Empty — New(nil) yields a Chain whose Process is a strict
// pass-through: returns the original entry, no Skip, no mutation, no calls
// to any (zero) steps.
func TestChain_Empty(t *testing.T) {
	chain := New(nil)
	evctx := makeEvctx()
	entry := makeEntry("s0")

	action := chain.Process(context.Background(), entry, nil, evctx)

	if action.Skip {
		t.Fatalf("empty chain: action.Skip = true, want false (pass-through identity)")
	}
	if action.Payload != entry {
		t.Errorf("empty chain: action.Payload = %p (Stream=%q), want %p (Stream=%q)",
			action.Payload, payloadStream(action.Payload), entry, entry.Stream)
	}
}

// TestChain_SingleStep_NonNilPayload — a single step returning a non-nil
// payload is propagated: the chain returns that exact payload.
func TestChain_SingleStep_NonNilPayload(t *testing.T) {
	replacement := &plugin.Event{Envelope: plugin.Envelope{Stream: "s1"}}
	step := Step{P: &spyProc{name: "step1", overridePayload: replacement}, State: "state-1"}
	chain := New([]Step{step})

	entry := makeEntry("s0")
	action := chain.Process(context.Background(), entry, "outer-state", makeEvctx())

	if action.Skip {
		t.Fatalf("action.Skip = true, want false")
	}
	if action.Payload != replacement {
		t.Errorf("action.Payload = %p, want %p (the step's override)", action.Payload, replacement)
	}

	spy := chain.steps[0].P.(*spyProc)
	if spy.calls != 1 {
		t.Errorf("step called %d times, want 1", spy.calls)
	}
	if spy.gotEntry != entry {
		t.Errorf("step got entry %p, want %p (the entry passed to Chain.Process)", spy.gotEntry, entry)
	}
	if spy.gotState != "state-1" {
		t.Errorf("step got state %q, want %q (per-step state isolation)", spy.gotState, "state-1")
	}
}

// TestChain_SkipShortCircuits — a step that returns Skip=true ends the
// chain; subsequent steps are NOT invoked. This is the truth-table row
// from T0.2.
func TestChain_SkipShortCircuits(t *testing.T) {
	step1 := Step{P: &spyProc{name: "step1", returnSkip: true}, State: "s1"}
	step2 := Step{P: &spyProc{name: "step2"}, State: "s2"} // never called
	chain := New([]Step{step1, step2})

	entry := makeEntry("s0")
	action := chain.Process(context.Background(), entry, nil, makeEvctx())

	if !action.Skip {
		t.Fatalf("action.Skip = false, want true (step1 returned Skip)")
	}
	if action.Payload != nil {
		t.Errorf("action.Payload = %p, want nil on terminal Skip", action.Payload)
	}

	spy1 := chain.steps[0].P.(*spyProc)
	spy2 := chain.steps[1].P.(*spyProc)
	if spy1.calls != 1 {
		t.Errorf("step1 called %d times, want 1", spy1.calls)
	}
	if spy2.calls != 0 {
		t.Errorf("step2 called %d times, want 0 (Skip must short-circuit)", spy2.calls)
	}
}

// TestChain_NilPayloadPassThrough — a step returning Skip=false with
// Payload=nil does NOT cause the next step to receive nil; the next step
// receives the ORIGINAL entry unchanged. This is the truth-table's
// pass-through row (T0.2 / Decision 8).
func TestChain_NilPayloadPassThrough(t *testing.T) {
	// step1 pass-throughs (default spyProc behaviour), step2 must observe
	// the original entry (not nil).
	step1 := Step{P: &spyProc{name: "step1"}, State: "s1"}
	step2 := Step{P: &spyProc{name: "step2"}, State: "s2"}
	chain := New([]Step{step1, step2})

	entry := makeEntry("s0")
	action := chain.Process(context.Background(), entry, nil, makeEvctx())

	if action.Skip {
		t.Fatalf("action.Skip = true, want false")
	}
	if action.Payload != entry {
		t.Errorf("action.Payload = %p, want %p (the original entry, pass-through)", action.Payload, entry)
	}

	spy2 := chain.steps[1].P.(*spyProc)
	if spy2.calls != 1 {
		t.Fatalf("step2 called %d times, want 1", spy2.calls)
	}
	if spy2.gotEntry != entry {
		t.Errorf("step2 got entry %p, want %p (pass-through must hand the ORIGINAL entry)", spy2.gotEntry, entry)
	}
}

// TestChain_NonNilPayloadChains — a step returning a non-nil payload causes
// the NEXT step to receive THAT payload as its input. The original entry
// is forgotten at the chain boundary.
func TestChain_NonNilPayloadChains(t *testing.T) {
	mid := &plugin.Event{Envelope: plugin.Envelope{Stream: "mid"}}
	step1 := Step{P: &spyProc{name: "step1", overridePayload: mid}, State: "s1"}
	step2 := Step{P: &spyProc{name: "step2"}, State: "s2"} // pass-through
	chain := New([]Step{step1, step2})

	entry := makeEntry("s0")
	action := chain.Process(context.Background(), entry, nil, makeEvctx())

	if action.Payload != mid {
		t.Errorf("action.Payload = %p, want %p (the chained payload)", action.Payload, mid)
	}
	spy2 := chain.steps[1].P.(*spyProc)
	if spy2.gotEntry != mid {
		t.Errorf("step2 got entry %p, want %p (step1's replacement)", spy2.gotEntry, mid)
	}
	if spy2.gotEntry == entry {
		t.Errorf("step2 got the ORIGINAL entry %p; non-nil payload from step1 must replace it", entry)
	}
}

// TestChain_PerStepStateIsolation — every Step.State is passed verbatim to
// its own processor; a step never sees another step's state. This is the
// Decision 8 isolation guarantee.
func TestChain_PerStepStateIsolation(t *testing.T) {
	stateA := "state-A"
	stateB := "state-B"
	step1 := Step{P: &spyProc{name: "step1"}, State: stateA}
	step2 := Step{P: &spyProc{name: "step2"}, State: stateB}
	chain := New([]Step{step1, step2})

	chain.Process(context.Background(), makeEntry("s0"), nil, makeEvctx())

	spy1 := chain.steps[0].P.(*spyProc)
	spy2 := chain.steps[1].P.(*spyProc)

	if spy1.gotState != stateA {
		t.Errorf("step1 got state %q, want %q", spy1.gotState, stateA)
	}
	if spy2.gotState != stateB {
		t.Errorf("step2 got state %q, want %q (per-step state must not be shared)", spy2.gotState, stateB)
	}
	if spy1.gotState == spy2.gotState {
		t.Errorf("steps share state %q; per-step isolation violated", spy1.gotState)
	}
}

// TestChain_NewCopiesInput — New stores a copy of the input slice, so
// mutating the caller's slice after construction does not affect the
// chain's behaviour. (Defensive copy is documented in chain.go.)
func TestChain_NewCopiesInput(t *testing.T) {
	step := Step{P: &spyProc{name: "step1"}, State: "s1"}
	input := []Step{step}
	chain := New(input)

	// Mutate the caller's slice — should NOT affect the chain.
	input[0] = Step{P: &spyProc{name: "replacement"}, State: "different"}

	if len(chain.steps) != 1 {
		t.Fatalf("chain has %d steps, want 1", len(chain.steps))
	}
	if chain.steps[0].P.(*spyProc).name != "step1" {
		t.Errorf("chain.steps[0] was mutated through the caller's slice (name=%q); New must copy", chain.steps[0].P.(*spyProc).name)
	}
}

// TestChain_PassThroughIsNonMutating — the original entry is not modified
// by the chain. Tests that the chain never writes into the entry's
// Envelope/Payload, only re-routes it.
func TestChain_PassThroughIsNonMutating(t *testing.T) {
	// Two pass-through steps (default spyProc returns Payload=nil).
	step1 := Step{P: &spyProc{name: "step1"}, State: "s1"}
	step2 := Step{P: &spyProc{name: "step2"}, State: "s2"}
	chain := New([]Step{step1, step2})

	entry := makeEntry("original")
	originalStream := entry.Stream
	originalPayload := entry.Payload

	action := chain.Process(context.Background(), entry, nil, makeEvctx())

	if action.Payload != entry {
		t.Fatalf("action.Payload = %p, want %p", action.Payload, entry)
	}
	if entry.Stream != originalStream {
		t.Errorf("entry.Stream mutated: got %q, want %q", entry.Stream, originalStream)
	}
	if entry.Payload != originalPayload {
		t.Errorf("entry.Payload mutated: got %v, want %v", entry.Payload, originalPayload)
	}
}

// ── Tiny helper ──────────────────────────────────────────────────────────────────────

// payloadStream is a nil-safe accessor for a *plugin.Event's Stream field.
// It allows clearer error messages when an action.Payload is unexpectedly
// non-nil but not the entry the test passed in.
func payloadStream(p *plugin.Event) string {
	if p == nil {
		return "<nil>"
	}
	return p.Stream
}
