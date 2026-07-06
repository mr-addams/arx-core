// ========================== pkg/processor/mqttdecode — tests =============================
//   Unit tests for the per-topic codec routing decode-processor.
//
//   Coverage map (T8.3 + a few defensive cases worth pinning):
//     (a) exact-match topic routing → specific codec
//     (b) '+' wildcard matching (single-level)
//     (c) '#' wildcard matching (zero-or-more remaining levels)
//     (d) priority: exact match beats wildcard even when a wildcard also applies
//     (e) fallback to DefaultCodec when nothing matches
//     (f) decode-error → Skip:true
//     (g) non-[]byte Payload → Skip:true (defensive)
//     (h) Build rejects unknown DefaultCodec and unknown map codecs
//     (i) Build rejects invalid MQTT topic-filter patterns
//     (j) Reload swaps in a fresh matcher based on the new Config
//     (k) missing/empty mqtt.topic in Metadata → Skip:true
//
//   Test style follows pkg/processor/chain_test.go: small inline types,
//   table-driven where it reads cleanly, no goroutines (the processor
//   is single-goroutine per pipeline; concurrency is the runtime's job).
//
//   The tests use the built-in JSON and Plain codecs from pkg/codec
//   (which self-register in init()) and disambiguate them by the
//   runtime type of the returned Payload: JSON → map[string]any,
//   Plain → []byte. No test-only public API is added to pkg/codec.

package mqttdecode

import (
	"context"
	"strings"
	"testing"

	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/runtime"
)

// ── Helpers ──────────────────────────────────────────────────────────────────────────

// makeProcessor builds a Processor with a pre-compiled matcher. It
// uses only the codec names that the built-in codec package has
// already registered ("json", "plain"); Build-time validation in
// buildMatcher enforces this by calling codec.Has.
func makeProcessor(defaultCodecName string, rules map[string]string) *Processor {
	cfg := Config{
		DefaultCodec: defaultCodecName,
		TopicCodecMap: func() map[string]string {
			out := make(map[string]string, len(rules))
			for k, v := range rules {
				out[k] = v
			}
			return out
		}(),
	}
	m, err := buildMatcher(cfg)
	if err != nil {
		// Tests should call makeProcessor with valid configs. If we
		// get here, the test data is wrong — surface it loudly.
		panic("makeProcessor: buildMatcher failed: " + err.Error())
	}
	return &Processor{cfg: cfg, matcher: m}
}

// makeEntry builds a minimal Event whose Payload is the supplied raw
// bytes and whose Metadata carries the given topic under the canonical
// key. Tests that exercise a missing-topic branch set topic to "".
func makeEntry(topic string, payload []byte) *plugin.Event {
	ev := &plugin.Event{
		Envelope: plugin.Envelope{Stream: "test-stream"},
		Payload:  payload,
	}
	if topic != "" {
		ev.Envelope.Metadata = map[string]string{metadataTopicKey: topic}
	}
	return ev
}

func makeEvctx() runtime.EventContext {
	return runtime.EventContext{
		StreamName:   "test-stream",
		PipelineName: "test-pipeline",
		SourceName:   "mqtt",
		SourceType:   "mqtt",
		PipelineIdx:  0,
	}
}

// codecPayloadKind classifies the runtime type of an Event's
// Payload as the two shapes the built-in codecs produce. We use
// this to assert "which codec was selected" without poking into
// codec internals: JSON.Decode returns map[string]any; Plain.
// Decode returns []byte.
//
// Other shapes (string, struct, etc.) — never produced by the
// built-in codecs — fall through to the catch-all "other" kind
// and count as neither json nor plain, which is what a
// decoding-failure test wants anyway.
type codecPayloadKind int

const (
	kindOther codecPayloadKind = iota
	kindJSON
	kindPlain
)

// classify decodes an *plugin.Event (the processor's output shape)
// into a codecPayloadKind by inspecting Event.Payload.
func classify(ev *plugin.Event) codecPayloadKind {
	if ev == nil {
		return kindOther
	}
	return classifyPayload(ev.Payload)
}

func classifyPayload(p any) codecPayloadKind {
	if p == nil {
		return kindOther
	}
	switch p.(type) {
	case map[string]any:
		return kindJSON
	case []byte:
		return kindPlain
	default:
		return kindOther
	}
}

// ── (a) exact-match routing ──────────────────────────────────────────────────────────

// TestResolve_ExactMatch — a topic that is a literal key in
// TopicCodecMap selects that codec, even when a wildcard rule also
// applies (the exact rule wins by construction; see
// TestResolve_ExactBeatsWildcard for the explicit priority test).
func TestResolve_ExactMatch(t *testing.T) {
	p := makeProcessor("plain", map[string]string{
		"sensors/room1/temp": "json",
	})

	entry := makeEntry("sensors/room1/temp", []byte(`{"v":21}`))
	action := p.Process(context.Background(), entry, p, makeEvctx())

	if action.Skip {
		t.Fatalf("action.Skip = true, want false (exact match should decode)")
	}
	if kind := classify(action.Payload); kind != kindJSON {
		t.Errorf("payload kind = %d, want kindJSON (exact rule should select json)", kind)
	}
}

// ── (b) '+' wildcard matching ────────────────────────────────────────────────────────

// TestResolve_PlusMatchesSingleLevel — filter "sensors/+/temp" must
// match topic "sensors/room1/temp" and "sensors/room2/temp", but NOT
// "sensors/room1/humidity" or "sensors/room1/floor/temp" (the latter
// has an extra segment that '+' cannot absorb).
func TestResolve_PlusMatchesSingleLevel(t *testing.T) {
	p := makeProcessor("plain", map[string]string{
		"sensors/+/temp": "json",
	})

	cases := []struct {
		topic    string
		wantKind codecPayloadKind
		wantSkip bool
	}{
		{"sensors/room1/temp", kindJSON, false},
		{"sensors/room2/temp", kindJSON, false},
		{"sensors/room1/humidity", kindPlain, false},   // falls back to default
		{"sensors/room1/floor/temp", kindPlain, false}, // '+' does not span '/'
		{"unknown/topic", kindPlain, false},            // default fallback
	}
	for _, c := range cases {
		entry := makeEntry(c.topic, []byte(`{}`))
		action := p.Process(context.Background(), entry, p, makeEvctx())

		if c.wantSkip {
			if !action.Skip {
				t.Errorf("topic %q: action.Skip = false, want true", c.topic)
			}
			continue
		}
		if action.Skip {
			t.Errorf("topic %q: action.Skip = true, want false", c.topic)
		}
		if kind := classify(action.Payload); kind != c.wantKind {
			t.Errorf("topic %q: payload kind = %d, want %d", c.topic, kind, c.wantKind)
		}
	}
}

// ── (c) '#' wildcard matching ────────────────────────────────────────────────────────

// TestResolve_HashMatchesZeroOrMoreLevels — filter "sensors/#" must
// match "sensors", "sensors/x", "sensors/x/y", and "sensors/x/y/z".
// The 'sensors' case (no remaining levels) is the canonical "matches
// zero or more" behaviour from the MQTT spec.
func TestResolve_HashMatchesZeroOrMoreLevels(t *testing.T) {
	p := makeProcessor("plain", map[string]string{
		"sensors/#": "json",
	})

	cases := []string{
		"sensors",
		"sensors/x",
		"sensors/x/y",
		"sensors/x/y/z",
	}
	for _, topic := range cases {
		entry := makeEntry(topic, []byte(`{}`))
		action := p.Process(context.Background(), entry, p, makeEvctx())

		if action.Skip {
			t.Errorf("topic %q: action.Skip = true, want false (hash must match)", topic)
		}
		if kind := classify(action.Payload); kind != kindJSON {
			t.Errorf("topic %q: payload kind = %d, want kindJSON (hash rule should select json)", topic, kind)
		}
	}

	// And a topic that doesn't match: "other/leaf" — no '#' rule
	// covers it, default plain fallback applies.
	entry := makeEntry("other/leaf", []byte(`{}`))
	action := p.Process(context.Background(), entry, p, makeEvctx())
	if action.Skip {
		t.Errorf("other/leaf: action.Skip = true, want false (default fallback)")
	}
	if kind := classify(action.Payload); kind != kindPlain {
		t.Errorf("other/leaf: payload kind = %d, want kindPlain (default fallback)", kind)
	}
}

// ── (d) priority: exact > wildcard ───────────────────────────────────────────────────

// TestResolve_ExactBeatsWildcard — a topic that matches BOTH an
// exact-key rule AND a wildcard rule selects the exact rule. This is
// the cornerstone of the resolution order from Decision 11: an exact
// match is the most specific possible, so it always wins.
//
// Because both the exact and the wildcard rule could select "json" in
// the simple case, we set the wildcard rule to "plain" so the test
// can tell them apart by payload type (json → map, plain → []byte).
func TestResolve_ExactBeatsWildcard(t *testing.T) {
	p := makeProcessor("plain", map[string]string{
		"sensors/room1/temp": "json",
		"sensors/+/temp":     "plain",
	})

	entry := makeEntry("sensors/room1/temp", []byte(`{}`))
	action := p.Process(context.Background(), entry, p, makeEvctx())

	if action.Skip {
		t.Fatalf("action.Skip = true, want false")
	}
	if kind := classify(action.Payload); kind != kindJSON {
		t.Errorf("payload kind = %d, want kindJSON (exact rule must win over wildcard)", kind)
	}
}

// TestResolve_MoreSpecificWildcardWins — among two wildcard rules
// that both match, the more specific (more literal segments) wins.
// Filter "a/+/c" must beat "a/#" on topic "a/x/c".
//
// We use the same trick as above to disambiguate: the more-specific
// rule selects "json" (map payload), the less-specific selects
// "plain" ([]byte payload). The test asserts the payload type.
func TestResolve_MoreSpecificWildcardWins(t *testing.T) {
	p := makeProcessor("plain", map[string]string{
		"a/#":   "plain",
		"a/+/c": "json",
	})

	entry := makeEntry("a/x/c", []byte(`{}`))
	action := p.Process(context.Background(), entry, p, makeEvctx())

	if action.Skip {
		t.Fatalf("action.Skip = true, want false")
	}
	if kind := classify(action.Payload); kind != kindJSON {
		t.Errorf("payload kind = %d, want kindJSON (more specific 'a/+/c' must win)", kind)
	}
}

// ── (e) fallback to DefaultCodec ─────────────────────────────────────────────────────

// TestResolve_DefaultFallback — a topic that matches neither an exact
// rule nor any wildcard rule falls back to DefaultCodec.
func TestResolve_DefaultFallback(t *testing.T) {
	p := makeProcessor("plain", map[string]string{
		"sensors/+/temp": "json",
	})

	entry := makeEntry("logs/raw/2026-07-06", []byte(`raw`))
	action := p.Process(context.Background(), entry, p, makeEvctx())

	if action.Skip {
		t.Fatalf("action.Skip = true, want false (default fallback must decode)")
	}
	if kind := classify(action.Payload); kind != kindPlain {
		t.Errorf("payload kind = %d, want kindPlain (default fallback)", kind)
	}
}

// ── (f) decode-error → Skip:true ─────────────────────────────────────────────────────

// TestProcess_DecodeErrorDrops — when the selected codec returns an
// error from Decode, the processor must drop the event (Skip:true,
// no Payload). This is the explicit "decode-failure = drop" policy
// from Decision 11. We use the built-in JSON codec with malformed
// input to provoke a parse error.
func TestProcess_DecodeErrorDrops(t *testing.T) {
	p := makeProcessor("plain", map[string]string{
		"sensors/+/temp": "json",
	})

	entry := makeEntry("sensors/room1/temp", []byte(`{not-json`))
	action := p.Process(context.Background(), entry, p, makeEvctx())

	if !action.Skip {
		t.Errorf("action.Skip = false, want true (decode-error must drop)")
	}
	if action.Payload != nil {
		t.Errorf("action.Payload = %v, want nil on decode-failure", action.Payload)
	}
}

// ── (g) non-[]byte Payload → Skip:true (defensive) ───────────────────────────────────

// TestProcess_NonBytePayloadDrops — a source that emits a non-[]byte
// payload (e.g. a parsed struct) is a misconfiguration for this
// processor. Drop rather than panic; the operator sees the drop in
// stats and can fix the wiring.
func TestProcess_NonBytePayloadDrops(t *testing.T) {
	p := makeProcessor("plain", map[string]string{
		"sensors/+/temp": "json",
	})

	entry := &plugin.Event{
		Envelope: plugin.Envelope{
			Stream:   "test-stream",
			Metadata: map[string]string{metadataTopicKey: "sensors/room1/temp"},
		},
		Payload: "this is a string, not bytes",
	}
	action := p.Process(context.Background(), entry, p, makeEvctx())

	if !action.Skip {
		t.Errorf("action.Skip = false, want true (non-[]byte payload must drop)")
	}
	if action.Payload != nil {
		t.Errorf("action.Payload = %v, want nil on type-mismatch", action.Payload)
	}
}

// ── (h) Build-time validation: unknown codecs ────────────────────────────────────────

// TestBuild_RejectsUnknownDefaultCodec — DefaultCodec must name a
// registered codec. This is a configuration error caught at Build
// time, not a per-event error.
func TestBuild_RejectsUnknownDefaultCodec(t *testing.T) {
	unknownName := "nonexistent-codec-" + t.Name()
	p := &Processor{cfg: Config{
		DefaultCodec:  unknownName,
		TopicCodecMap: nil,
	}}
	state, err := p.Build("s", "p", 0, runtime.SharedResources{})
	if err == nil {
		t.Fatalf("Build with unknown DefaultCodec returned nil error; state=%v", state)
	}
	if state != nil {
		t.Errorf("Build returned non-nil state %v alongside error", state)
	}
	if !strings.Contains(err.Error(), unknownName) {
		t.Errorf("error %q does not mention unknown codec %q", err.Error(), unknownName)
	}
}

// TestBuild_RejectsUnknownMapCodec — every value in TopicCodecMap must
// also name a registered codec.
func TestBuild_RejectsUnknownMapCodec(t *testing.T) {
	unknownName := "bogus-codec-" + t.Name()
	p := &Processor{cfg: Config{
		DefaultCodec:  "plain",
		TopicCodecMap: map[string]string{"sensors/+": unknownName},
	}}
	state, err := p.Build("s", "p", 0, runtime.SharedResources{})
	if err == nil {
		t.Fatalf("Build with unknown map codec returned nil error; state=%v", state)
	}
	if !strings.Contains(err.Error(), unknownName) {
		t.Errorf("error %q does not mention unknown codec %q", err.Error(), unknownName)
	}
}

// ── (i) Build-time validation: invalid topic filters ────────────────────────────────

// TestBuild_RejectsInvalidFilter — a topic-filter pattern that the
// MQTT spec considers invalid (e.g. '#' in a non-final position,
// bare '+' inside a segment) must be rejected at Build time.
func TestBuild_RejectsInvalidFilter(t *testing.T) {
	bad := []string{
		"a/#/b", // '#' not in last position
		"a/b#",  // '#' is a substring, not a segment
		"a+b/c", // '+' is a substring, not a segment
		"",      // empty filter
	}
	for _, pattern := range bad {
		p := &Processor{cfg: Config{
			DefaultCodec:  "plain",
			TopicCodecMap: map[string]string{pattern: "plain"},
		}}
		_, err := p.Build("s", "p", 0, runtime.SharedResources{})
		if err == nil {
			t.Errorf("pattern %q: Build returned nil error; want rejection", pattern)
		}
	}
}

// TestBuild_RejectsMissingDefaultCodec — DefaultCodec is required; an
// empty string is rejected at Build time.
func TestBuild_RejectsMissingDefaultCodec(t *testing.T) {
	p := &Processor{cfg: Config{
		DefaultCodec:  "",
		TopicCodecMap: nil,
	}}
	_, err := p.Build("s", "p", 0, runtime.SharedResources{})
	if err == nil {
		t.Fatal("Build with empty DefaultCodec returned nil error; want rejection")
	}
}

// ── (j) Reload swaps in a fresh matcher ──────────────────────────────────────────────

// TestReload_NewMatcherApplied — after Reload returns a new state,
// Process on the new state must use the new routing table, and the
// OLD state (which the runtime may still be reading from in-flight
// events) must keep using the OLD table. The runtime is the actor
// that drops the old state once no goroutine references it; this
// test just verifies Reload does not mutate the previous *Processor.
func TestReload_NewMatcherApplied(t *testing.T) {
	oldP := &Processor{cfg: Config{
		DefaultCodec:  "plain",
		TopicCodecMap: map[string]string{"a": "json"},
	}}
	oldState, err := oldP.Build("s", "p", 0, runtime.SharedResources{})
	if err != nil {
		t.Fatalf("old Build: %v", err)
	}
	oldProc := oldState.(*Processor)

	// Configure Reload with a new Config: default "json" (was "plain"),
	// and a different map.
	oldP.cfg = Config{
		DefaultCodec:  "json",
		TopicCodecMap: map[string]string{"b": "plain"},
	}
	newState, err := oldP.Reload(oldState, context.Background())
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	newProc := newState.(*Processor)

	if newProc == oldProc {
		t.Fatalf("Reload returned the SAME *Processor; expected a fresh value so in-flight events are unaffected")
	}

	// Old processor must still route "a" → json and unknown topics → plain.
	oldAction := oldProc.Process(context.Background(), makeEntry("a", []byte(`{}`)), oldProc, makeEvctx())
	if oldAction.Skip {
		t.Errorf("oldProc on 'a': action.Skip = true, want false")
	}
	if kind := classify(oldAction.Payload); kind != kindJSON {
		t.Errorf("oldProc on 'a': payload kind = %d, want kindJSON (old routing)", kind)
	}

	// New processor routes "b" → plain and "a" → json (default changed).
	newAction := newProc.Process(context.Background(), makeEntry("b", []byte(`{}`)), newProc, makeEvctx())
	if newAction.Skip {
		t.Errorf("newProc on 'b': action.Skip = true, want false")
	}
	if kind := classify(newAction.Payload); kind != kindPlain {
		t.Errorf("newProc on 'b': payload kind = %d, want kindPlain (new routing)", kind)
	}

	newAction = newProc.Process(context.Background(), makeEntry("a", []byte(`{}`)), newProc, makeEvctx())
	if newAction.Skip {
		t.Errorf("newProc on 'a': action.Skip = true, want false (default changed to json)")
	}
	if kind := classify(newAction.Payload); kind != kindJSON {
		t.Errorf("newProc on 'a': payload kind = %d, want kindJSON (default is now json)", kind)
	}
}

// ── (k) missing/empty mqtt.topic in Metadata ────────────────────────────────────────

// TestProcess_MissingTopicDrops — an event without the mqtt.topic
// metadata key is a precondition failure: we have no basis to pick a
// codec. Drop rather than guess.
func TestProcess_MissingTopicDrops(t *testing.T) {
	p := makeProcessor("plain", map[string]string{"a": "json"})

	entry := &plugin.Event{
		Envelope: plugin.Envelope{Stream: "test-stream"}, // no Metadata
		Payload:  []byte(`{}`),
	}
	action := p.Process(context.Background(), entry, p, makeEvctx())

	if !action.Skip {
		t.Errorf("missing-topic: action.Skip = false, want true")
	}
	if action.Payload != nil {
		t.Errorf("missing-topic: action.Payload = %v, want nil", action.Payload)
	}

	// And the same for an empty-string topic: the source put the key
	// in Metadata but with no value, which is just as unusable.
	entry = &plugin.Event{
		Envelope: plugin.Envelope{Stream: "test-stream", Metadata: map[string]string{metadataTopicKey: ""}},
		Payload:  []byte(`{}`),
	}
	action = p.Process(context.Background(), entry, p, makeEvctx())
	if !action.Skip {
		t.Errorf("empty-topic: action.Skip = false, want true")
	}
}

// ── (l) defensive: nil entry ────────────────────────────────────────────────────────

// TestProcess_NilEntryDrops — defensive guard. A nil entry is a
// programming error in the caller, but a panic would crash the
// pipeline goroutine. Drop and let the operator notice the drop
// pattern in stats.
func TestProcess_NilEntryDrops(t *testing.T) {
	p := makeProcessor("plain", nil)
	action := p.Process(context.Background(), nil, p, makeEvctx())
	if !action.Skip {
		t.Errorf("nil entry: action.Skip = false, want true")
	}
}

// ── (m) envelope pass-through ───────────────────────────────────────────────────────

// TestProcess_PreservesEnvelopeMetadata — the output Event's Envelope
// is a value copy of the inbound one, including the Metadata map.
// This is the "Envelope copied as-is, only Payload replaced" rule
// from T8.2.
func TestProcess_PreservesEnvelopeMetadata(t *testing.T) {
	p := makeProcessor("plain", map[string]string{
		"sensors/+/temp": "json",
	})

	src := &plugin.Event{
		Envelope: plugin.Envelope{
			Stream:   "test-stream",
			Source:   "test-source",
			Metadata: map[string]string{metadataTopicKey: "sensors/room1/temp", "extra": "value"},
		},
		Payload: []byte(`{"v":21}`),
	}
	action := p.Process(context.Background(), src, p, makeEvctx())
	if action.Skip {
		t.Fatalf("action.Skip = true, want false")
	}
	if action.Payload == nil {
		t.Fatal("action.Payload = nil, want decoded value")
	}
	out := action.Payload
	if out.Stream != src.Stream {
		t.Errorf("out.Stream = %q, want %q", out.Stream, src.Stream)
	}
	if out.Source != src.Source {
		t.Errorf("out.Source = %q, want %q", out.Source, src.Source)
	}
	if got := out.Metadata[metadataTopicKey]; got != "sensors/room1/temp" {
		t.Errorf("out.Metadata[mqtt.topic] = %q, want %q", got, "sensors/room1/temp")
	}
	if got := out.Metadata["extra"]; got != "value" {
		t.Errorf("out.Metadata[extra] = %q, want %q", got, "value")
	}
	// The Payload is the decoded JSON value, NOT the original raw bytes.
	if _, ok := out.Payload.(map[string]any); !ok {
		t.Errorf("out.Payload type = %T, want map[string]any (decoded by json codec)", out.Payload)
	}
}
