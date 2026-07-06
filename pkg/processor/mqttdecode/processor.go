// ========================== pkg/processor/mqttdecode — per-topic codec decode ============
//   Decode-processor for the MQTT ingress (Family A transport, Decision 1).
//   Pulls the topic out of Envelope.Metadata["mqtt.topic"] (the canonical key
//   used by both broker-mode in pkg/source/mqtt/acl_hook.go and client-mode
//   in pkg/source/mqtt/client.go), picks a codec from the user-supplied
//   topic → codec-name map, and decodes the raw payload.
//
//   This is the producer side of the Decoder/Encoder split in pkg/codec — the
//   sibling pkg/sink/mqtt will reuse the same registry on the encoder side.
//   The processor itself is the only piece of arx-core that knows about
//   "topic → codec" routing; pkg/codec stays transport-neutral (Decision 12).
//
//   WHAT IS HERE:
//     - Config — user-supplied routing table (default codec + per-topic map).
//     - Processor — implements both runtime.LineProcessor and
//       runtime.LineProcessorFactory in one type, as documented in
//       pkg/runtime/types.go (engine.go does a type-assert on entry and fails
//       fast otherwise). Mirrors the pattern of examples/logaggregator/filter.go.
//     - Build/Reload — one-time resolution of Config into an internal matcher.
//     - Process — extract topic, resolve codec, decode, wrap into a new Event.
//     - matcher + rule — the compiled routing table used by the hot path.
//
//   WHAT IS NOT HERE:
//     - The actual byte-level MQTT topic matcher from the library — we use a
//       small hand-rolled matcher (see topicMatch) so this package stays
//       stdlib-only. Decision 11 explicitly forbids pulling path.Match for
//       this: MQTT '+'/'#' semantics differ from glob '*'/'**'.
//     - Decoder/Encoder implementations — those live in pkg/codec and are
//       pulled in by the host's blank-imports (or the test's blank-imports).
//
//   DEPENDENCY RULE:
//     pkg/processor/mqttdecode → stdlib + pkg/codec + pkg/plugin + pkg/runtime.
//     No imports from pkg/source/mqtt, pkg/sink/mqtt, or any transport package:
//     this processor is reusable for any Family A transport that delivers
//     events with the "topic" carried in Envelope.Metadata (MQTT is the first
//     user; future WS-routed or HTTP-routed pipelines can use the same code).
//
//   MQTT TOPIC-FILTER SEMANTICS (Decision 11):
//     - '+' matches EXACTLY ONE level (one segment between '/').
//     - '#' matches ZERO OR MORE remaining levels and MUST be the last segment.
//     - Segments are delimited by '/'. No other wildcards.
//     - This is the MQTT 3.1.1/5.0 topic-filter spec; we do NOT match against
//       MQTT publish-message topic names that contain characters outside the
//       allowed set, but publish-topics in this codebase are always produced
//       by mochi-mqtt and the paho client, both of which already validate.

package mqttdecode

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/mr-addams/arx-core/pkg/codec"
	"github.com/mr-addams/arx-core/pkg/plugin"
	"github.com/mr-addams/arx-core/pkg/runtime"
)

// metadataTopicKey is the canonical key under which the MQTT source family
// stores the publish topic in Envelope.Metadata. Verified against
// pkg/source/mqtt/acl_hook.go (broker mode, buildPublishMetadata) and
// pkg/source/mqtt/client.go (client mode, emitClientEvent) — both files
// use this exact key, so the decode-processor does not need to know which
// sub-mode produced the event.
const metadataTopicKey = "mqtt.topic"

// Config is the user-supplied routing table handed to the factory. The
// runtime calls Build once per pipeline; Reload rebuilds the same table
// from a fresh Config. Both code paths validate default + map together so
// the processor never reaches Process with an unresolvable fallback.
//
// TopicCodecMap values are codec names as registered in pkg/codec (e.g.
// "json", "plain", future "protobuf", "msgpack", ...). Unknown codec names
// are a configuration error caught at Build time, NOT a per-event error.
type Config struct {
	// DefaultCodec is the codec used when no pattern in TopicCodecMap
	// matches. Required: an empty string is a configuration error
	// (Build fails with a clear message rather than letting the
	// processor pick silently).
	DefaultCodec string

	// TopicCodecMap maps an MQTT topic-filter pattern (which may include
	// the '+' and '#' wildcards) to a codec name. Patterns that contain
	// no wildcards are exact topic names; patterns with wildcards are
	// used as filters per the MQTT topic-filter spec documented at
	// the package header.
	//
	// Multiple patterns may match the same topic; the resolver picks
	// the most specific (see resolveCodec for the ordering). Equal
	// specificity is broken deterministically by sorting the keys
	// before ranking so behaviour is stable across builds.
	TopicCodecMap map[string]string
}

// rule is one compiled entry of TopicCodecMap. Storing the parsed
// segments once at Build/Reload time keeps the per-event Process hot
// path string-split-free.
type rule struct {
	// pattern is the original filter string, kept for diagnostics and
	// for the "exact match" shortcut in resolveCodec.
	pattern string

	// codecName is the codec to apply when this rule matches.
	codecName string

	// segments is pattern split on '/'. An empty pattern becomes
	// []string{""}; a literal "a/b" becomes []string{"a","b"}.
	segments []string

	// hasWildcard records whether the pattern contains any '+' or '#'.
	// Pure-exact patterns (no wildcards) are tried first in resolveCodec
	// because an exact key is a stronger match than a wildcarded one
	// even when both apply.
	hasWildcard bool
}

// matcher is the compiled, read-only routing table used by the per-event
// Process call. Built once in Build (or rebuilt in Reload); not mutated
// after construction, so Process can read it lock-free.
type matcher struct {
	// defaultCodecName is the fallback when no rule matches. Pulled
	// from Config.DefaultCodec at build time so a Reload that flips
	// the default propagates atomically with the rule changes.
	defaultCodecName string

	// rulesByPattern allows the "exact match" shortcut in
	// resolveCodec. Indexing by the original pattern string avoids
	// re-parsing the topic through every rule when an exact-match
	// pattern exists for it.
	rulesByPattern map[string]rule

	// wildcardRules is the list of patterns that contain '+' or '#',
	// sorted by descending specificity so the resolver can short-circuit
	// on the first match (see specificity).
	wildcardRules []rule
}

// ── Specificity ordering ────────────────────────────────────────────────────────────
//
//   Specificity is the "more specific beats less specific" rule for wildcard
//   resolution. Ties are broken by lexicographic order on the pattern, so
//   a given Config produces a stable, reproducible match every time even
//   though Go's map iteration is randomised.
//
//   Rules:
//     - A pattern with no wildcards outranks any pattern with wildcards
//       (an exact match is by definition the most specific possible).
//     - For two wildcarded patterns, count the number of literal segments
//       (non-'+' and non-'#'). The pattern with more literal segments wins.
//     - Among patterns with the same number of literal segments, a '#' in
//       a position is less specific than a '+' (because '#' covers more
//       levels than '+'). Concretely: a pattern containing '#' ranks below
//       a pattern that uses only '+' (when literal counts tie).
//     - Final tiebreaker: lexicographic order on the original pattern
//       string. This makes sort.Strings / sort.SliceStable produce a
//       deterministic order across builds.

const (
	wildcardSingle = iota // '+' — single-level
	wildcardMulti         // '#' — multi-level
)

// specificity returns a sort key: smaller is "more specific" (wins).
// We sort ascending so the first element is the most specific match.
func specificity(r rule) (literalCount int, maxWildcardKind int) {
	for _, seg := range r.segments {
		switch seg {
		case "+":
			if maxWildcardKind < wildcardSingle {
				maxWildcardKind = wildcardSingle
			}
		case "#":
			if maxWildcardKind < wildcardMulti {
				maxWildcardKind = wildcardMulti
			}
		default:
			literalCount++
		}
	}
	return literalCount, maxWildcardKind
}

// buildMatcher compiles a Config into a matcher. Pure function; no
// allocation shared with the Config. Caller (Build/Reload) owns the
// returned value and is responsible for surfacing its error to the
// runtime (the runtime ignores nil errors and substitutes its own).
func buildMatcher(cfg Config) (*matcher, error) {
	if cfg.DefaultCodec == "" {
		return nil, fmt.Errorf("mqttdecode: Config.DefaultCodec is required (used when no pattern matches)")
	}
	if !codec.Has(cfg.DefaultCodec) {
		return nil, fmt.Errorf("mqttdecode: Config.DefaultCodec %q is not a registered codec (registered: %v)", cfg.DefaultCodec, codec.Names())
	}

	byPattern := make(map[string]rule, len(cfg.TopicCodecMap))
	wildcarded := make([]rule, 0, len(cfg.TopicCodecMap))
	for pattern, codecName := range cfg.TopicCodecMap {
		if !codec.Has(codecName) {
			return nil, fmt.Errorf("mqttdecode: TopicCodecMap[%q] = %q: codec not registered (registered: %v)", pattern, codecName, codec.Names())
		}
		if !validFilter(pattern) {
			return nil, fmt.Errorf("mqttdecode: TopicCodecMap[%q] is not a valid MQTT topic filter", pattern)
		}
		r := rule{
			pattern:     pattern,
			codecName:   codecName,
			segments:    strings.Split(pattern, "/"),
			hasWildcard: containsWildcard(pattern),
		}
		byPattern[pattern] = r
		if r.hasWildcard {
			wildcarded = append(wildcarded, r)
		}
	}

	// Sort wildcard rules by ascending specificity (most specific first).
	// sort.Slice is NOT stable for equal keys; we want a deterministic
	// tiebreak by pattern string, so we use sort.SliceStable after a
	// lexicographic pre-sort, or sort.Slice with a composite comparator
	// that includes the pattern. We pick the composite comparator: one
	// pass, no pre-sort, identical results across builds.
	sort.SliceStable(wildcarded, func(i, j int) bool {
		li, ki := specificity(wildcarded[i])
		lj, kj := specificity(wildcarded[j])
		if li != lj {
			return li > lj // more literals first
		}
		if ki != kj {
			return ki < kj // smaller wildcard kind first
		}
		return wildcarded[i].pattern < wildcarded[j].pattern
	})

	return &matcher{
		defaultCodecName: cfg.DefaultCodec,
		rulesByPattern:   byPattern,
		wildcardRules:    wildcarded,
	}, nil
}

// validFilter checks that pattern is a syntactically valid MQTT topic
// filter. We enforce the same rules as the broker library's
// Subscribe-validation: '#' must be the last segment and stand-alone
// (i.e. the filter "a/#/b" is rejected); '+' must be a whole segment
// (i.e. "a/+" is fine, "a/b+" is not); no other segment may contain
// '+' or '#' as a substring.
func validFilter(pattern string) bool {
	if pattern == "" {
		return false
	}
	segments := strings.Split(pattern, "/")
	for i, seg := range segments {
		switch {
		case seg == "#":
			// '#' is valid only as the last segment.
			if i != len(segments)-1 {
				return false
			}
		case seg == "+":
			// '+' is always valid as a whole segment.
		default:
			// Any segment containing '+' or '#' as a SUBSTRING is
			// invalid — the wildcards must be whole segments.
			if strings.ContainsAny(seg, "+#") {
				return false
			}
		}
	}
	return true
}

// containsWildcard reports whether pattern contains '+' or '#'. Used
// to pre-classify rules into the exact-match shortcut map vs. the
// sorted wildcard list.
func containsWildcard(pattern string) bool {
	return strings.ContainsAny(pattern, "+#")
}

// resolveCodec picks the codec name for topic according to the
// resolution order from Decision 11 / the package godoc:
//  1. Exact match in rulesByPattern (if the topic itself is a key in
//     TopicCodecMap, that codec wins — an exact match is strictly
//     more specific than any wildcard).
//  2. Wildcard match, most-specific first. Specificity is computed
//     by specificity() and the list is pre-sorted at build time.
//  3. DefaultCodec as a last resort.
//
// The returned string is always a registered codec name: buildMatcher
// has already validated both DefaultCodec and every TopicCodecMap value
// against codec.Has, so we do not re-validate here.
func (m *matcher) resolveCodec(topic string) string {
	if r, ok := m.rulesByPattern[topic]; ok {
		return r.codecName
	}
	topicSegments := strings.Split(topic, "/")
	for _, r := range m.wildcardRules {
		if topicMatch(r.segments, topicSegments) {
			return r.codecName
		}
	}
	return m.defaultCodecName
}

// topicMatch reports whether a parsed topic-filter matches a parsed
// topic. Both inputs are the result of strings.Split(s, "/") so
// segments are exact — no further splitting happens here.
//
// MQTT topic-filter match (per the spec, summarised):
//   - Filter and topic must have the same number of segments UNLESS
//     the filter's last segment is '#', in which case the topic may
//     have more (or equal) segments.
//   - Each segment matches if it is equal, OR the filter segment is
//     '+' (matches any one topic segment).
//   - '#' as the last filter segment matches zero or more remaining
//     topic segments.
func topicMatch(filterSegments, topicSegments []string) bool {
	// Walk the filter and topic in lock-step. The only deviation is
	// the '#' case, which consumes the rest of the topic and ends
	// the match immediately.
	fi, ti := 0, 0
	for fi < len(filterSegments) {
		fseg := filterSegments[fi]

		if fseg == "#" {
			// '#' is only valid as the last filter segment. validFilter
			// enforces this at build time, so we don't re-check here.
			// Match everything from the current topic position onwards.
			return true
		}

		if ti >= len(topicSegments) {
			// Filter has more segments than topic — only '#' could
			// have rescued us, and '#' returns above.
			return false
		}

		if fseg != "+" && fseg != topicSegments[ti] {
			return false
		}

		fi++
		ti++
	}

	// Exhausted the filter. The topic must also be exhausted; a
	// trailing '#' would have returned above, so any extra topic
	// segments mean a non-match (e.g. filter "a/+" vs topic "a/x/y").
	return ti == len(topicSegments)
}

// New constructs a Processor from a Config. The processor is
// value-semantic: callers should pass the returned *Processor to
// Build/Reload to obtain a runtime state, then store that state in
// a Step. New does not call Build itself — Build is the runtime
// hook that compiles the matcher and allocates the per-pipeline
// state. Splitting construction from Build keeps the runtime's
// lifecycle (Build / Reload) clean: the host pre-loads the
// configuration, and the runtime decides when to compile it.
//
// New is the only way to create a Processor with a non-zero
// Config; the unexported `cfg` field keeps the field private
// because the runtime's contract is "host pre-loads via New,
// runtime mutates via Reload" — there is no setter for cfg
// elsewhere.
func New(cfg Config) *Processor {
	return &Processor{cfg: cfg}
}

// Processor is the decode step: it implements both runtime.LineProcessor
// and runtime.LineProcessorFactory in one type, matching the contract
// documented in pkg/runtime/types.go and the precedent in
// examples/logaggregator/filter.go.
//
// Build/Reload produce a *Processor whose matcher is initialised; the
// factory's state is the *Processor itself, so Process can read m
// without an extra dereference and the runtime can swap in a fresh
// pointer via Reload without touching the hot path.
type Processor struct {
	cfg     Config
	matcher *matcher
}

// Compile-time interface checks. Both must hold for the runtime to
// accept the value as a LineProcessorFactory and the same value as a
// LineProcessor (engine.go does the type-assert on the Build return).
var (
	_ runtime.LineProcessor        = (*Processor)(nil)
	_ runtime.LineProcessorFactory = (*Processor)(nil)
)

// Build implements runtime.LineProcessorFactory. Resolves the Config
// into a compiled matcher; the returned state is the *Processor itself,
// which is also the LineProcessor the runtime will invoke. Reload
// replaces both fields atomically.
//
// The runtime does not use the streamName/pipeName/pipeIdx/shared
// parameters for the decode-processor (the decode-processor is
// stateless apart from its compiled matcher), but the signature is
// fixed by the interface — we accept and ignore them.
func (p *Processor) Build(streamName, pipeName string, pipeIdx int, shared runtime.SharedResources) (runtime.ProcessorState, error) {
	m, err := buildMatcher(p.cfg)
	if err != nil {
		return nil, err
	}
	p.matcher = m
	return p, nil
}

// Reload implements runtime.LineProcessorFactory. Builds a fresh
// matcher from the Processor-caller's NEW Config and returns a NEW
// *Processor that holds it. The runtime substitutes this new value
// for the old; the old *Processor (and its matcher) becomes garbage.
//
// We do NOT mutate p.matcher in place: the in-flight events on the old
// pipeline goroutine may still be reading it (per the runtime's
// copy-on-reload contract). Returning a fresh value is the only safe
// option; the runtime is responsible for ensuring the OLD value is no
// longer referenced by any goroutine before dropping it.
func (p *Processor) Reload(old runtime.ProcessorState, ctx context.Context) (runtime.ProcessorState, error) {
	m, err := buildMatcher(p.cfg)
	if err != nil {
		return nil, err
	}
	// Build a fresh *Processor that inherits p.cfg. We do not consult
	// `old` because the contract here is that p.cfg IS the new
	// configuration; the caller (a host-side config-reload path) has
	// already updated p.cfg before calling Reload.
	return &Processor{cfg: p.cfg, matcher: m}, nil
}

// Process implements runtime.LineProcessor. See T8.2 in TASKS.md for
// the contract. Briefly:
//  1. Extract topic from Envelope.Metadata[metadataTopicKey].
//     If missing or empty → Skip:true (no topic = no routing possible;
//     treating it as "use default" would silently mask a wiring bug).
//  2. Resolve the codec name via the matcher.
//  3. codec.Build(name) → codec.Decode(payload). The Decode call
//     happens on the per-event goroutine; codecs must be
//     concurrency-safe, which pkg/codec documents.
//  4. On any error (codec build, type-assert, decode): Skip:true.
//     Decode-failure is an explicit drop policy (Decision 11): we
//     never propagate an undecoded payload downstream as though it
//     were normal.
//  5. On success: return a fresh Event whose Envelope is a value
//     copy of the inbound Envelope (the original is never mutated —
//     a Chain downstream may still need the pre-decode reference for
//     logging or fallback), and whose Payload is the decoded value.
//
// Process does NOT consult ctx: decode is CPU-bound and short, and
// the runtime is the place where ctx-aware early-exit belongs. The
// Chain (if any) checks ctx between steps.
func (p *Processor) Process(ctx context.Context, entry *plugin.Event, state runtime.ProcessorState, evctx runtime.EventContext) runtime.Action {
	if entry == nil {
		// Defensive: a nil entry is a programming error in the
		// caller. Drop rather than panic so a misconfigured pipeline
		// is observable as a drop in stats, not a crash.
		return runtime.Action{Skip: true}
	}

	topic, ok := entry.Envelope.Metadata[metadataTopicKey]
	if !ok || topic == "" {
		// Source did not tag the event with a topic. We have no
		// basis to pick a codec, so the only safe behaviour is to
		// drop. Per Decision 11, decode-failure is an explicit drop
		// policy; a missing topic is a precondition failure of the
		// same shape.
		return runtime.Action{Skip: true}
	}

	codecName := p.matcher.resolveCodec(topic)
	c, err := codec.Build(codecName)
	if err != nil {
		// The codec was registered at Build time, so this branch is
		// only reachable if a concurrent codec.Unregister happened
		// between Build and Process — defensive drop.
		return runtime.Action{Skip: true}
	}

	raw, ok := entry.Payload.([]byte)
	if !ok {
		// Defensive: a source that emits a non-[]byte payload into
		// this processor is misconfigured. Drop, do not panic.
		return runtime.Action{Skip: true}
	}

	decoded, err := c.Decode(raw)
	if err != nil {
		// Decode-failure = drop. Per Decision 11 / package godoc,
		// this is the explicit policy: an undecoded payload must
		// never flow downstream as though it had been normalised.
		return runtime.Action{Skip: true}
	}

	// Build the output Event. Envelope is a value copy (Envelope is
	// a value type per its godoc, safe to copy). Metadata is the
	// same map the source populated — sharing is fine because the
	// decode-processor never writes to it, and any downstream stage
	// that needs a private copy can re-shallow-copy the map itself.
	// Payload is replaced with the decoded value.
	out := &plugin.Event{
		Envelope: entry.Envelope,
		Payload:  decoded,
	}
	return runtime.Action{Skip: false, Payload: out}
}
