// ========================== Module: queue/config ================================
//
//	Configuration types for pluggable queue backends.
//	QueueConfig is embedded in ExecutorSourceRef for per-source queue selection.
//
// ================================================================================
package queue

// QueueType identifies the queue backend implementation.
type QueueType string

const (
	QueueTypeMemory    QueueType = "memory"    // in-process buffered channel; events lost on restart
	QueueTypeBbolt     QueueType = "bbolt"     // file-backed persistent queue; suited for bare-metal/Docker
	QueueTypeRedis     QueueType = "redis"     // external Redis list; suited for k8s/multi-replica
	QueueTypeTransport QueueType = "transport" // network-backed via arx-core/pkg/transport (Flow 004); Distributed NCS
)

// QueueConfig specifies the backend and its parameters for a named queue.
// Used in ExecutorSourceRef.Queue. If nil, MemoryQueue with default buffer is used.
type QueueConfig struct {
	Type   QueueType `yaml:"type"`             // YAML: type — backend selector: "memory" | "bbolt" | "redis" | "transport". Required.
	Path   string    `yaml:"path,omitempty"`   // YAML: path — bbolt: path to .db file (e.g. /data/queue.db). Required for bbolt.
	Bucket string    `yaml:"bucket,omitempty"` // YAML: bucket — bbolt: bucket name. Required — caller (product) must set explicitly; empty triggers fail-fast.
	URL    string    `yaml:"url,omitempty"`    // YAML: url — redis: Redis URL (e.g. redis://localhost:6379). Required for redis.
	Key    string    `yaml:"key,omitempty"`    // YAML: key — redis: Redis list key. Required — caller (product) must set explicitly; empty triggers fail-fast.

	// Peer — transport: the remote node's Host, matching an entry in
	// transport.Config.Peers[].Host on this process. Required unless
	// Mode is "recv" (a receive-only queue has no outbound target —
	// it just waits for whichever peer sends to its queue_name).
	Peer string `yaml:"peer,omitempty"`

	// Mode — transport: "send" | "recv" | "both". Empty defaults to
	// "both" (see EffectiveMode). "send": Push encodes and forwards
	// to Peer via SendToPeer; Pop returns ErrNotSupported. "recv":
	// Pop reads frames delivered by the transport's inbound router
	// (this queue's name registered via RegisterInboundQueue); Push
	// returns ErrNotSupported. "both": both directions active on the
	// same queue name (the common case: a sink writes, a source or
	// executor reads, on the SAME node — not the Distributed NCS
	// scenario, which uses "send" on one node's sink and "recv" on
	// the other node's source, each with the SAME queue name).
	Mode string `yaml:"mode,omitempty"`
}

// EffectiveBucket returns Bucket and panics if it was not set. Phase 5 (Flow 083)
// removed the hardcoded "arxsentinel" default — the caller (product) must pass the
// namespace explicitly; an empty bucket surfaces as a fail-fast panic at registration.
func (c QueueConfig) EffectiveBucket() string {
	if c.Bucket == "" {
		panic("queue: Bucket must be set explicitly by the product; empty default removed in Phase 5 (Flow 083)")
	}
	return c.Bucket
}

// EffectiveKey returns Key and panics if it was not set. Phase 5 (Flow 083) removed
// the hardcoded "arxsentinel:queue:<name>" default — the caller (product) must pass
// the namespace explicitly; an empty key surfaces as a fail-fast panic at registration.
func (c QueueConfig) EffectiveKey(name string) string {
	if c.Key == "" {
		panic("queue: Key must be set explicitly by the product; empty default removed in Phase 5 (Flow 083)")
	}
	return c.Key
}

// EffectiveMode returns Mode, defaulting empty to "both" (Flow 004
// D-6: a transport-backend queue with no explicit mode behaves like
// memory/bbolt/redis — readable and writable on the same name).
// Callers should validate Mode via ValidateMode before relying on
// this default; EffectiveMode does not itself reject an invalid
// (non-empty, non-recognised) value — it is a defaulting helper, not
// a validator (parity with EffectiveBucket/EffectiveKey being
// panic-on-empty rather than panic-on-invalid).
func (c QueueConfig) EffectiveMode() string {
	if c.Mode == "" {
		return "both"
	}
	return c.Mode
}

// EffectivePeer returns Peer and panics if it was not set when
// required — Flow 004 D-6: Peer is required for QueueTypeTransport
// unless Mode is "recv" (a receive-only queue has no outbound target).
// Parity with EffectiveBucket/EffectiveKey's fail-fast pattern:
// misconfiguration surfaces immediately at registration, not as a
// confusing nil-pointer or silently-idle queue later.
func (c QueueConfig) EffectivePeer() string {
	if c.Peer == "" && c.EffectiveMode() != "recv" {
		panic("queue: Peer must be set for a transport queue unless mode is \"recv\"")
	}
	return c.Peer
}

// ValidateMode reports whether Mode is one of the recognised values:
// "", "send", "recv", "both". Callers (e.g. RegisterSinkFromConfig)
// use this to reject a typo'd mode at registration time rather than
// letting NewTransportQueue's own validation surface the same error
// one call frame deeper.
func (c QueueConfig) ValidateMode() bool {
	switch c.Mode {
	case "", "send", "recv", "both":
		return true
	default:
		return false
	}
}

// ExecutorSourceRef — reference to a Named Channel Switch source.
//
// Name is the channel name registered by sentinel-threat sink. Queue is an optional
// per-source queue backend; nil → default MemoryQueue with DefaultBufferSize (legacy
// behaviour, identical to pre-QueueConfig state).
//
// YAML tags match the original form — user configs remain valid without change.
// Type moved to this package per Flow 073 Task 1.3.2.2 (ADR-002 ownership: Executor
// source routing is Core, so the type lives alongside QueueConfig).
type ExecutorSourceRef struct {
	Name  string       `yaml:"name"`            // YAML: channel name registered by sentinel-threat sink
	Queue *QueueConfig `yaml:"queue,omitempty"` // YAML: optional per-source queue backend; nil → default MemoryQueue
}
