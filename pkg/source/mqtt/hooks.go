// ========================== Module: MQTT Auth/ACL Interfaces =================================
//
//	Pure-Go extension points for MQTT authentication and authorization.
//
//	WHAT IS HERE:
//	  Authenticator  — product-supplied credential verification.
//	  ACLChecker     — product-supplied publish/subscribe authorization.
//	  DefaultIngestOnlyACL — arx-core shipped ACL that realizes Decision 3.
//
//	WHAT IS NOT HERE:
//	  No concrete auth policy (no user-list, JWT validator, topic-prefix policy,
//	  file-based config — forbidden by Decision 4). No mochi-mqtt import: this
//	  file must compile in default builds and in with_mqtt_broker builds alike.
//
//	DESIGN RATIONALE:
//	  The type lives in a build-tag-free file so product consumers can implement
//	  Authenticator/ACLChecker without importing the heavy embedded-broker
//	  library. Keeping the interface surface small and policy-free preserves
//	  arx-core's position as a domain-agnostic telemetry building block.
package mqtt

import (
	"errors"
	"time"
)

// errBrokerDisabled is returned when the host tries to use embedded-broker
// features without building with `-tags with_mqtt_broker`. Defined here (in
// a build-tag-free file) so both broker_impl.go and broker_impl_stub.go
// can reference the same sentinel; callers compare with errors.Is. Kept
// as a single source of truth so the build-tag and stub builds cannot
// drift on the user-facing error message.
var errBrokerDisabled = errors.New("mqtt: broker mode requires build tag with_mqtt_broker")

// defaultDrainTimeout is the bounded wait between ctx.Done() and the
// forced broker Close (Flow 008 / Decision 7 / T5.9 — TD-13 graceful
// drain). The window lets in-flight OnPublish calls that are currently
// blocked on `out <- ev` complete their delivery, on the assumption
// that the upstream consumer is draining `out` cooperatively during
// shutdown. Five seconds is a deliberate compromise:
//
//   - long enough for a healthy pipeline to absorb a small backlog
//     (a typical decode-processor pass on raw bytes is sub-millisecond
//     per event),
//   - short enough that a stuck upstream consumer does not freeze the
//     whole pipeline — a hard cap matters more than draining the
//     absolute last event when the operator has already asked to stop.
//
// The constant lives in a build-tag-free file so the same value is
// referenced by both broker_impl.go and broker_impl_stub.go (the stub
// never exercises a real drain but the constant must exist for the
// stub Serve signature to be type-identical to the tagged one). It is
// a const, not a field on parsedConfig, because it is an operational
// property of the source, not a policy knob the operator tunes per
// pipeline. Adjust here only after escalation to /architect.
const defaultDrainTimeout = 5 * time.Second

// Authenticator verifies client credentials at MQTT handshake.
// Implemented by the product-consumer (Decision 4); arx-core ships no
// concrete authenticator to avoid baking a product-surface policy into the
// library. Returning false terminates the connection.
type Authenticator interface {
	Authenticate(clientID, username string, password []byte) bool
}

// ACLChecker authorizes publish/subscribe operations against a topic filter.
// Implemented by the product-consumer (Decision 4); arx-core ships only
// the neutral default below.
type ACLChecker interface {
	// CheckPublish returns true if `clientID` is allowed to PUBLISH to `topic`.
	CheckPublish(clientID, topic string) bool
	// CheckSubscribe returns true if `clientID` is allowed to SUBSCRIBE to
	// `topic` (as a filter). The default (DefaultIngestOnlyACL) returns
	// false unconditionally — see Decision 3.
	CheckSubscribe(clientID, topic string) bool
}

// BrokerHooks is the concrete type broker-mode hosts pass via
// pkgsource.BuildOptions.Extra to inject a custom Authenticator and/or
// ACLChecker. The factory in register.go type-asserts opts.Extra to
// *BrokerHooks; either field left nil falls back to the neutral default
// (nil Authenticator = no credential check, nil ACLChecker =
// DefaultIngestOnlyACL) — same defaults as when Extra itself is nil or
// absent. This is the "future BuildOptions-driven wiring" the factory's
// doc-comment used to describe as not yet implemented (Decision 4): the
// generic pkg/source.BuildOptions cannot hold a concrete mqtt type
// directly (dependency rule), so Extra any is the escape hatch, and this
// struct is the mqtt-owned shape on the other side of that type assertion.
type BrokerHooks struct {
	// Auth verifies credentials at CONNECT; nil means no credential check.
	Auth Authenticator
	// ACL authorizes publish/subscribe; nil means DefaultIngestOnlyACL.
	ACL ACLChecker
}

// DefaultIngestOnlyACL is the arx-core-shipped ACLChecker that realizes
// the ingest-only posture (Decision 3): SUBSCRIBE is rejected for every
// client and every topic filter, PUBLISH is allowed for every client and
// every topic.
//
// Auth is handled separately via the Authenticator interface — this type
// only encodes topic-level policy, not identity.
type DefaultIngestOnlyACL struct{}

// CheckSubscribe always returns false: the broker is an ingest ingate,
// not a pub/sub fan-out point. This is the contract documented in
// Decision 3 and the acceptance criterion for Task 10.1.
func (DefaultIngestOnlyACL) CheckSubscribe(clientID, topic string) bool {
	return false
}

// CheckPublish returns true for every (clientID, topic) pair.
// Per Decision 3 / Decision 4, the publish policy is the operator's
// choice (e.g. a topic-prefix allowlist), and that is a product concern,
// not a library default. arx-core ships the most permissive default and
// lets the consumer narrow it.
func (DefaultIngestOnlyACL) CheckPublish(clientID, topic string) bool {
	return true
}
