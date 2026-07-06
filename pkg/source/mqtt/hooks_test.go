// ========================== Module: MQTT Auth/ACL Tests ====================================
//   Unit tests for the policy-neutral ACL interface and the ingest-only
//   default required by Decision 3.
//
//   WHY:
//     - DefaultIngestOnlyACL is the security contract of the broker source.
//       Its behavior must be independent of caller inputs (client id, topic,
//       wildcards, empty strings).
//     - Compile-time assertion guarantees the concrete default satisfies the
//       ACLChecker interface, so future refactors cannot silently break the
//       public contract.

package mqtt

import (
	"testing"
)

// topics covers normal telemetry paths, MQTT wildcards, edge cases, and
// malformed inputs. The default ACL must reject every subscription attempt
// regardless of the topic value.
var subscribeTopics = []string{
	"sensors/+/temp",
	"alerts/#",
	"",
	"a",
	"factory/line/1/temp",
	"$SYS/broker/clients/total",
	"topic/with/slash/",
	"topic with spaces",
	"unicode/телеметрия",
}

func TestDefaultIngestOnlyACL_CheckSubscribe(t *testing.T) {
	acl := DefaultIngestOnlyACL{}
	for _, topic := range subscribeTopics {
		if acl.CheckSubscribe("client-1", topic) {
			t.Errorf("CheckSubscribe(client-1, %q) = true, want false", topic)
		}
	}

	// Different clientIDs must also be rejected.
	for _, clientID := range []string{"", "a", "client/with/slash", "very-long-client-id-" + string(make([]byte, 128))} {
		if acl.CheckSubscribe(clientID, "sensors/+/temp") {
			t.Errorf("CheckSubscribe(%q, sensors/+/temp) = true, want false", clientID)
		}
	}
}

// publishTopics covers the same range as subscribeTopics. The default ACL
// must allow every publish because narrowing the policy is a consumer-side
// operational choice (Decision 4), not a library default.
var publishTopics = []string{
	"sensors/+/temp",
	"alerts/#",
	"",
	"a",
	"factory/line/1/temp",
	"$SYS/broker/clients/total",
	"topic/with/slash/",
	"topic with spaces",
	"unicode/телеметрия",
}

func TestDefaultIngestOnlyACL_CheckPublish(t *testing.T) {
	acl := DefaultIngestOnlyACL{}
	for _, topic := range publishTopics {
		if !acl.CheckPublish("client-1", topic) {
			t.Errorf("CheckPublish(client-1, %q) = false, want true", topic)
		}
	}

	for _, clientID := range []string{"", "a", "client/with/slash", "very-long-client-id-" + string(make([]byte, 128))} {
		if !acl.CheckPublish(clientID, "sensors/+/temp") {
			t.Errorf("CheckPublish(%q, sensors/+/temp) = false, want true", clientID)
		}
	}
}

// Compile-time assertion: DefaultIngestOnlyACL must satisfy the ACLChecker
// interface. If a future change breaks this, the package will fail to build
// before any test runs.
var _ ACLChecker = DefaultIngestOnlyACL{}

func TestDefaultIngestOnlyACL_ImplementsACLChecker(t *testing.T) {
	// The assertion above is the real test; this function exists only to
	// give the go test runner a named test case for the contract.
	_ = ACLChecker(DefaultIngestOnlyACL{})
}
