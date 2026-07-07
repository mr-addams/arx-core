// Unit tests for the "mqtt" source factory's BrokerHooks wiring
// (opts.Extra → BrokerSource.auth/acl). Covers:
//   - BrokerHooks with both fields set is threaded through to the
//     constructed BrokerSource.
//   - nil Extra falls back to the neutral default (nil auth, nil acl —
//     NewBroker wires DefaultIngestOnlyACL when acl is nil).
//   - a non-*BrokerHooks Extra value (e.g. meant for a different source
//     type) is ignored rather than causing a panic or error.
package mqtt

import (
	"testing"

	pkgsource "github.com/mr-addams/arx-core/pkg/source"
)

// fakeAuthenticator/fakeACL are minimal Authenticator/ACLChecker
// implementations for the sole purpose of an identity check: the test
// only needs to confirm the FACTORY threads opts.Extra through, not
// exercise Authenticate/CheckPublish/CheckSubscribe behaviour (that is
// covered by hooks_test.go for DefaultIngestOnlyACL).
type fakeAuthenticator struct{}

func (fakeAuthenticator) Authenticate(clientID, username string, password []byte) bool { return true }

type fakeACL struct{}

func (fakeACL) CheckPublish(clientID, topic string) bool   { return true }
func (fakeACL) CheckSubscribe(clientID, topic string) bool { return true }

func validBrokerCfg() pkgsource.InputConfig {
	return pkgsource.InputConfig{
		Type:           "mqtt",
		MQTTMode:       "broker",
		MQTTListenAddr: "127.0.0.1:1883",
	}
}

func TestFactory_BrokerHooks_ThreadsAuthAndACL(t *testing.T) {
	auth := fakeAuthenticator{}
	acl := fakeACL{}

	src, err := factory(validBrokerCfg(), pkgsource.BuildOptions{
		Extra: &BrokerHooks{Auth: auth, ACL: acl},
	})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	bs, ok := src.(*BrokerSource)
	if !ok {
		t.Fatalf("factory returned %T, want *BrokerSource", src)
	}
	if bs.auth != auth {
		t.Errorf("BrokerSource.auth = %v, want the injected fakeAuthenticator", bs.auth)
	}
	if bs.acl != acl {
		t.Errorf("BrokerSource.acl = %v, want the injected fakeACL", bs.acl)
	}
}

func TestFactory_BrokerHooks_NilExtraFallsBackToDefaults(t *testing.T) {
	src, err := factory(validBrokerCfg(), pkgsource.BuildOptions{})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	bs, ok := src.(*BrokerSource)
	if !ok {
		t.Fatalf("factory returned %T, want *BrokerSource", src)
	}
	if bs.auth != nil {
		t.Errorf("BrokerSource.auth = %v, want nil (neutral default)", bs.auth)
	}
	if bs.acl != nil {
		t.Errorf("BrokerSource.acl = %v, want nil (NewBroker wires DefaultIngestOnlyACL)", bs.acl)
	}
}

func TestFactory_BrokerHooks_WrongExtraTypeIgnored(t *testing.T) {
	// A string is a stand-in for "Extra meant for a different source
	// type" — the factory must not panic on a failed type assertion,
	// just silently fall back to the neutral default.
	src, err := factory(validBrokerCfg(), pkgsource.BuildOptions{Extra: "not a *BrokerHooks"})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	bs, ok := src.(*BrokerSource)
	if !ok {
		t.Fatalf("factory returned %T, want *BrokerSource", src)
	}
	if bs.auth != nil || bs.acl != nil {
		t.Errorf("BrokerSource.auth/acl = %v/%v, want nil/nil for a mismatched Extra type", bs.auth, bs.acl)
	}
}
