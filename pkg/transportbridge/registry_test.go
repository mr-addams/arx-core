package transportbridge

import (
	"errors"
	"sync"
	"testing"

	"github.com/mr-addams/arx-core/pkg/transport"
)

// TestGetDefaultBeforeSetDefaultErrors is the E1 zero-value contract:
// GetDefault before any SetDefault call returns ErrNotConfigured.
func TestGetDefaultBeforeSetDefaultErrors(t *testing.T) {
	// Reset first — other tests in this package may have called
	// SetDefault, and package-level state persists across tests in
	// the same binary.
	SetDefault(nil)

	_, err := GetDefault()
	if !errors.Is(err, ErrNotConfigured) {
		t.Errorf("GetDefault before SetDefault = %v, want ErrNotConfigured", err)
	}
}

// TestSetDefaultGetDefaultRoundTrip is the E1 happy path: SetDefault
// followed by GetDefault returns the same *transport.Transport
// pointer.
func TestSetDefaultGetDefaultRoundTrip(t *testing.T) {
	t.Cleanup(func() { SetDefault(nil) })

	tr := newTestTransport(t)
	SetDefault(tr)

	got, err := GetDefault()
	if err != nil {
		t.Fatalf("GetDefault: %v", err)
	}
	if got != tr {
		t.Errorf("GetDefault() = %p, want %p", got, tr)
	}
}

// TestSetDefaultNilResets is the E1 reset contract: SetDefault(nil)
// after a prior SetDefault(tr) call reverts GetDefault to
// ErrNotConfigured — the mechanism tests use to restore a clean
// registry between cases without relying on execution order.
func TestSetDefaultNilResets(t *testing.T) {
	t.Cleanup(func() { SetDefault(nil) })

	SetDefault(newTestTransport(t))
	if _, err := GetDefault(); err != nil {
		t.Fatalf("GetDefault after SetDefault(tr): %v", err)
	}

	SetDefault(nil)
	if _, err := GetDefault(); !errors.Is(err, ErrNotConfigured) {
		t.Errorf("GetDefault after SetDefault(nil) = %v, want ErrNotConfigured", err)
	}
}

// TestConcurrentSetDefaultGetDefault is the E1 race-free contract:
// concurrent SetDefault and GetDefault calls do not race. Run under
// -race.
func TestConcurrentSetDefaultGetDefault(t *testing.T) {
	t.Cleanup(func() { SetDefault(nil) })

	tr := newTestTransport(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			SetDefault(tr)
		}()
		go func() {
			defer wg.Done()
			_, _ = GetDefault()
		}()
	}
	wg.Wait()
}

// newTestTransport builds a minimal, disabled *transport.Transport
// (no identity/known-nodes files touched — Enabled: false skips that
// entirely per transport.New's D21 contract) — this package only
// needs a non-nil pointer to register, not a running transport.
func newTestTransport(t *testing.T) *transport.Transport {
	t.Helper()
	tr, err := transport.New(transport.Config{Enabled: false})
	if err != nil {
		t.Fatalf("transport.New(disabled): %v", err)
	}
	return tr
}
