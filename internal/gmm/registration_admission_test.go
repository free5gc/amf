package gmm

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
)

// The production implicit timer runs its registered hook while already holding
// G. Invoke the real hook's locked entry with that same contract and real NF I/O.
// Timer engine ownership/revalidation is exercised by the context fence tests.
func TestImplicitDeregistrationHookLocking(t *testing.T) {
	ue, requests := newImplicitDeregistrationTestUe(t)
	done := make(chan struct{})
	go func() {
		ue.RegistrationMu.Lock()
		defer ue.RegistrationMu.Unlock()
		HandleImplicitDeregistrationLocked(ue)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("implicit hook attempted to re-lock G")
	}
	require.Len(t, requests(), 2)
	_, ok := context.GetSelf().AmfUeFindBySupi(ue.Supi)
	require.False(t, ok)
}
