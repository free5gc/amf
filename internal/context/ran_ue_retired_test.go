package context

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRetiredRanUeLeaseIDReusedOnce(t *testing.T) {
	ran, id := ownershipSingleRanID(t)
	old, err := ran.NewRanUe(7)
	require.NoError(t, err)
	ue := &AmfUe{}
	ue.init()
	// Quiescent data-only fixture, already Deregistered: no fake FSM transition.
	ue.AttachRanUe(old)
	ue.AnTypeFlags[ran.AnType] = true
	ue.RegistrationMu.Lock()
	ue.EnableTimerCallbackFenceLocked()
	ue.Lock.Lock()
	snapshot, err := ue.BeginAccessRetirementLocked(ran.AnType)
	require.NoError(t, err)
	require.NoError(t, ue.FinishAccessRetirementLocked(&snapshot))
	ue.Lock.Unlock()
	ue.RegistrationMu.Unlock()
	ticket := snapshot.RetiredRanUe()
	require.NotNil(t, ticket)
	lease, err := ticket.AcquireRelease()
	require.NoError(t, err)
	lease.BeginSend()
	started, done := make(chan struct{}), make(chan error, 1)
	go func() { close(started); done <- old.Remove() }()
	<-started
	// A one-ID allocator must remain exhausted throughout the send lease.
	unexpected, err := ran.NewRanUe(8)
	require.Error(t, err)
	require.Nil(t, unexpected)
	require.Same(t, old, GetSelf().RanUeFindByAmfUeNgapID(id))
	require.True(t, old.ReleasePending.Load())
	lease.RecordSend(true, "")
	lease.Close()
	require.NoError(t, <-done)
	replacement, err := ran.NewRanUe(8)
	require.NoError(t, err)
	t.Cleanup(func() {
		if removeErr := replacement.Remove(); removeErr != nil {
			t.Error(removeErr)
		}
	})
	require.Equal(t, id, replacement.AmfUeNgapId)
	handled, err := old.CompleteRetiredRelease(ran, false)
	require.True(t, handled)
	require.NoError(t, err)
	require.NoError(t, old.Remove())
	require.Same(t, replacement, GetSelf().RanUeFindByAmfUeNgapID(id))
	unexpected, err = ran.NewRanUe(9)
	require.Error(t, err)
	require.Nil(t, unexpected)
	require.False(t, old.CanAttach())
	ue.AttachRanUe(old)
	require.Nil(t, ue.GetRanUe(ran.AnType))
	require.Error(t, old.AssignRanUeNgapID(10))
	require.Error(t, old.SwitchToRan(ran, 11))
}
