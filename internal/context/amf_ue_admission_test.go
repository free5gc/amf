package context

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/openapi/models"
)

func closureUE(t *testing.T) (*AmfUe, *AccessRetirementSnapshot) {
	t.Helper()
	ue := newOwnedTimerUE(t)
	return ue, &AccessRetirementSnapshot{owner: ue, Access: models.AccessType_3_GPP_ACCESS, LocalComplete: true}
}

func TestRawAttachBeforeClosurePreservesUE(t *testing.T) {
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(access), func(t *testing.T) {
			ue, snapshot := closureUE(t)
			ran := &RanUe{Ran: &AmfRan{AnType: access}, Log: logger.NgapLog}
			attached, done := make(chan struct{}), make(chan error, 1)
			ue.RegistrationMu.Lock()
			go func() { ue.AttachRanUe(ran); close(attached) }()
			<-attached
			go func() { <-attached; done <- ue.TryCloseRetiredUE(snapshot) }()
			require.Error(t, <-done)
			ue.RegistrationMu.Unlock()
			require.False(t, ue.IsClosing())
			require.Same(t, ran, ue.GetRanUe(access))
		})
	}
}

func TestRawAttachAfterClosureRejected(t *testing.T) {
	ue, snapshot := closureUE(t)
	ue.RegistrationMu.Lock()
	require.NoError(t, ue.TryCloseRetiredUE(snapshot))
	ue.RegistrationMu.Unlock()
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		ran := &RanUe{Ran: &AmfRan{AnType: access}}
		ue.AttachRanUe(ran)
		require.Nil(t, ran.GetAmfUe())
		require.Nil(t, ue.GetRanUe(access))
		require.False(t, ue.TryStoreSmContext(1, newOwnershipSM(1, access)))
		require.False(t, ue.TrySetPendingN1N2Message(&N1N2Message{}, access, AccessMaskFor(access)))
		ue.RegistrationMu.Lock()
		require.Error(t, ue.ReopenAccessTimersLocked(access))
		ue.RegistrationMu.Unlock()
	}
}

func TestClosureRejectsIncompleteOrReplacement(t *testing.T) {
	for _, kind := range []string{
		"incomplete",
		"replacement",
		"registered idle",
		"pending",
		"timer",
		"procedure",
		"registration",
	} {
		t.Run(kind, func(t *testing.T) {
			ue, snapshot := closureUE(t)
			switch kind {
			case "registration":
				ue.RegistrationType5GS = 1
			case "incomplete":
				snapshot.LocalComplete = false
			case "replacement":
				ue.StoreSmContext(1, newOwnershipSM(1, models.AccessType_3_GPP_ACCESS))
			case "registered idle":
				ue.State[models.AccessType_NON_3_GPP_ACCESS].Set(Registered)
			case "pending":
				ue.SetPendingN1N2Message(&N1N2Message{})
			case "timer":
				ue.StartT3565(
					ownedTimerConfig,
					func(int32) {},
					func() {},
					SingleAccessTimerScope(models.AccessType_NON_3_GPP_ACCESS, nil),
				)
			case "procedure":
				ue.SetOnGoing(models.AccessType_NON_3_GPP_ACCESS, &OnGoing{Procedure: OnGoingProcedureRegistration})
			}
			ue.RegistrationMu.Lock()
			err := ue.TryCloseRetiredUE(snapshot)
			ue.RegistrationMu.Unlock()
			require.Error(t, err)
			require.False(t, ue.IsClosing())
		})
	}
}

func TestConcurrentSMContextMigrationAndPublicationAdmission(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(target), func(t *testing.T) {
			ue := newOwnedTimerUE(t)
			other := otherTimerAccess(target)
			old := newOwnershipSM(1, other)
			replacement := newOwnershipSM(1, other)
			require.True(t, ue.TryStoreSmContext(1, old))
			published := make(chan struct{})
			done := make(chan bool, 1)
			ue.RegistrationMu.Lock()
			go func() { ue.TryStoreSmContext(1, replacement); close(published) }()
			<-published
			require.False(t, ue.MigrateSmContextLocked(1, old, target))
			_, err := ue.StopAccess5GMMTimersLocked(target)
			require.NoError(t, err)
			go func() { done <- ue.TryStoreSmContext(2, newOwnershipSM(2, target)) }()
			require.False(t, <-done)
			require.False(t, ue.MigrateSmContextLocked(1, replacement, target))
			require.Equal(t, other, replacement.AccessType())
			require.True(t, ue.TryStoreSmContext(3, newOwnershipSM(3, other)))
			ue.RegistrationMu.Unlock()
		})
	}
}

func TestProductionTimerCallbackFenceIntegration(t *testing.T) {
	self := GetSelf()
	saved := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = saved })
	ue := self.NewAmfUe("imsi-208930000004004")
	t.Cleanup(ue.Remove)
	require.False(t, ue.IsPrivateRegistrationContext())
	require.True(t, ue.timerCallbackFence)
	entered, done := make(chan struct{}), make(chan struct{})
	ue.RegistrationMu.Lock()
	// Production engine sends a callback into the initialized gate. No Sleep:
	// the first successful callback is an engine barrier, the second verifies stop.
	ue.StartT3560(
		ownedTimerConfig,
		func(int32) { close(entered) },
		func() {},
		SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil),
	)
	timer, _, _ := ue.TimerScopeSnapshot(&ue.T3560)
	timer.Retransmit()
	ue.RegistrationMu.Unlock()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("production callback did not run")
	}
	ue.RegistrationMu.Lock()
	_, err := ue.StopAccess5GMMTimersLocked(models.AccessType_3_GPP_ACCESS)
	require.NoError(t, err)
	// Explicitly replay the old production callback primitive after retirement.
	go func() {
		ue.runOwnedTimerCallback(&ue.T3560, timer, false, func() { t.Error("retired timer executed") })
		close(done)
	}()
	ue.RegistrationMu.Unlock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stop joined gate waiter")
	}
}

func TestPrivateToCanonicalLockOrder(t *testing.T) {
	self := GetSelf()
	saved := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = saved })
	canonical := self.NewAmfUe("imsi-208930000004005")
	t.Cleanup(canonical.Remove)
	private := self.NewAmfUe("")
	private.Supi = canonical.Supi
	t.Cleanup(private.Remove)
	started, finish := make(chan struct{}), make(chan error, 1)
	canonical.RegistrationMu.Lock()
	go func() {
		private.RegistrationMu.Lock()
		defer private.RegistrationMu.Unlock()
		close(started)
		err := private.LockCanonicalForRegistration(canonical)
		if err == nil {
			canonical.RegistrationMu.Unlock()
		}
		finish <- err
	}()
	<-started
	canonical.RegistrationMu.Unlock()
	select {
	case err := <-finish:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("private/canonical deadlock")
	}
	// A published UE cannot be used as P, even if no callback is running.
	canonical.RegistrationMu.Lock()
	require.Error(t, canonical.LockCanonicalForRegistration(private))
	canonical.RegistrationMu.Unlock()
}

func TestCanonicalClosesBeforeHandoff(t *testing.T) {
	self := GetSelf()
	saved := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = saved })
	canonical := self.NewAmfUe("imsi-208930000004006")
	t.Cleanup(canonical.Remove)
	private := self.NewAmfUe("")
	private.Supi = canonical.Supi
	t.Cleanup(private.Remove)
	started, done := make(chan struct{}), make(chan error, 1)
	canonical.RegistrationMu.Lock()
	go func() {
		private.RegistrationMu.Lock()
		defer private.RegistrationMu.Unlock()
		close(started)
		err := private.LockCanonicalForRegistration(canonical)
		if err == nil {
			canonical.RegistrationMu.Unlock()
		}
		done <- err
	}()
	<-started
	snapshot := &AccessRetirementSnapshot{owner: canonical, Access: models.AccessType_3_GPP_ACCESS, LocalComplete: true}
	require.NoError(t, canonical.TryCloseRetiredUE(snapshot))
	canonical.RegistrationMu.Unlock()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("handoff waits after closure")
	}
	require.True(t, canonical.IsClosing())
}
