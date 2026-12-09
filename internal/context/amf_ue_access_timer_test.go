package context

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

var ownedTimerConfig = factory.TimerValue{Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4}

func newOwnedTimerUE(t *testing.T) *AmfUe {
	t.Helper()
	ue := &AmfUe{}
	ue.init()
	ue.RegistrationMu.Lock()
	ue.EnableTimerCallbackFenceLocked()
	ue.RegistrationMu.Unlock()
	t.Cleanup(func() {
		ue.StopAll5GSMMTimers()
		ue.RanUeMu.Lock()
		ue.stopMobileReachableTimers()
		ue.RanUeMu.Unlock()
	})
	return ue
}

func stopOwnedAccess(t *testing.T, ue *AmfUe, access models.AccessType) []TimerScope {
	t.Helper()
	ue.RegistrationMu.Lock()
	defer ue.RegistrationMu.Unlock()
	scopes, err := ue.StopAccess5GMMTimersLocked(access)
	require.NoError(t, err)
	return scopes
}

func otherTimerAccess(a models.AccessType) models.AccessType {
	if a == models.AccessType_3_GPP_ACCESS {
		return models.AccessType_NON_3_GPP_ACCESS
	}
	return models.AccessType_3_GPP_ACCESS
}

func TestTimerRequiredAndAffectedAccess(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, required := range []models.AccessType{target, otherTimerAccess(target)} {
			for _, affected := range []models.AccessType{target, otherTimerAccess(target)} {
				t.Run(string(target)+"/"+string(required)+"/"+string(affected), func(t *testing.T) {
					ue := newOwnedTimerUE(t)
					scope := TimerScope{RequiredAccess: required, AffectedAccess: AccessMaskFor(affected)}
					pending := &N1N2Message{}
					ue.SetPendingN1N2Message(pending)
					scope.Pending = pending
					ue.StartT3565(ownedTimerConfig, func(int32) {}, func() {}, scope)
					before, got, known := ue.TimerScopeSnapshot(&ue.T3565)
					require.True(t, known)
					require.Equal(t, scope, got)
					stopped := stopOwnedAccess(t, ue, target)
					after, _, _ := ue.TimerScopeSnapshot(&ue.T3565)
					if required == target || affected == target {
						assert.Nil(t, after)
						require.Len(t, stopped, 1)
						assert.Equal(t, scope, stopped[0])
					} else {
						assert.Same(t, before, after)
						assert.Empty(t, stopped)
					}
					assert.Same(
						t,
						pending,
						ue.PendingN1N2Message(),
						"context primitive returns ownership snapshot; network notifier runs outside context",
					)
				})
			}
		}
	}
}

func TestOtherOnlyT3522Preserved(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(target), func(t *testing.T) {
			ue := newOwnedTimerUE(t)
			other := otherTimerAccess(target)
			scope := SingleAccessTimerScope(other, nil)
			ue.DeregistrationTargetAccessType = uint8(AccessMaskFor(other))
			ue.StartT3522(ownedTimerConfig, func(int32) {}, func() {}, scope)
			before, _, _ := ue.TimerScopeSnapshot(&ue.T3522)
			atomic.StoreInt32(&before.expireTimes, 2)
			stopped := stopOwnedAccess(t, ue, target)
			assert.Empty(t, stopped)
			after, actual, known := ue.TimerScopeSnapshot(&ue.T3522)
			assert.True(t, known)
			assert.Same(t, before, after)
			assert.Equal(t, scope, actual)
			assert.EqualValues(t, 2, after.ExpireTimes())
			assert.Equal(t, uint8(AccessMaskFor(other)), ue.DeregistrationTargetAccessType)
		})
	}
}

func TestTargetOnlyT3522Cancelled(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		for _, required := range []models.AccessType{target, otherTimerAccess(target)} {
			t.Run(string(target)+"/"+string(required), func(t *testing.T) {
				ue := newOwnedTimerUE(t)
				scope := TimerScope{RequiredAccess: required, AffectedAccess: AccessMaskFor(target)}
				ue.StartT3522(ownedTimerConfig, func(int32) {}, func() {}, scope)
				timer, _, _ := ue.TimerScopeSnapshot(&ue.T3522)
				stopped := stopOwnedAccess(t, ue, target)
				require.Len(t, stopped, 1)
				assert.Equal(t, scope, stopped[0])
				after, _, known := ue.TimerScopeSnapshot(&ue.T3522)
				assert.Nil(t, after)
				assert.False(t, known)
				select {
				case <-timer.done:
				default:
					t.Fatal("exact target timer was not stopped")
				}
			})
		}
	}
}

func TestMixedT3522Preflight(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		other := otherTimerAccess(target)
		for _, scope := range []TimerScope{
			{
				RequiredAccess: target,
				AffectedAccess: AccessBoth,
			},
			{
				RequiredAccess: other,
				AffectedAccess: AccessBoth,
			},
			{
				RequiredAccess: target,
				AffectedAccess: AccessMaskFor(other),
			},
		} {
			t.Run(
				string(target)+"/"+string(scope.RequiredAccess)+"/"+string(rune(scope.AffectedAccess+'0')),
				func(t *testing.T) {
					ue := newOwnedTimerUE(t)
					ue.State[target].Set(Registered)
					ue.StartT3522(ownedTimerConfig, func(int32) {}, func() {}, scope)
					timer, _, _ := ue.TimerScopeSnapshot(&ue.T3522)
					atomic.StoreInt32(&timer.expireTimes, 2)
					ue.RegistrationMu.Lock()
					_, err := ue.StopAccess5GMMTimersLocked(target)
					ue.RegistrationMu.Unlock()
					require.ErrorContains(t, err, "mixed T3522")
					actual, got, known := ue.TimerScopeSnapshot(&ue.T3522)
					assert.True(t, known)
					assert.Same(t, timer, actual)
					assert.Equal(t, scope, got)
					assert.EqualValues(t, 2, timer.ExpireTimes())
					assert.Equal(t, AccessMask(0), ue.blockedTimerAccess)
					assert.True(t, ue.State[target].Is(Registered))
				},
			)
		}
	}
}

func TestUnknownTimerOwnerPreflight(t *testing.T) {
	for _, kind := range []string{"legacy", "pointer mismatch", "invalid scope", "stale pending", "invalid RanUe"} {
		t.Run(kind, func(t *testing.T) {
			ue := newOwnedTimerUE(t)
			scope := SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil)
			switch kind {
			case "legacy":
				scope = TimerScope{}
			case "invalid scope":
				scope.AffectedAccess = 0
			case "stale pending":
				scope.Pending = &N1N2Message{}
			case "invalid RanUe":
				scope.RanUe = &RanUe{}
			}
			ue.StartT3560(ownedTimerConfig, func(int32) {}, func() {}, scope)
			timer, _, _ := ue.TimerScopeSnapshot(&ue.T3560)
			if kind == "pointer mismatch" {
				ue.timerMu.Lock()
				owner := ue.timerOwners[&ue.T3560]
				owner.Timer = nil
				ue.timerOwners[&ue.T3560] = owner
				ue.timerMu.Unlock()
			}
			require.Error(t, ue.PreflightAccessTimers(models.AccessType_NON_3_GPP_ACCESS))
			ue.RegistrationMu.Lock()
			_, err := ue.StopAccess5GMMTimersLocked(models.AccessType_NON_3_GPP_ACCESS)
			ue.RegistrationMu.Unlock()
			require.Error(t, err)
			actual, _, _ := ue.TimerScopeSnapshot(&ue.T3560)
			assert.Same(t, timer, actual)
			assert.Zero(t, ue.blockedTimerAccess)
		})
	}
}

func TestExpiredCallbackRevalidatesAfterGate(t *testing.T) {
	ue := newOwnedTimerUE(t)
	target := models.AccessType_3_GPP_ACCESS
	ue.StartT3550Scoped(SingleAccessTimerScope(target, nil), ownedTimerConfig, func(int32, func() bool) {}, func() {})
	old, _, _ := ue.TimerScopeSnapshot(&ue.T3550)
	ue.RegistrationMu.Lock()
	entered, done := make(chan struct{}), make(chan struct{})
	go func() {
		close(entered)
		ue.runOwnedTimerCallback(&ue.T3550, old, true, func() { ue.State[target].Set(Registered) })
		close(done)
	}()
	<-entered
	_, err := ue.StopAccess5GMMTimersLocked(target)
	require.NoError(t, err)
	ue.State[target].Set(Deregistered)
	// Stop returns while the callback is still excluded by G; it cannot join it.
	ue.RegistrationMu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("old callback did not finish")
	}
	assert.True(t, ue.State[target].Is(Deregistered))
	timer, _, _ := ue.TimerScopeSnapshot(&ue.T3550)
	assert.Nil(t, timer)
}

func TestReplacedTimerCallbackDoesNotTouchNew(t *testing.T) {
	ue := newOwnedTimerUE(t)
	access := models.AccessType_3_GPP_ACCESS
	scope := SingleAccessTimerScope(access, nil)
	ue.StartT3550Scoped(scope, ownedTimerConfig, func(int32, func() bool) {}, func() {})
	old, _, _ := ue.TimerScopeSnapshot(&ue.T3550)
	ue.RegistrationMu.Lock()
	started, done := make(chan struct{}), make(chan struct{})
	var called atomic.Bool
	go func() {
		close(started)
		ue.runOwnedTimerCallback(&ue.T3550, old, true, func() { called.Store(true) })
		close(done)
	}()
	<-started
	ue.StartT3550Scoped(scope, ownedTimerConfig, func(int32, func() bool) {}, func() {})
	replacement, _, _ := ue.TimerScopeSnapshot(&ue.T3550)
	ue.RegistrationMu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("callback blocked")
	}
	current, _, known := ue.TimerScopeSnapshot(&ue.T3550)
	assert.True(t, known)
	assert.Same(t, replacement, current)
	assert.False(t, called.Load())
}

func TestStopAccessTimersPreservesOther(t *testing.T) {
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(target), func(t *testing.T) {
			ue := newOwnedTimerUE(t)
			other := otherTimerAccess(target)
			scope := SingleAccessTimerScope(other, nil)
			ue.StartT3513(ownedTimerConfig, func(int32) {}, func() {}, scope)
			ue.StartT3550Scoped(scope, ownedTimerConfig, func(int32, func() bool) {}, func() {})
			ue.SetRegistrationAcceptResendWithRetryCount(func(int32) {}, scope)
			ue.StartT3560(ownedTimerConfig, func(int32) {}, func() {}, SingleAccessTimerScope(target, nil))
			paging, _, _ := ue.TimerScopeSnapshot(&ue.T3513)
			accept, _, _ := ue.TimerScopeSnapshot(&ue.T3550)
			resend := ue.registrationAcceptOwner
			stopOwnedAccess(t, ue, target)
			actual, _, _ := ue.TimerScopeSnapshot(&ue.T3513)
			assert.Same(t, paging, actual)
			actual, _, _ = ue.TimerScopeSnapshot(&ue.T3550)
			assert.Same(t, accept, actual)
			assert.Same(t, resend, ue.registrationAcceptOwner)
			ue.StartT3570(ownedTimerConfig, func(int32) {}, func() {}, SingleAccessTimerScope(target, nil))
			blocked, _, _ := ue.TimerScopeSnapshot(&ue.T3570)
			assert.Nil(t, blocked)
			ue.RegistrationMu.Lock()
			require.NoError(t, ue.ReopenAccessTimersLocked(target))
			ue.RegistrationMu.Unlock()
			ue.StartT3570(ownedTimerConfig, func(int32) {}, func() {}, SingleAccessTimerScope(target, nil))
			reopened, _, known := ue.TimerScopeSnapshot(&ue.T3570)
			assert.True(t, known)
			assert.NotNil(t, reopened)
		})
	}
}

func TestThreeGPPTimerOwnership(t *testing.T) {
	for _, implicit := range []bool{false, true} {
		name := "Mobile"
		if implicit {
			name = "Implicit"
		}
		t.Run(name, func(t *testing.T) {
			ue := newOwnedTimerUE(t)
			ue.T3512Value = 3600
			ue.RanUeMu.Lock()
			field := &ue.MobileReachableTimer
			if implicit {
				ue.startImplicitDeregistrationTimer(time.Hour)
				field = &ue.ImplicitDeregistrationTimer
			} else {
				ue.startMobileReachableTimer()
			}
			ue.RanUeMu.Unlock()
			before, scope, known := ue.TimerScopeSnapshot(field)
			require.True(t, known)
			assert.Equal(t, models.AccessType_3_GPP_ACCESS, scope.RequiredAccess)
			assert.Equal(t, Access3GPP, scope.AffectedAccess)
			stopOwnedAccess(t, ue, models.AccessType_NON_3_GPP_ACCESS)
			after, _, _ := ue.TimerScopeSnapshot(field)
			assert.Same(t, before, after)
			stopOwnedAccess(t, ue, models.AccessType_3_GPP_ACCESS)
			after, _, known = ue.TimerScopeSnapshot(field)
			assert.Nil(t, after)
			assert.False(t, known)
		})
	}
}

func TestTimerPendingAndRanOwnership(t *testing.T) {
	ue := newOwnedTimerUE(t)
	a := models.AccessType_3_GPP_ACCESS
	ran := &AmfRan{AnType: a, Log: logger.NgapLog}
	old, newRan := &RanUe{Ran: ran}, &RanUe{Ran: ran}
	ue.AttachRanUe(old)
	pending := &N1N2Message{}
	ue.SetPendingN1N2Message(pending)
	scope := SingleAccessTimerScope(a, old)
	scope.Pending = pending
	ue.StartT3565(ownedTimerConfig, func(int32) {}, func() {}, scope)
	timer, _, _ := ue.TimerScopeSnapshot(&ue.T3565)
	ue.SetPendingN1N2Message(&N1N2Message{})
	var called atomic.Bool
	ue.runOwnedTimerCallback(&ue.T3565, timer, false, func() { called.Store(true) })
	assert.False(t, called.Load())
	ue.SetPendingN1N2Message(pending)
	ue.AttachRanUe(newRan)
	ue.runOwnedTimerCallback(&ue.T3565, timer, false, func() { called.Store(true) })
	assert.False(t, called.Load())
	require.ErrorContains(t, ue.PreflightAccessTimers(a), "RanUe")
}

func TestRegistrationAcceptResendOwnership(t *testing.T) {
	ue := newOwnedTimerUE(t)
	scope := SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil)
	var called atomic.Bool
	ue.SetRegistrationAcceptResendWithRetryCount(func(int32) { called.Store(true) }, scope)
	old := ue.registrationAcceptOwner
	ue.SetRegistrationAcceptResendWithRetryCount(func(int32) {}, scope)
	ue.runRegistrationAcceptResend(old, func(int32) { called.Store(true) })
	assert.False(t, called.Load())
	stopOwnedAccess(t, ue, models.AccessType_3_GPP_ACCESS)
	assert.False(t, ue.RegistrationAcceptSent())
	// A synchronous NAS caller already holding G must use the Locked primitive.
	done := make(chan struct{})
	go func() {
		ue.RegistrationMu.Lock()
		assert.NoError(t, ue.ReopenAccessTimersLocked(models.AccessType_3_GPP_ACCESS))
		ue.SetRegistrationAcceptResendWithRetryCount(func(int32) { called.Store(true) }, scope)
		ue.ResendRegistrationAcceptLocked()
		ue.RegistrationMu.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Locked resend re-entered G")
	}
	assert.True(t, called.Load())
}

func TestScopedTimerStopRequiresFence(t *testing.T) {
	ue := &AmfUe{}
	ue.init()
	t.Cleanup(ue.StopAll5GSMMTimers)
	ue.StartT3560(ownedTimerConfig, func(int32) {}, func() {}, SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil))
	before, _, _ := ue.TimerScopeSnapshot(&ue.T3560)
	ue.RegistrationMu.Lock()
	_, err := ue.StopAccess5GMMTimersLocked(models.AccessType_3_GPP_ACCESS)
	ue.RegistrationMu.Unlock()
	require.ErrorContains(t, err, "not integrated")
	after, _, known := ue.TimerScopeSnapshot(&ue.T3560)
	assert.True(t, known)
	assert.Same(t, before, after)
	assert.Zero(t, ue.blockedTimerAccess)
}

func TestTimerEngineCallbackFence(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		name := "expiry"
		if terminal {
			name = "cancel"
		}
		t.Run(name, func(t *testing.T) {
			ue := newOwnedTimerUE(t)
			done := make(chan bool, 1)
			check := func() {
				acquired := ue.RegistrationMu.TryLock()
				if acquired {
					ue.RegistrationMu.Unlock()
				}
				ue.StopT3560()
				done <- !acquired
			}
			retries := 1000
			if terminal {
				retries = 0
			}
			ue.StartT3560(
				factory.TimerValue{Enable: true, ExpireTime: time.Millisecond, MaxRetryTimes: retries},
				func(int32) { check() },
				check,
				SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil),
			)
			select {
			case held := <-done:
				assert.True(t, held, "real engine callback must hold G")
			case <-time.After(5 * time.Second):
				t.Fatal("engine callback did not fire")
			}
			timer, _, known := ue.TimerScopeSnapshot(&ue.T3560)
			assert.Nil(t, timer)
			assert.False(t, known)
		})
	}
}
