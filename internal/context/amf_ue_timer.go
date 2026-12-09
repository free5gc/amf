package context

import (
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

// The 5GMM timer fields of AmfUe are started by one procedure, stopped by
// another procedure or by a release, and cleared by the timer's own goroutine,
// each on its own goroutine.  Every access goes through ue.timerMu.  Only the
// caller that removes a Timer from its field stops it, after the lock is
// released, so a Timer is stopped at most once (a second Timer.Stop panics).
// A Timer's callbacks act only while it is still in its field.  A timer is
// started before the message it guards is sent, because the answer can be
// handled on another goroutine, and the timer stopped, before the send returns.

// takeTimer removes and returns the timer held in field.
func (ue *AmfUe) takeTimer(field **Timer) *Timer {
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	timer := *field
	*field = nil
	delete(ue.timerOwners, field)
	return timer
}

// clearTimer clears field if it still holds timer and reports whether it did.
func (ue *AmfUe) clearTimer(field **Timer, timer *Timer) bool {
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	if *field != timer {
		return false
	}
	*field = nil
	delete(ue.timerOwners, field)
	return true
}

func (ue *AmfUe) hasTimer(field **Timer) bool {
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	return *field != nil
}

// startTimer publishes a new timer in field and then starts it.  A timer that
// is still running in field is stopped: otherwise it would keep
// retransmitting and later run its abort callback against the procedure that
// replaced it.  The callbacks run only while field still holds this timer, so
// an expiry that was already pending when the timer was stopped or replaced
// does nothing.  When the timer runs out, field is cleared before cancel runs.
// expired gets an abort function that ends the timer from its own callback: it
// clears field and stops the timer if field still holds it, and reports
// whether it did.
func (ue *AmfUe) startTimer(field **Timer, cfg factory.TimerValue,
	expired func(expireTimes int32, abort func() bool), cancel func(),
	initialRetryTimes ...int32,
) {
	ue.startScopedTimer(field, cfg, TimerScope{}, expired, cancel, initialRetryTimes...)
}

func (ue *AmfUe) startSimpleTimer(field **Timer, cfg factory.TimerValue,
	expired func(expireTimes int32), cancel func(), scopes ...TimerScope,
) {
	scope := firstTimerScope(scopes)
	ue.startScopedTimer(field, cfg, scope, func(expireTimes int32, _ func() bool) { expired(expireTimes) }, cancel)
}

// StartT3513 starts the paging timer T3513, replacing (and stopping) any
// running T3513.  expired runs on every expiry; cancel runs once after the
// last one, when T3513 has already been cleared.
func (ue *AmfUe) StartT3513(
	cfg factory.TimerValue,
	expired func(expireTimes int32),
	cancel func(),
	scopes ...TimerScope,
) {
	ue.startSimpleTimer(&ue.T3513, cfg, expired, cancel, scopes...)
}

// StartT3522 starts T3522 (deregistration request); see StartT3513.
func (ue *AmfUe) StartT3522(
	cfg factory.TimerValue,
	expired func(expireTimes int32),
	cancel func(),
	scopes ...TimerScope,
) {
	ue.startSimpleTimer(&ue.T3522, cfg, expired, cancel, scopes...)
}

// StartT3550 starts T3550 (registration accept); see StartT3513.  expired
// also gets an abort function that stops this T3550 if it is still the running
// one, for a lower layer failure before Registration Complete.
func (ue *AmfUe) StartT3550(cfg factory.TimerValue, expired func(expireTimes int32, abort func() bool),
	cancel func(),
	initialRetryTimes ...int32,
) {
	ue.startTimer(&ue.T3550, cfg, expired, cancel, initialRetryTimes...)
}

// StartT3555 starts T3555 (configuration update command); see StartT3513.
func (ue *AmfUe) StartT3555(
	cfg factory.TimerValue,
	expired func(expireTimes int32),
	cancel func(),
	scopes ...TimerScope,
) {
	ue.startSimpleTimer(&ue.T3555, cfg, expired, cancel, scopes...)
}

// StartT3560 starts T3560 (authentication request, security mode command);
// see StartT3513.
func (ue *AmfUe) StartT3560(
	cfg factory.TimerValue,
	expired func(expireTimes int32),
	cancel func(),
	scopes ...TimerScope,
) {
	ue.startSimpleTimer(&ue.T3560, cfg, expired, cancel, scopes...)
}

// StartT3565 starts T3565 (notification); see StartT3513.
func (ue *AmfUe) StartT3565(
	cfg factory.TimerValue,
	expired func(expireTimes int32),
	cancel func(),
	scopes ...TimerScope,
) {
	ue.startSimpleTimer(&ue.T3565, cfg, expired, cancel, scopes...)
}

// StartT3570 starts T3570 (identity request); see StartT3513.
func (ue *AmfUe) StartT3570(
	cfg factory.TimerValue,
	expired func(expireTimes int32),
	cancel func(),
	scopes ...TimerScope,
) {
	ue.startSimpleTimer(&ue.T3570, cfg, expired, cancel, scopes...)
}

// HasT3550 reports whether T3550 is running, i.e. a Registration Accept is
// waiting for Registration Complete.
func (ue *AmfUe) HasT3550() bool {
	return ue.hasTimer(&ue.T3550)
}

// SetRegistrationAcceptResend records an accept resend without a retry count.
func (ue *AmfUe) SetRegistrationAcceptResend(resend func()) {
	if resend == nil {
		ue.SetRegistrationAcceptResendWithRetryCount(nil)
		return
	}
	ue.SetRegistrationAcceptResendWithRetryCount(func(int32) { resend() })
}

// SetRegistrationAcceptResendWithRetryCount records how to resend the pending accept, including
// when T3550 is disabled. Clear it when the registration or its connection ends.
func (ue *AmfUe) SetRegistrationAcceptResendWithRetryCount(resend func(int32), scopes ...TimerScope) {
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	if resend != nil && !ue.timerScopeAdmittedLocked(firstTimerScope(scopes)) {
		return
	}
	ue.registrationAcceptResend = resend
	ue.registrationAcceptOwner = nil
	if resend != nil {
		ue.registrationAcceptOwner = &registrationAcceptOwnership{Scope: firstTimerScope(scopes)}
	}
}

// RegistrationAcceptSent reports whether a Registration Accept is waiting for
// Registration Complete: T3550 is running or, in a configuration without
// T3550, the accept has been sent.
func (ue *AmfUe) RegistrationAcceptSent() bool {
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	return ue.T3550 != nil || ue.registrationAcceptResend != nil
}

// ResendRegistrationAccept resends the Registration Accept that is waiting for
// Registration Complete, and reports whether there is one.  A running T3550
// resends it at once and restarts, without counting an expiry (see
// Timer.Retransmit); in a configuration without T3550 the accept is sent again.
func (ue *AmfUe) ResendRegistrationAccept() bool {
	return ue.resendRegistrationAccept(false)
}

// ResendRegistrationAcceptLocked is for NAS callers already holding G. Phase4D
// must switch the overlapping-registration caller before enabling the fence.
func (ue *AmfUe) ResendRegistrationAcceptLocked() bool {
	return ue.resendRegistrationAccept(true)
}

func (ue *AmfUe) resendRegistrationAccept(locked bool) bool {
	ue.timerMu.Lock()
	timer, resend, owner := ue.T3550, ue.registrationAcceptResend, ue.registrationAcceptOwner
	if timer != nil {
		timer.Retransmit()
	}
	ue.timerMu.Unlock()
	if timer == nil && resend != nil {
		if locked {
			ue.runRegistrationAcceptResendLocked(owner, resend)
		} else {
			ue.runRegistrationAcceptResend(owner, resend)
		}
	}
	return timer != nil || resend != nil
}

// RegistrationAcceptResend snapshots the pending accept and its retry count
// before the old connection's timers are stopped during reconciliation.
func (ue *AmfUe) RegistrationAcceptResend() (func(int32), int32) {
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	var retries int32
	if ue.T3550 != nil {
		retries = ue.T3550.ExpireTimes()
	}
	return ue.registrationAcceptResend, retries
}

// StopAll5GSMMTimers stops every 5GMM timer of the UE and, if paging was in
// progress, ends the paging procedure.  A Registration Accept sent without
// T3550 is no longer resent either.
func (ue *AmfUe) StopAll5GSMMTimers() {
	if timer := ue.takeTimer(&ue.T3513); timer != nil {
		timer.Stop()
		if ue.OnGoing(models.AccessType_3_GPP_ACCESS).Procedure == OnGoingProcedurePaging {
			ue.SetOnGoing(models.AccessType_3_GPP_ACCESS, &OnGoing{
				Procedure: OnGoingProcedureNothing,
			})
		}
	}
	for _, field := range []**Timer{&ue.T3522, &ue.T3550, &ue.T3560, &ue.T3565, &ue.T3570, &ue.T3555} {
		if timer := ue.takeTimer(field); timer != nil {
			timer.Stop()
		}
	}
	ue.SetRegistrationAcceptResend(nil)
}
