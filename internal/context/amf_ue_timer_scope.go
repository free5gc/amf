package context

import (
	"fmt"
	"sync/atomic"
	"time"

	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

type AccessMask uint8

const (
	Access3GPP AccessMask = 1 << iota
	AccessNon3GPP
	AccessBoth = Access3GPP | AccessNon3GPP
)

func AccessMaskFor(access models.AccessType) AccessMask {
	switch access {
	case models.AccessType_3_GPP_ACCESS:
		return Access3GPP
	case models.AccessType_NON_3_GPP_ACCESS:
		return AccessNon3GPP
	}
	return 0
}

// RequiredAccess is transport; AffectedAccess is the logical procedure target.
// Pending and RanUe identify immutable published attempts, never a replacement.
// Zero scope is legacy/unknown ownership and fails retirement preflight.
type TimerScope struct {
	RequiredAccess models.AccessType
	AffectedAccess AccessMask
	RanUe          *RanUe
	Pending        *N1N2Message
}

func SingleAccessTimerScope(access models.AccessType, ran *RanUe) TimerScope {
	return TimerScope{RequiredAccess: access, AffectedAccess: AccessMaskFor(access), RanUe: ran}
}

func (s TimerScope) valid() bool {
	return AccessMaskFor(s.RequiredAccess) != 0 && s.AffectedAccess != 0 && s.AffectedAccess & ^AccessBoth == 0 &&
		(s.RanUe == nil || (s.RanUe.Ran != nil && s.RanUe.Ran.AnType == s.RequiredAccess))
}

func (s TimerScope) dependsOn(mask AccessMask) bool {
	return (AccessMaskFor(s.RequiredAccess)|s.AffectedAccess)&mask != 0
}

func firstTimerScope(scopes []TimerScope) TimerScope {
	if len(scopes) == 1 {
		return scopes[0]
	}
	return TimerScope{}
}

type timerOwnership struct {
	Timer *Timer
	Scope TimerScope
}
type registrationAcceptOwnership struct{ Scope TimerScope }

func (ue *AmfUe) timerScopeAdmittedLocked(scope TimerScope) bool {
	if ue.blockedTimerAccess == 0 {
		return true
	}
	return scope.valid() && !scope.dependsOn(ue.blockedTimerAccess)
}

func (ue *AmfUe) publishTimerLocked(field **Timer, timer *Timer, scope TimerScope) (*Timer, bool) {
	if !ue.timerScopeAdmittedLocked(scope) {
		return nil, false
	}
	if ue.timerOwners == nil {
		ue.timerOwners = make(map[**Timer]timerOwnership)
	}
	replaced := *field
	*field = timer
	ue.timerOwners[field] = timerOwnership{timer, scope}
	return replaced, true
}

// EnableTimerCallbackFenceLocked is an integration primitive, not automatic NAS
// admission. Caller holds RegistrationMu and must have audited all downstream
// callbacks for G re-entry. Enable only on a private/quiescent UE before timer
// callbacks start; it cannot retroactively fence a legacy callback already in
// flight. Production activation occurs in NewAmfUe, before publication.
func (ue *AmfUe) EnableTimerCallbackFenceLocked() {
	ue.timerMu.Lock()
	ue.timerCallbackFence = true
	ue.timerMu.Unlock()
}

func (ue *AmfUe) withTimerCallbackGate(fn func()) {
	ue.timerMu.Lock()
	gated := ue.timerCallbackFence
	ue.timerMu.Unlock()
	// Neither timerMu nor RanUeMu is held while waiting for RegistrationMu.
	if gated {
		ue.RegistrationMu.Lock()
		defer ue.RegistrationMu.Unlock()
	}
	fn()
}

// Called under RanUeMu then timerMu; pending getters never acquire either lock.
func (ue *AmfUe) timerOwnerValidLocked(field **Timer, expected *Timer) bool {
	if *field != expected {
		return false
	}
	owner, ok := ue.timerOwners[field]
	if !ok || owner.Timer != expected {
		return !ue.timerCallbackFence && ue.blockedTimerAccess == 0
	}
	if !ue.timerScopeAdmittedLocked(owner.Scope) {
		return false
	}
	if ue.timerCallbackFence && !owner.Scope.valid() {
		// Legacy unknown scope remains usable ONLY before any access is blocked.
		// Retirement preflight rejects it without mutation, so it can never
		// survive retirement and revive a retired access. Malformed owners fail.
		legacy := owner.Scope.RequiredAccess == "" && owner.Scope.AffectedAccess == 0 && owner.Scope.RanUe == nil
		if !legacy || ue.blockedTimerAccess != 0 {
			return false
		}
	}
	if owner.Scope.Pending != nil && ue.PendingN1N2Message() != owner.Scope.Pending {
		return false
	}
	if ran := owner.Scope.RanUe; ran != nil {
		// A missing connection can invoke the existing lower-layer-failure callback;
		// a different current connection cannot inherit this old attempt.
		if current := ue.RanUe[owner.Scope.RequiredAccess]; current != nil && current != ran {
			return false
		}
	}
	return true
}

func (ue *AmfUe) runOwnedTimerCallback(field **Timer, expected *Timer, terminal bool, fn func()) {
	ue.withTimerCallbackGate(func() {
		ue.RanUeMu.RLock()
		ue.timerMu.Lock()
		valid := ue.timerOwnerValidLocked(field, expected)
		if valid && terminal {
			*field = nil
			delete(ue.timerOwners, field)
		}
		ue.timerMu.Unlock()
		ue.RanUeMu.RUnlock()
		if valid {
			fn()
		}
	})
}

func (ue *AmfUe) startScopedTimer(field **Timer, cfg factory.TimerValue, scope TimerScope,
	expired func(int32, func() bool), cancel func(), retries ...int32,
) {
	timer := newTimer(cfg.ExpireTime, cfg.MaxRetryTimes)
	if len(retries) != 0 {
		atomic.StoreInt32(&timer.expireTimes, retries[0])
	}
	ue.timerMu.Lock()
	replaced, admitted := ue.publishTimerLocked(field, timer, scope)
	ue.timerMu.Unlock()
	if !admitted {
		timer.Stop()
		timer.ticker.Stop()
		return
	}
	if replaced != nil {
		replaced.Stop()
	}
	abort := func() bool {
		if !ue.clearTimer(field, timer) {
			return false
		}
		timer.Stop()
		return true
	}
	timer.start(
		func(n int32) { ue.runOwnedTimerCallback(field, timer, false, func() { expired(n, abort) }) },
		func() { ue.runOwnedTimerCallback(field, timer, true, cancel) },
	)
}

func (ue *AmfUe) StartT3550Scoped(
	scope TimerScope,
	cfg factory.TimerValue,
	expired func(int32, func() bool),
	cancel func(),
	retries ...int32,
) {
	ue.startScopedTimer(&ue.T3550, cfg, scope, expired, cancel, retries...)
}

func (ue *AmfUe) timerFields() []**Timer {
	return []**Timer{
		&ue.T3513,
		&ue.T3522,
		&ue.T3550,
		&ue.T3555,
		&ue.T3560,
		&ue.T3565,
		&ue.T3570,
		&ue.MobileReachableTimer,
		&ue.ImplicitDeregistrationTimer,
	}
}

// TimerScopeSnapshot returns pointer and scope from the same critical section.
func (ue *AmfUe) TimerScopeSnapshot(field **Timer) (*Timer, TimerScope, bool) {
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	owner, ok := ue.timerOwners[field]
	return *field, owner.Scope, ok && owner.Timer == *field && *field != nil
}

func (ue *AmfUe) preflightAccessTimersLocked(access models.AccessType) error {
	mask := AccessMaskFor(access)
	if mask == 0 {
		return fmt.Errorf("invalid target access %q", access)
	}
	for _, field := range ue.timerFields() {
		if *field == nil {
			continue
		}
		owner, ok := ue.timerOwners[field]
		if !ok || owner.Timer != *field || !owner.Scope.valid() {
			return fmt.Errorf("unknown timer owner")
		}
		if owner.Scope.Pending != nil && ue.PendingN1N2Message() != owner.Scope.Pending {
			return fmt.Errorf("stale pending timer owner")
		}
		if owner.Scope.RanUe != nil {
			if current := ue.RanUe[owner.Scope.RequiredAccess]; current != nil && current != owner.Scope.RanUe {
				return fmt.Errorf("stale RanUe timer owner")
			}
		}
		if field == &ue.T3522 &&
			(owner.Scope.AffectedAccess == AccessBoth ||
				(owner.Scope.AffectedAccess&mask == 0 &&
					AccessMaskFor(owner.Scope.RequiredAccess)&mask != 0)) {
			return fmt.Errorf("mixed T3522 scope")
		}
	}
	if ue.registrationAcceptResend != nil &&
		(ue.registrationAcceptOwner == nil || !ue.registrationAcceptOwner.Scope.valid()) {
		return fmt.Errorf("unknown registration accept owner")
	}
	if owner := ue.registrationAcceptOwner; owner != nil && owner.Scope.RanUe != nil {
		if current := ue.RanUe[owner.Scope.RequiredAccess]; current != nil && current != owner.Scope.RanUe {
			return fmt.Errorf("stale registration accept owner")
		}
	}
	return nil
}

// PreflightAccessTimers is read-only. Stop repeats it atomically before mutation.
func (ue *AmfUe) PreflightAccessTimers(access models.AccessType) error {
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	return ue.preflightAccessTimersLocked(access)
}

// StopAccess5GMMTimersLocked requires RegistrationMu and an enabled callback
// fence. No Stop joins a callback. Returns exact scopes for external failure
// notifications; context performs no network I/O or FSM retirement.
func (ue *AmfUe) StopAccess5GMMTimersLocked(access models.AccessType) ([]TimerScope, error) {
	return ue.stopAccess5GMMTimersLocked(access, nil)
}

// before runs under R/T after preflight, before any mutation; pure snapshot only.
func (ue *AmfUe) stopAccess5GMMTimersLocked(access models.AccessType, before func() error) ([]TimerScope, error) {
	ue.RanUeMu.Lock()
	ue.timerMu.Lock()
	if err := ue.preflightAccessTimersLocked(access); err != nil {
		ue.timerMu.Unlock()
		ue.RanUeMu.Unlock()
		return nil, err
	}
	if !ue.timerCallbackFence {
		ue.timerMu.Unlock()
		ue.RanUeMu.Unlock()
		return nil, fmt.Errorf("timer callback fence not integrated")
	}
	if before != nil {
		if err := before(); err != nil {
			ue.timerMu.Unlock()
			ue.RanUeMu.Unlock()
			return nil, err
		}
	}
	mask := AccessMaskFor(access)
	var timers []*Timer
	var scopes []TimerScope
	ue.retiringAccess |= mask
	ue.blockedTimerAccess |= mask
	for _, field := range ue.timerFields() {
		if *field != nil && ue.timerOwners[field].Scope.dependsOn(mask) {
			timers = append(timers, *field)
			scopes = append(scopes, ue.timerOwners[field].Scope)
			*field = nil
			delete(ue.timerOwners, field)
		}
	}
	if owner := ue.registrationAcceptOwner; owner != nil && owner.Scope.dependsOn(mask) {
		scopes = append(scopes, owner.Scope)
		ue.registrationAcceptResend = nil
		ue.registrationAcceptOwner = nil
	}
	ue.timerMu.Unlock()
	ue.RanUeMu.Unlock()
	for _, timer := range timers {
		timer.Stop()
	}
	return scopes, nil
}

// ReopenAccessTimersLocked is only for authenticated admission under G (Phase4D).
func (ue *AmfUe) ReopenAccessTimersLocked(access models.AccessType) error {
	mask := AccessMaskFor(access)
	if mask == 0 {
		return fmt.Errorf("invalid access")
	}
	ue.RanUeMu.Lock()
	defer ue.RanUeMu.Unlock()
	if ue.closing {
		return fmt.Errorf("UE is closing")
	}
	ue.timerMu.Lock()
	delete(ue.UdmRetirements, access) // G: a lawful new registration owns a new callback operation
	ue.retiringAccess &^= mask
	ue.blockedTimerAccess &^= mask
	ue.timerMu.Unlock()
	return nil
}

func (ue *AmfUe) runRegistrationAcceptResend(owner *registrationAcceptOwnership, resend func(int32)) {
	ue.withTimerCallbackGate(func() {
		ue.runRegistrationAcceptResendLocked(owner, resend)
	})
}

// Caller holds G when the fence is enabled. No inner lock spans resend I/O.
func (ue *AmfUe) runRegistrationAcceptResendLocked(owner *registrationAcceptOwnership, resend func(int32)) {
	ue.RanUeMu.RLock()
	ue.timerMu.Lock()
	valid := owner != nil && ue.registrationAcceptOwner == owner && ue.timerScopeAdmittedLocked(owner.Scope)
	if ue.timerCallbackFence && (owner == nil || !owner.Scope.valid()) {
		valid = false
	}
	if valid && owner.Scope.RanUe != nil {
		valid = ue.RanUe[owner.Scope.RequiredAccess] == owner.Scope.RanUe
	}
	ue.timerMu.Unlock()
	ue.RanUeMu.RUnlock()
	if valid {
		resend(0)
	}
}

// startReachabilityTimer requires RanUeMu. All callbacks take G (when enabled)
// before R, and publish/clear scope with its pointer under T. locked runs under R;
// procedure runs after R is released, retaining G only when Phase4D enables it.
func (ue *AmfUe) startReachabilityTimer(field **Timer, value time.Duration, locked func(), procedure func()) {
	timer := newTimer(value, 0)
	scope := SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil)
	ue.timerMu.Lock()
	replaced, admitted := ue.publishTimerLocked(field, timer, scope)
	ue.timerMu.Unlock()
	if !admitted {
		timer.Stop()
		timer.ticker.Stop()
		return
	}
	if replaced != nil {
		replaced.Stop()
	}
	timer.start(func(int32) {}, func() {
		ue.withTimerCallbackGate(func() {
			ue.RanUeMu.Lock()
			ue.timerMu.Lock()
			valid := ue.timerOwnerValidLocked(field, timer)
			if valid {
				*field = nil
				delete(ue.timerOwners, field)
			}
			ue.timerMu.Unlock()
			if valid && locked != nil {
				locked()
			}
			ue.RanUeMu.Unlock()
			if valid && procedure != nil {
				procedure()
			}
		})
	})
}
