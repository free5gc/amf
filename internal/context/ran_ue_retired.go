package context

import (
	"fmt"
	"sync/atomic"
)

// RetiredRanUe is an immutable identity captured under R. Only successful local
// retirement publishes it. It is not an async callback generation token.
// ready is published last, under R; S holders may wait for R, never vice versa.
type RetiredRanUe struct {
	owner        *AmfUe
	ranUe        *RanUe
	ran          *AmfRan
	amfID, ranID int64
	assigned     bool
	ready        atomic.Bool
}

// RetiredRanUeIdentity is a value copy; changing it cannot change the ticket.
type RetiredRanUeIdentity struct {
	Ran          *AmfRan
	AmfID, RanID int64
	Assigned     bool
}

func (t *RetiredRanUe) Identity() RetiredRanUeIdentity {
	return RetiredRanUeIdentity{Ran: t.ran, AmfID: t.amfID, RanID: t.ranID, Assigned: t.assigned}
}

type RetiredReleaseOutcome struct {
	Attempted, SendSuccess, Pending, Complete, LocalRelease bool
	Failure                                                 string
}

// CanAttach is safe under R, without acquiring S. A retired lifetime never
// reopens, even when a new registration reopens its access on the AmfUe.
func (r *RanUe) CanAttach() bool { return r != nil && !r.removed.Load() && r.retired.Load() == nil }
func (r *RanUe) IsRetired() bool { return r != nil && r.retired.Load() != nil }
func (t *RetiredRanUe) matches(r *RanUe) bool {
	return t != nil && t.ranUe == r && t.ran == r.Ran && t.amfID == r.AmfUeNgapId && t.ranID == r.RanUeNgapId &&
		t.assigned == r.RanUeNgapIdAssigned
}

func (s *AccessRetirementSnapshot) RetiredRanUe() *RetiredRanUe {
	if s == nil || !s.LocalComplete || s.retiredRan == nil || !s.retiredRan.ready.Load() {
		return nil
	}
	return s.retiredRan
}

// RetiredReleaseLease owns S until Close. Acquire/send/Close MUST be outside
// G/L/R/T. S prevents Remove/FreeID and identity changes across transport Write.
// No network I/O is performed by this package. Do not copy a lease.
type RetiredReleaseLease struct{ ticket *RetiredRanUe }

func (t *RetiredRanUe) AcquireRelease() (*RetiredReleaseLease, error) {
	if t == nil {
		return nil, fmt.Errorf("no retired RanUe")
	}
	r := t.ranUe
	r.removeMu.Lock()
	// Finish never waits for S. This also handles a marker observed mid-Finish.
	t.owner.RanUeMu.RLock()
	valid := r.retired.Load() == t && t.ready.Load() && t.matches(r) && r.GetAmfUe() == nil && !r.removed.Load()
	t.owner.RanUeMu.RUnlock()
	if !valid || GetSelf().RanUeFindByAmfUeNgapID(t.amfID) != r ||
		(t.assigned && t.ran.RanUeFindByRanUeNgapID(t.ranID) != r) || r.retiredOutcome.Attempted {
		r.removeMu.Unlock()
		return nil, fmt.Errorf("retired release ownership lost or already attempted")
	}
	return &RetiredReleaseLease{ticket: t}, nil
}
func (l *RetiredReleaseLease) Close() { l.ticket.ranUe.removeMu.Unlock() }
func (l *RetiredReleaseLease) BeginSend() {
	r := l.ticket.ranUe
	r.retiredOutcome.Attempted = true
	r.ReleasePending.Store(true) // before Write: synchronous Complete may arrive
	r.retiredOutcome.Pending = true
}

func (l *RetiredReleaseLease) RecordSend(success bool, failure string) RetiredReleaseOutcome {
	r := l.ticket.ranUe
	r.retiredOutcome.SendSuccess = success
	r.retiredOutcome.Failure = failure
	return r.retiredOutcome
}

func (r *RanUe) RetiredReleaseStatus() RetiredReleaseOutcome {
	r.removeMu.Lock()
	defer r.removeMu.Unlock()
	return r.retiredOutcome
}

// CompleteRetiredRelease consumes only the detached old lifetime. Caller holds
// no UE locks; in particular it never queues behind a transport while holding G.
// handled=true means normal/shared release MUST NOT run, even on validation error.
func (r *RanUe) CompleteRetiredRelease(expectedRan *AmfRan, local bool) (handled bool, err error) {
	if r == nil || !r.IsRetired() {
		return false, nil
	}
	r.removeMu.Lock()
	defer r.removeMu.Unlock()
	t := r.retired.Load()
	if t == nil {
		return false, nil
	} // failed Finish rolled the marker back
	t.owner.RanUeMu.RLock()
	valid := t.ready.Load() && t.matches(r) && t.ran == expectedRan && r.GetAmfUe() == nil
	t.owner.RanUeMu.RUnlock()
	if !valid {
		return true, fmt.Errorf("retired completion ownership mismatch")
	}
	if r.removed.Load() {
		return true, nil
	}
	if !local && !r.ReleasePending.Load() {
		return true, nil
	}
	r.retiredOutcome.Complete = !local
	r.retiredOutcome.LocalRelease = local
	r.retiredOutcome.Pending = false
	r.ReleasePending.Store(false)
	return true, r.removeLocked()
}

// AssignRanUeNgapID binds the initial handover target identity using S -> R.
// Callers must not hold R. A retired/removed target cannot be republished.
func (r *RanUe) AssignRanUeNgapID(id int64) error {
	r.removeMu.Lock()
	defer r.removeMu.Unlock()
	owner := r.GetAmfUe()
	if owner != nil {
		owner.RanUeMu.Lock()
		defer owner.RanUeMu.Unlock()
	}
	if !r.CanAttach() {
		return fmt.Errorf("retired/removed handover target")
	}
	r.RanUeNgapId = id
	r.RanUeNgapIdAssigned = true
	r.Ran.RanUeList.Store(id, r)
	return nil
}
