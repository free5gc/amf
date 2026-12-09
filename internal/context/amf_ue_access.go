package context

import (
	"fmt"
	"time"

	business "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

// SetRegistrationRequestForAccess records provenance for the existing single
// slot. It does not prevent one access from overwriting the other. Callers must
// serialize the whole registration procedure (Phase4D); this mutex only binds
// the request pointer to its owner and protects conditional cleanup.
func (ue *AmfUe) SetRegistrationRequestForAccess(access models.AccessType, request *message.RegReq) {
	ue.registrationDataMu.Lock()
	defer ue.registrationDataMu.Unlock()
	if AccessMaskFor(access) != 0 && request != nil {
		if ue.registrationAdmissionRevision == nil {
			ue.registrationAdmissionRevision = make(map[models.AccessType]uint64)
		}
		ue.registrationAdmissionRevision[access]++
	}
	ue.RegistrationRequest = request
	ue.registrationDataAccess = access
	ue.registrationDataRequest = request
}

func (ue *AmfUe) hasRegistrationFieldsLocked() bool {
	return ue.RegistrationRequest != nil || ue.DeferredDeregistrationRequest != nil || ue.AuthenticationCtx != nil ||
		ue.RegistrationType5GS != 0 || ue.IdentityTypeUsedForRegistration != 0 || ue.RequestIdentityType != 0 ||
		ue.AuthFailureCauseSynchFailureTimes != 0 || ue.IdentityRequestSendTimes != 0 || ue.ServingAmfChanged ||
		ue.RetransmissionOfInitialNASMsg || ue.AuthenticatingFor != nil
}

func (ue *AmfUe) preflightRegistrationDataLocked() error {
	if ue.registrationDataAccess == "" {
		if ue.hasRegistrationFieldsLocked() {
			return fmt.Errorf("unknown registration data owner")
		}
		return nil
	}
	if AccessMaskFor(ue.registrationDataAccess) == 0 || ue.registrationDataRequest != ue.RegistrationRequest {
		return fmt.Errorf("registration data ownership mismatch")
	}
	return nil
}

func (ue *AmfUe) ClearAuthenticationDataForAccess(access models.AccessType, allowLegacy bool) {
	ue.registrationDataMu.Lock()
	defer ue.registrationDataMu.Unlock()
	if (ue.registrationDataAccess == access && ue.registrationDataRequest == ue.RegistrationRequest) ||
		(allowLegacy && ue.registrationDataAccess == "") {
		ue.AuthenticationCtx = nil
		ue.AuthFailureCauseSynchFailureTimes = 0
		ue.IdentityRequestSendTimes = 0
	}
}

func (ue *AmfUe) clearRegistrationAcceptForAccess(access models.AccessType, allowLegacy bool) {
	ue.timerMu.Lock()
	defer ue.timerMu.Unlock()
	owner := ue.registrationAcceptOwner
	if owner != nil && owner.Scope.valid() && owner.Scope.AffectedAccess == AccessMaskFor(access) ||
		allowLegacy && (owner == nil || !owner.Scope.valid()) {
		ue.registrationAcceptResend = nil
		ue.registrationAcceptOwner = nil
	}
}

// ClearOwnedRegistrationData is strict: unknown/stale provenance is an error.
// Caller holds G and UE Lock, or owns a private/quiescent context. It does not
// clear shared NAS security or an Other-owned single slot/resend attempt.
func (ue *AmfUe) ClearOwnedRegistrationData(access models.AccessType) error {
	if AccessMaskFor(access) == 0 {
		return fmt.Errorf("invalid registration access")
	}
	ue.registrationDataMu.Lock()
	if err := ue.preflightRegistrationDataLocked(); err != nil {
		ue.registrationDataMu.Unlock()
		return err
	}
	if ue.registrationDataAccess == access {
		ue.AuthenticationCtx = nil
		ue.RequestIdentityType = 0
		ue.AuthenticatingFor = nil
		ue.clearRegistrationFieldsLocked()
	}
	ue.registrationDataMu.Unlock()
	ue.clearRegistrationAcceptForAccess(access, false)
	if access == models.AccessType_NON_3_GPP_ACCESS {
		ue.RegistrationAcceptForNon3GPPAccess = nil
	}
	ue.clearOnGoingForAccess(access)
	return nil
}

// Cleanup can finish after a legacy T3550 callback has published Registered.
// Keep this a data-only operation: SetOnGoing's UE logger read can race with
// the subsequent connection's updateLogFields, before Phase4D admission exists.
func (ue *AmfUe) clearOnGoingForAccess(access models.AccessType) {
	ue.onGoingMu.Lock()
	defer ue.onGoingMu.Unlock()
	if ongoing := ue.onGoing[access]; ongoing != nil {
		ongoing.Procedure = OnGoingProcedureNothing
	}
}

// RecordGmmStateEntry/GmmStateEntryTime separate duration ownership by access.
// The legacy scalar is retained only as a fallback for imported/fixture state;
// FSM callbacks no longer write it or overwrite the Other access timestamp.
func (ue *AmfUe) RecordGmmStateEntry(access models.AccessType, entered time.Time) {
	ue.gmmStateTimeMu.Lock()
	defer ue.gmmStateTimeMu.Unlock()
	if ue.gmmStateEnterTimes == nil {
		ue.gmmStateEnterTimes = make(map[models.AccessType]time.Time)
	}
	ue.gmmStateEnterTimes[access] = entered
}

func (ue *AmfUe) GmmStateEntryTime(access models.AccessType) time.Time {
	ue.gmmStateTimeMu.RLock()
	defer ue.gmmStateTimeMu.RUnlock()
	if entered, ok := ue.gmmStateEnterTimes[access]; ok {
		return entered
	}
	return ue.GmmStateEnterTime
}

type AccessRetirementSnapshot struct {
	Access                       models.AccessType
	StateBefore                  fsm.StateType
	RanUe                        *RanUe
	SmContexts                   []*SmContext
	StoppedTimers                []TimerScope
	WasRegistered                bool
	WasConnected                 bool
	LocalComplete                bool // never means remote SMF/NGAP release completed
	owner                        *AmfUe
	expectedRan                  *RanUe
	retiredRan                   *RetiredRanUe
	expectedCause                *CauseAll
	countedCM                    bool
	expectedDeregistrationTarget uint8
}

// BeginAccessRetirementLocked requires G and UE Lock, no R/T held. All writers
// of this context must obey G or be quiescent. Phase4D supplies production
// admission; this primitive does not introduce a global lifecycle fence.
func (ue *AmfUe) BeginAccessRetirementLocked(access models.AccessType) (AccessRetirementSnapshot, error) {
	snapshot := AccessRetirementSnapshot{Access: access, owner: ue}
	if AccessMaskFor(access) == 0 || ue.State[access] == nil {
		return snapshot, fmt.Errorf("invalid retirement access/state")
	}
	snapshot.StateBefore = ue.State[access].Current()
	switch snapshot.StateBefore {
	case Registered, Authentication, SecurityMode, ContextSetup, DeregistrationInitiated, Deregistered:
	default:
		return snapshot, fmt.Errorf("unsupported retirement state %s", snapshot.StateBefore)
	}
	snapshot.WasRegistered = snapshot.StateBefore == Registered
	ue.registrationDataMu.Lock()
	err := ue.preflightRegistrationDataLocked()
	ue.registrationDataMu.Unlock()
	if err != nil {
		return snapshot, err
	}
	snapshot.expectedDeregistrationTarget = ue.DeregistrationTargetAccessType
	if mask := AccessMask(ue.DeregistrationTargetAccessType); mask != 0 {
		_, scope, known := ue.TimerScopeSnapshot(&ue.T3522)
		if !known || !scope.valid() || mask == AccessBoth || mask & ^AccessBoth != 0 || scope.AffectedAccess != mask {
			return snapshot, fmt.Errorf("unknown or mixed deregistration metadata owner")
		}
	}
	// Capture membership and publish retirement in the SAME R critical section.
	// Raw attach/store can only precede the snapshot or observe retiringAccess.
	snapshot.StoppedTimers, err = ue.stopAccess5GMMTimersLocked(access, func() error {
		snapshot.RanUe = ue.RanUe[access]
		snapshot.expectedRan = snapshot.RanUe
		snapshot.WasConnected = snapshot.RanUe != nil
		snapshot.expectedCause = ue.ReleaseCause[access]
		snapshot.countedCM = ue.AnTypeFlags[access]
		if snapshot.RanUe != nil &&
			(snapshot.RanUe.Ran == nil ||
				snapshot.RanUe.Ran.AnType != access ||
				snapshot.RanUe.GetAmfUe() != ue ||
				!ue.AnTypeFlags[access]) {
			return fmt.Errorf("RanUe/CM accounting ownership mismatch")
		}
		if r := snapshot.RanUe; r != nil {
			if !r.CanAttach() {
				return fmt.Errorf("RanUe already retired/removed")
			}
			snapshot.retiredRan = &RetiredRanUe{
				owner:    ue,
				ranUe:    r,
				ran:      r.Ran,
				amfID:    r.AmfUeNgapId,
				ranID:    r.RanUeNgapId,
				assigned: r.RanUeNgapIdAssigned,
			}
		}
		ue.SmContextList.Range(func(_, value interface{}) bool {
			if sm, ok := value.(*SmContext); ok && sm != nil && sm.AccessType() == access {
				snapshot.SmContexts = append(snapshot.SmContexts, sm)
			}
			return true
		})
		return nil
	})
	return snapshot, err
}

// FinishAccessRetirementLocked requires G + UE Lock and a completed FSM
// transition. It never calls RanUe.Remove: the global NGAP pool/ID belongs to
// the later release phase. An unexpected replacement fails before detaching it.
func (ue *AmfUe) FinishAccessRetirementLocked(snapshot *AccessRetirementSnapshot) error {
	if snapshot != nil {
		snapshot.LocalComplete = false
	}
	if snapshot == nil || snapshot.owner != ue || AccessMaskFor(snapshot.Access) == 0 ||
		snapshot.RanUe != snapshot.expectedRan {
		return fmt.Errorf("invalid retirement snapshot")
	}
	access := snapshot.Access
	if ue.State[access] == nil || !ue.State[access].Is(Deregistered) {
		return fmt.Errorf("retirement FSM not deregistered")
	}
	ue.RanUeMu.Lock()
	defer ue.RanUeMu.Unlock()
	if ue.RanUe[access] != snapshot.expectedRan || ue.ReleaseCause[access] != snapshot.expectedCause ||
		ue.AnTypeFlags[access] != snapshot.countedCM ||
		ue.DeregistrationTargetAccessType != snapshot.expectedDeregistrationTarget {
		return fmt.Errorf("retirement ownership changed")
	}
	if ran := snapshot.expectedRan; ran != nil {
		ticket := snapshot.retiredRan
		if ticket == nil || !ticket.matches(ran) || !ran.retired.CompareAndSwap(nil, ticket) {
			return fmt.Errorf("retirement NGAP identity changed")
		}
		if !ran.amfUe.CompareAndSwap(ue, nil) {
			ran.retired.CompareAndSwap(ticket, nil)
			return fmt.Errorf("retirement reverse RanUe owner changed")
		}
		ue.detachRanUe(access, ran) // State is D: CM only, no second connectivity decrement or mobile timer.
	}
	if ue.AnTypeFlags[access] {
		business.DecrUeCmIdleStateGauge(access)
		delete(ue.AnTypeFlags, access)
	}
	delete(ue.AllowedNssai, access)
	delete(ue.RegistrationArea, access)
	delete(ue.ReleaseCause, access)
	delete(ue.UeCmRegistered, access)
	if AccessMask(ue.DeregistrationTargetAccessType) == AccessMaskFor(access) {
		ue.DeregistrationTargetAccessType = 0
	}
	if access == models.AccessType_3_GPP_ACCESS {
		ue.Kgnb = nil
	} else {
		ue.Kn3iwf = nil
		ue.RegistrationAcceptForNon3GPPAccess = nil
	}
	snapshot.LocalComplete = true
	if snapshot.retiredRan != nil {
		snapshot.retiredRan.ready.Store(true)
	}
	return nil
}
