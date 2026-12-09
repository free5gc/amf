package context

import (
	"fmt"

	"github.com/free5gc/openapi/models"
)

// AccessAdmittedLocked requires R (read or write). It never waits for G.
func (ue *AmfUe) AccessAdmittedLocked(access models.AccessType) bool {
	mask := AccessMaskFor(access)
	return mask != 0 && !ue.closing && ue.retiringAccess&mask == 0
}

func (ue *AmfUe) AccessAdmitted(access models.AccessType) bool {
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	return ue.AccessAdmittedLocked(access)
}

func (ue *AmfUe) IsClosing() bool {
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	return ue.closing
}

// IsPrivateRegistrationContext is proof for the ONLY permitted nested G order:
// an unpublished provisional P -> a canonical C. Caller already owns P.G.
// Publication of P is forbidden until that procedure releases P.G.
func (ue *AmfUe) IsPrivateRegistrationContext() bool {
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	return !ue.published && !ue.closing
}

// TryCloseRetiredUE requires G and no L/R/T. Shared cleanup is permitted only
// after successful local retirement AND conditional SM cleanup. All attach/store
// producers serialize at R, which is the closure linearization point. It does
// not imply that any remote NF operation succeeded. No callback uses G here.
func (ue *AmfUe) TryCloseRetiredUE(snapshot *AccessRetirementSnapshot) error {
	ue.RanUeMu.Lock()
	defer ue.RanUeMu.Unlock()
	if snapshot == nil || snapshot.owner != ue || AccessMaskFor(snapshot.Access) == 0 || !snapshot.LocalComplete {
		return fmt.Errorf("incomplete local retirement")
	}
	if ue.closing {
		return fmt.Errorf("UE already closing")
	}
	if ue.published {
		current, ok := GetSelf().AmfUeFindBySupi(ue.Supi)
		if !ok || current != ue {
			return fmt.Errorf("UE pool ownership changed")
		}
	}
	ue.registrationDataMu.Lock()
	registrationRemains := ue.hasRegistrationFieldsLocked()
	ue.registrationDataMu.Unlock()
	if registrationRemains {
		return fmt.Errorf("registration data remains")
	}
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		if ue.State[access] == nil || !ue.State[access].Is(Deregistered) || ue.RanUe[access] != nil {
			return fmt.Errorf("access still active")
		}
	}
	remaining := false
	ue.SmContextList.Range(func(_, _ interface{}) bool { remaining = true; return false })
	if remaining {
		return fmt.Errorf("SM contexts remain (including unexpected replacement)")
	}
	if ue.PendingN1N2Message() != nil {
		return fmt.Errorf("pending N1N2 work remains")
	}
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		if ue.OnGoing(access).Procedure != OnGoingProcedureNothing {
			return fmt.Errorf("ongoing procedure remains")
		}
	}
	ue.timerMu.Lock()
	for _, field := range ue.timerFields() {
		if *field != nil {
			ue.timerMu.Unlock()
			return fmt.Errorf("timer remains")
		}
	}
	if ue.registrationAcceptResend != nil {
		ue.timerMu.Unlock()
		return fmt.Errorf("registration accept remains")
	}
	ue.closing = true
	ue.closureOwner = snapshot
	ue.blockedTimerAccess = AccessBoth
	ue.timerMu.Unlock()
	return nil
}

// MigrateSmContextLocked requires G. R and sm.mu make membership, access update,
// admission and closure atomic. An old response cannot mutate a replacement.
func (ue *AmfUe) MigrateSmContextLocked(id int32, expected *SmContext, access models.AccessType) bool {
	ue.RanUeMu.Lock()
	defer ue.RanUeMu.Unlock()
	if expected == nil || !ue.AccessAdmittedLocked(access) {
		return false
	}
	expected.mu.Lock()
	defer expected.mu.Unlock()
	current, ok := ue.SmContextList.Load(id)
	if !ok || current != expected || !ue.AccessAdmittedLocked(expected.accessType) {
		return false
	}
	expected.accessType = access
	return true
}

// LockCanonicalForRegistration requires P.G and no L/R/T. Success returns with
// C.G held; caller must release it. Only an unpublished P may nest this lock.
// All publication of P must run under P.G. A failed lookup/closing C never reopens.
func (ue *AmfUe) LockCanonicalForRegistration(canonical *AmfUe) error {
	if canonical == nil || canonical == ue || !ue.IsPrivateRegistrationContext() {
		return fmt.Errorf("handoff source is not a private UE")
	}
	canonical.RegistrationMu.Lock()
	canonical.RanUeMu.RLock()
	current, ok := GetSelf().AmfUeFindBySupi(ue.Supi)
	valid := ok && current == canonical && canonical.published && !canonical.closing
	canonical.RanUeMu.RUnlock()
	if !valid {
		canonical.RegistrationMu.Unlock()
		return fmt.Errorf("canonical ownership/admission changed")
	}
	return nil
}
