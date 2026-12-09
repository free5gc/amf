package context

import "github.com/free5gc/openapi/models"

// UdmRetirementOperation is an in-memory duplicate join/result, not a recovery
// queue or callback identity token. G protects publication/result; closing Done
// publishes the immutable result to waiters, which must not hold any UE lock.
// Lawful ReopenAccessTimersLocked drops the access slot, never a running worker.
type UdmRetirementOperation struct {
	ID      string
	Done    chan struct{}
	Problem *models.ProblemDetails
}

// ClearStoppedTransferLocked requires G + L, no R/T. Clears only the canceled
// attempt and its paging procedure, including Other logical access when Target
// supplied transport. It does not retire Other or clear a replacement procedure.
func (ue *AmfUe) ClearStoppedTransferLocked(scope TimerScope) bool {
	if scope.Pending == nil || !ue.CompareAndClearN1N2Message(scope.Pending) {
		return false
	}
	ue.onGoingMu.Lock()
	defer ue.onGoingMu.Unlock()
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		if scope.AffectedAccess&AccessMaskFor(access) != 0 {
			if ongoing := ue.onGoing[access]; ongoing != nil && ongoing.Procedure == OnGoingProcedurePaging {
				ongoing.Procedure = OnGoingProcedureNothing
			}
		}
	}
	return true
}
