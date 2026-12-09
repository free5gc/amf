package context

import "github.com/free5gc/openapi/models"

// Pending N1N2 attempts are immutable after publication. The private mutex does
// not acquire the UE gate/Lock, so a synchronous NF callback can still progress.
func (ue *AmfUe) PendingN1N2Message() *N1N2Message {
	ue.pendingN1N2Mu.Lock()
	defer ue.pendingN1N2Mu.Unlock()
	return ue.N1N2Message
}

func (ue *AmfUe) SetPendingN1N2Message(message *N1N2Message) {
	ue.pendingN1N2Mu.Lock()
	ue.N1N2Message = message
	ue.pendingN1N2Mu.Unlock()
}

func (ue *AmfUe) CompareAndClearN1N2Message(expected *N1N2Message) bool {
	ue.pendingN1N2Mu.Lock()
	defer ue.pendingN1N2Mu.Unlock()
	if expected == nil || ue.N1N2Message != expected {
		return false
	}
	ue.N1N2Message = nil
	return true
}

// TrySetPendingN1N2Message publishes only while its logical AND transport access
// are admitted. Caller serializes local procedure with L, never G for HTTP.
func (ue *AmfUe) TrySetPendingN1N2Message(message *N1N2Message, required models.AccessType, affected AccessMask) bool {
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	if !ue.AccessAdmittedLocked(required) || affected == 0 || affected & ^AccessBoth != 0 ||
		ue.retiringAccess&affected != 0 {
		return false
	}
	ue.SetPendingN1N2Message(message)
	return true
}
