package context

import (
	"fmt"

	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

// SMCleanupIdentity is one atomic, non-secret routing identity snapshot.
// It is not asynchronous callback instance identity.
type SMCleanupIdentity struct {
	Context              *SmContext
	Access               models.AccessType
	SessionID            int32
	NFID, URI, Reference string
}

func (sm *SmContext) cleanupIdentityLocked() SMCleanupIdentity {
	return SMCleanupIdentity{sm, sm.accessType, sm.pduSessionID, sm.smfID, sm.smfUri, sm.smContextRef}
}

func (sm *SmContext) CleanupIdentity() SMCleanupIdentity {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.cleanupIdentityLocked()
}

type AccessCleanupIdentity struct {
	registrationRevision uint64
	owner                *AmfUe
	SUPI                 string
	Access               models.AccessType
	State                fsm.StateType
	Ran                  *RanUe
	request              *message.RegReq
	retiring             AccessMask
	Sessions             map[int32]SMCleanupIdentity
	TimeZone             string
}

// CaptureAccessCleanupLocked requires G, no L/R/T; captures only, never retires.
func (ue *AmfUe) CaptureAccessCleanupLocked(access models.AccessType) (AccessCleanupIdentity, error) {
	ue.Lock.Lock()
	defer ue.Lock.Unlock()
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	s := AccessCleanupIdentity{
		owner:    ue,
		SUPI:     ue.Supi,
		Access:   access,
		TimeZone: ue.TimeZone,
		Sessions: make(map[int32]SMCleanupIdentity),
	}
	current, ok := GetSelf().AmfUeFindBySupi(ue.Supi)
	if AccessMaskFor(access) == 0 || ue.State[access] == nil || ue.closing || !ok || current != ue {
		return s, fmt.Errorf("access cleanup UE admission/ownership changed")
	}
	s.State = ue.State[access].Current()
	s.Ran = ue.RanUe[access]
	s.retiring = ue.retiringAccess & AccessMaskFor(access)
	ue.registrationDataMu.Lock()
	if ue.registrationDataAccess == access {
		s.request = ue.RegistrationRequest
	}
	s.registrationRevision = ue.registrationAdmissionRevision[access]
	ue.registrationDataMu.Unlock()
	var captureErr error
	ue.SmContextList.Range(func(k, v interface{}) bool {
		sm, isSM := v.(*SmContext)
		if !isSM || sm == nil {
			captureErr = fmt.Errorf("invalid SM context entry")
			return false
		}
		id := sm.CleanupIdentity()
		if id.Access == access {
			if k != id.SessionID {
				captureErr = fmt.Errorf("SM context key/identity mismatch")
				return false
			}
			s.Sessions[id.SessionID] = id
		}
		return true
	})
	return s, captureErr
}

func (ue *AmfUe) ValidateAccessCleanupLocked(s AccessCleanupIdentity) error {
	if s.owner != ue {
		return fmt.Errorf("cleanup UE ownership mismatch")
	}
	now, err := ue.CaptureAccessCleanupLocked(s.Access)
	if err != nil {
		return err
	}
	if s.registrationRevision != now.registrationRevision || s.SUPI != now.SUPI || s.State != now.State ||
		s.Ran != now.Ran ||
		s.request != now.request ||
		s.retiring != now.retiring ||
		len(s.Sessions) != len(now.Sessions) {
		return fmt.Errorf("access cleanup snapshot changed")
	}
	for id, expected := range s.Sessions {
		if now.Sessions[id] != expected {
			return fmt.Errorf("SM cleanup snapshot changed for session %d", id)
		}
	}
	return nil
}

// ValidateRetiredCleanupLocked requires G. LocalComplete is necessary, not a
// remote-release assertion. R fences publication; G serializes reopen/FSM.
func (ue *AmfUe) ValidateRetiredCleanupLocked(s *AccessRetirementSnapshot) error {
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	if s == nil || s.owner != ue || !s.LocalComplete || AccessMaskFor(s.Access) == 0 || ue.State[s.Access] == nil ||
		!ue.State[s.Access].Is(Deregistered) ||
		ue.retiringAccess&AccessMaskFor(s.Access) == 0 ||
		ue.RanUe[s.Access] != nil {
		return fmt.Errorf("local access retirement incomplete or reopened")
	}
	current, ok := GetSelf().AmfUeFindBySupi(ue.Supi)
	if !ok || current != ue {
		return fmt.Errorf("retired UE pool ownership changed")
	}
	return nil
}

type SharedCleanupIdentity struct {
	owner                                                        *AmfUe
	SUPI, UDMID, SDMURI, SubscriptionID, PCFID, PCFURI, PolicyID string
	Policy                                                       *models.Pcf_AMPolCtrl_PolicyAssociation
}

// CaptureSharedCleanupLocked requires G and an already successful closure.
// No consumer API may infer last-access status merely from a missing RanUe.
func (ue *AmfUe) CaptureSharedCleanupLocked(retired *AccessRetirementSnapshot) (SharedCleanupIdentity, error) {
	var s SharedCleanupIdentity
	if err := ue.ValidateRetiredCleanupLocked(retired); err != nil {
		return s, err
	}
	ue.Lock.Lock()
	defer ue.Lock.Unlock()
	ue.RanUeMu.RLock()
	defer ue.RanUeMu.RUnlock()
	if !ue.closing || ue.closureOwner != retired {
		return s, fmt.Errorf("shared cleanup requires successful last-access closure")
	}
	for _, a := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		if ue.State[a] == nil || !ue.State[a].Is(Deregistered) || ue.RanUe[a] != nil {
			return s, fmt.Errorf("other access remains")
		}
	}
	remains := false
	ue.SmContextList.Range(func(_, _ interface{}) bool { remains = true; return false })
	if remains {
		return s, fmt.Errorf("SM context remains after closure")
	}
	if ue.PendingN1N2Message() != nil {
		return s, fmt.Errorf("pending work remains after closure")
	}
	for _, a := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		if ue.OnGoing(a).Procedure != OnGoingProcedureNothing {
			return s, fmt.Errorf("procedure remains after closure")
		}
	}
	ue.registrationDataMu.Lock()
	regRemains := ue.hasRegistrationFieldsLocked()
	ue.registrationDataMu.Unlock()
	if regRemains {
		return s, fmt.Errorf("registration data remains after closure")
	}
	ue.timerMu.Lock()
	timerRemains := ue.registrationAcceptResend != nil
	for _, field := range ue.timerFields() {
		timerRemains = timerRemains || *field != nil
	}
	ue.timerMu.Unlock()
	if timerRemains {
		return s, fmt.Errorf("timer remains after closure")
	}
	s = SharedCleanupIdentity{
		ue,
		ue.Supi,
		ue.UdmId,
		ue.NudmSDMUri,
		ue.SdmSubscriptionId,
		ue.PcfId,
		ue.PcfUri,
		ue.PolicyAssociationId,
		ue.AmPolicyAssociation,
	}
	return s, nil
}

func (ue *AmfUe) ValidateSharedCleanupLocked(retired *AccessRetirementSnapshot, s SharedCleanupIdentity) error {
	now, err := ue.CaptureSharedCleanupLocked(retired)
	if err != nil {
		return err
	}
	if s != now {
		return fmt.Errorf("shared cleanup identity changed")
	}
	return nil
}

// CommitSharedCleanupLocked requires G, no L. A failed NF request never clears
// these diagnostic references. An accepted request clears only its captured ID.
func (ue *AmfUe) CommitSharedCleanupLocked(s SharedCleanupIdentity, policy bool) bool {
	ue.Lock.Lock()
	defer ue.Lock.Unlock()
	current, ok := GetSelf().AmfUeFindBySupi(ue.Supi)
	if s.owner != ue || s.SUPI != ue.Supi || !ok || current != ue || !ue.IsClosing() {
		return false
	}
	if policy {
		if ue.PcfId != s.PCFID || ue.PcfUri != s.PCFURI || ue.PolicyAssociationId != s.PolicyID ||
			ue.AmPolicyAssociation != s.Policy {
			return false
		}
		ue.PolicyAssociationId = ""
		ue.AmPolicyAssociation = nil
	} else {
		if ue.UdmId != s.UDMID || ue.NudmSDMUri != s.SDMURI || ue.SdmSubscriptionId != s.SubscriptionID {
			return false
		}
		ue.SdmSubscriptionId = ""
	}
	return true
}

// ValidateRetiredCleanupIdentityLocked requires G. A plan prepared for an older
// registration cannot be reused after G was yielded and that access registered
// (and possibly retired again), even when its final state/pointers look equal.
func (ue *AmfUe) ValidateRetiredCleanupIdentityLocked(s AccessCleanupIdentity) error {
	if s.owner != ue || s.SUPI != ue.Supi {
		return fmt.Errorf("retired cleanup UE identity changed")
	}
	ue.registrationDataMu.Lock()
	defer ue.registrationDataMu.Unlock()
	if ue.registrationAdmissionRevision[s.Access] != s.registrationRevision {
		return fmt.Errorf("target registration changed after cleanup preparation")
	}
	return nil
}
