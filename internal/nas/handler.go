package nas

import (
	"fmt"

	amf_context "github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/nas/nas_security"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	nas_metrics "github.com/free5gc/util/metrics/nas"
)

// HandleNAS acquires G before attach, decode, shared NAS mutation and FSM dispatch.
func HandleNAS(ranUe *amf_context.RanUe, procedureCode int64, nasPdu []byte, initialMessage bool) {
	handleNAS(nil, ranUe, procedureCode, nasPdu, initialMessage)
}

// HandleNASLocked requires exactly ue.G, with no L/R/T. Used after N1 import.
func HandleNASLocked(
	ue *amf_context.AmfUe,
	ranUe *amf_context.RanUe,
	procedureCode int64,
	nasPdu []byte,
	initialMessage bool,
) {
	handleNAS(ue, ranUe, procedureCode, nasPdu, initialMessage)
}

func handleNAS(
	lockedUE *amf_context.AmfUe,
	ranUe *amf_context.RanUe,
	procedureCode int64,
	nasPdu []byte,
	initialMessage bool,
) {
	isNasMsgRcv := false
	metricCause := ""
	var nasMsg message.Message
	defer func() {
		nas_metrics.IncrMetricsRcvNasMsg(nasMsg, &isNasMsgRcv, &metricCause)
	}()

	amfSelf := amf_context.GetSelf()

	// Track the AmfUe created during this call for cleanup on NAS decode failure.
	var newlyCreatedUe *amf_context.AmfUe

	if ranUe == nil {
		metricCause = nas_metrics.RAN_UE_NIL_ERR
		logger.NasLog.Error("RanUe is nil")
		return
	}

	if nasPdu == nil {
		metricCause = nas_metrics.NAS_PDU_NIL_ERR
		ranUe.Log.Error("nasPdu is nil")
		return
	}

	// Read ranUe.AmfUe once: a release handled by another NGAP worker
	// (removeRanUeByInvalidId, AttachRanUeToAmfUeAndReleaseOldIfAny) can detach
	// it at any time, so every use below goes through this snapshot.
	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		// Only the New created RanUE will have no AmfUe in it

		holdingAmfUe := ranUe.GetHoldingAmfUe()
		if holdingAmfUe != nil && !holdingAmfUe.CmConnect(ranUe.Ran.AnType) {
			// If the UE is CM-IDLE, there is no RanUE in AmfUe, so here we attach new RanUe to AmfUe.
			amfUe = holdingAmfUe
		} else {
			// Assume we have an existing UE context in CM-CONNECTED state. (RanUe <-> AmfUe)
			// We will release it if the new UE context has a valid security context(Authenticated) after NAS decoding.
			newlyCreatedUe = amfSelf.NewAmfUe("")
			amfUe = newlyCreatedUe
		}
	}

	if lockedUE == nil {
		gateUE := amfUe
		gateUE.RegistrationMu.Lock()
		defer func() {
			if gateUE != nil {
				gateUE.RegistrationMu.Unlock()
			}
		}()
		// Revalidate an idle holding candidate AFTER waiting for G. If another
		// registration attached meanwhile, authenticate on an unpublished P;
		// release C.G before acquiring P.G (never canonical -> private -> C).
		if ranUe.GetAmfUe() == nil && ranUe.GetHoldingAmfUe() == amfUe {
			if amfUe.IsClosing() {
				return
			}
			if amfUe.Supi != "" {
				current, ok := amfSelf.AmfUeFindBySupi(amfUe.Supi)
				if !ok || current != amfUe {
					return
				}
			}
			needPrivate := amfUe.CmConnect(ranUe.Ran.AnType) || !amfUe.AccessAdmitted(ranUe.Ran.AnType)
			if amfUe.SecurityContextAvailable && initialMessage {
				verified, err := nas_security.VerifyIntegrity(amfUe, ranUe.Ran.AnType, nasPdu, true)
				needPrivate = needPrivate || err != nil || !verified
			}
			if needPrivate {
				plain, err := nas_security.DecodePlainNasNoIntegrityCheck(nasPdu)
				if _, reg := plain.(*message.RegReq); err != nil || !reg {
					return
				}
				named := amfUe
				capability := named.UESecurityCapability
				gateUE.RegistrationMu.Unlock()
				gateUE = nil // constructor panic must not double-unlock the released C gate
				newlyCreatedUe = amfSelf.NewAmfUe("")
				amfUe = newlyCreatedUe
				gateUE = amfUe
				gateUE.RegistrationMu.Lock()
				amfUe.AuthenticatingFor = named
				amfUe.UESecurityCapability = capability
			}
		}
	} else if lockedUE != amfUe {
		return
	}
	// The connection may have changed while waiting for G. Never revive a closing
	// or retired UE, and never take over a connection now owned by another UE.
	if !amfUe.AccessAdmitted(ranUe.Ran.AnType) {
		return
	}
	current := ranUe.GetAmfUe()
	if current != nil && current != amfUe {
		return
	}
	if current == nil {
		gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAnyLocked(amfUe, ranUe)
		if ranUe.GetAmfUe() != amfUe {
			return
		}
		if newlyCreatedUe == nil {
			ranUe.ClearHoldingAmfUe()
		}
	} else if amfUe.GetRanUe(ranUe.Ran.AnType) != ranUe {
		return
	}

	msg, integrityProtected, err := nas_security.Decode(amfUe, ranUe.Ran.AnType, nasPdu, initialMessage)
	if err != nil {
		metricCause = nas_metrics.DECODE_NAS_MSG_ERR
		amfUe.NASLog.Errorln(err)

		if newlyCreatedUe != nil {
			accessType := ranUe.Ran.AnType

			// Verify the associations before cleaning up the newly created AmfUe.
			if ranUe.GetAmfUe() == newlyCreatedUe &&
				newlyCreatedUe.GetRanUe(accessType) == ranUe {
				// Detach both associations to preserve the existing RanUe.
				newlyCreatedUe.DetachRanUe(accessType, ranUe)
				ranUe.DetachAmfUe()

				// Release resources allocated for the newly created AmfUe.
				newlyCreatedUe.Remove()
			} else {
				ranUe.Log.Error("Failed to clean up newly created AmfUe: unexpected RanUe association")
			}
		}

		return
	}

	nasMsg = msg

	amfUe.NasPduValue = nasPdu
	amfUe.MacFailed = !integrityProtected
	// TS 24.501 4.4.2.5: the AMF checks that the ngKSI of an initial NAS message belongs to a 5G NAS security
	// context available in the AMF; a message under another ngKSI fails the integrity check (4.4.4.3)
	if integrityProtected && initialMessage && !ngKsiOfCurrentContext(amfUe, msg) {
		amfUe.NASLog.Warnln("ngKSI of the initial NAS message is not the one of the current security context")
		amfUe.MacFailed = true
	}

	if amfUe.SecurityContextIsValid() {
		if holdingAmfUe := ranUe.GetHoldingAmfUe(); holdingAmfUe != nil {
			gmm_common.ClearHoldingRanUe(holdingAmfUe.GetRanUe(ranUe.Ran.AnType))
		}
	}

	isNasMsgRcv = true

	if errDispatch := DispatchLocked(amfUe, ranUe.Ran.AnType, procedureCode, msg); errDispatch != nil {
		amfUe.NASLog.Errorf("Handle NAS Error: %v", errDispatch)
		isNasMsgRcv = false
	}
}

// ngKsiOfCurrentContext reports whether the ngKSI of a REGISTRATION REQUEST or SERVICE REQUEST is the one
// of the UE's current 5G NAS security context, and true for any other message.
func ngKsiOfCurrentContext(ue *amf_context.AmfUe, msg message.Message) bool {
	var ngKsi *ie.NASKeySetId
	switch m := msg.(type) {
	case *message.RegReq:
		ngKsi = m.Ngksi
	case *message.SvcReq:
		ngKsi = m.Ngksi
	default:
		return true
	}
	mapped := ngKsi.Tsc == ie.SecCtxTypeMapped
	return mapped == (ue.NgKsi.Tsc == models.Amf_Comm_ScType_MAPPED) && int32(ngKsi.Ksi) == ue.NgKsi.Ksi
}

// Get5GSMobileIdentityFromNASPDU is used to find MobileIdentity from plain nas
// return value is: mobileId, mobileIdType, err
func GetNas5GSMobileIdentity(gmmMessage message.Message) (string, string, error) {
	var mobileIdentity *ie.MobileId5GS
	switch msg := gmmMessage.(type) {
	case *message.RegReq:
		mobileIdentity = msg.MobileId5GS
	case *message.SvcReq:
		mobileIdentity = msg.TMSI5GS
	default:
		if gmmMessage == nil {
			return "", "", fmt.Errorf("GMM message is nil")
		}
		return "", "", fmt.Errorf(
			"GMM message type [%d] is not RegistrationRequest or ServiceRequest",
			gmmMessage.MsgType(),
		)
	}
	if mobileIdentity == nil {
		return "", "", fmt.Errorf("GMM message has no 5GS mobile identity")
	}
	return mobileIdentity.IdStr(), ie.IdType5GSStr(mobileIdentity.TypeOfId), nil
}
