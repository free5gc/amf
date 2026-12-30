package gmm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mitchellh/mapstructure"
	"github.com/mohae/deepcopy"
	"github.com/pkg/errors"

	"github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	gmm_message "github.com/free5gc/amf/internal/gmm/message"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/nas/nas_security"
	ngapConvert "github.com/free5gc/amf/internal/ngap/convert"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	"github.com/free5gc/amf/internal/sbi/consumer"
	callback "github.com/free5gc/amf/internal/sbi/processor/notifier"
	"github.com/free5gc/amf/internal/util"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	ngapType "github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	Nnrf_NFDiscovery "github.com/free5gc/openapi/nrf/NFDisc"
	"github.com/free5gc/util/fsm"
	nasMetrics "github.com/free5gc/util/metrics/nas"
	"github.com/free5gc/util/validator"
)

const (
	psiArraySize         = 16
	causeContextNotFound = "CONTEXT_NOT_FOUND"
)

func relatedContentBytes(content *multipart.RelatedContent) []byte {
	if content == nil {
		return nil
	}
	return content.Content
}

func HandleULNASTransport(ue *context.AmfUe, anType models.AccessType,
	ulNasTransport *nas_message.ULNASTransport,
) error {
	ue.GmmLog.Infoln("Handle UL NAS Transport")

	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	switch ulNasTransport.PayloadCntrType.Value {
	// TS 24.501 5.4.5.2.3 case a)
	case ie.PayloadCntrType_N1SMInfo:
		return transport5GSMMessage(ue, anType, ulNasTransport)
	case ie.PayloadCntrType_SMS:
		return fmt.Errorf("PayloadContainerTypeSMS has not been implemented yet in UL NAS TRANSPORT")
	case ie.PayloadCntrType_LPP:
		return fmt.Errorf("PayloadContainerTypeLPP has not been implemented yet in UL NAS TRANSPORT")
	case ie.PayloadCntrType_SOR:
		return fmt.Errorf("PayloadContainerTypeSOR has not been implemented yet in UL NAS TRANSPORT")
	case ie.PayloadCntrType_UEPolicy:
		ue.GmmLog.Infoln("AMF Transfer UEPolicy To PCF")
		callback.SendN1MessageNotify(ue, models.Amf_Comm_N1MessageClass_UPDP,
			ulNasTransport.PayloadCntr.Contents, nil)
	case ie.PayloadCntrType_UEParamsUpdate:
		ue.GmmLog.Infoln("AMF Transfer UEParameterUpdate To UDM")
		upuMac, err := upuAckToModels(ulNasTransport.PayloadCntr.Contents)
		if err != nil {
			return err
		}
		err = consumer.GetConsumer().PutUpuAck(ue, upuMac)
		if err != nil {
			return err
		}
		ue.GmmLog.Debugf("UpuMac[%s] in UPU ACK NAS Msg", upuMac)
	case ie.PayloadCntrType_MultiplePayloads:
		return fmt.Errorf("PayloadContainerTypeMultiplePayload has not been implemented yet in UL NAS TRANSPORT")
	}
	return nil
}

func transport5GSMMessage(ue *context.AmfUe, anType models.AccessType,
	ulNasTransport *nas_message.ULNASTransport,
) error {
	var pduSessionID int32

	ue.GmmLog.Info("Transport 5GSM Message to SMF")

	smMessage := ulNasTransport.PayloadCntr.Contents

	if id := ulNasTransport.PDUSessID; id != nil {
		pduSessionID = int32(id.Value)
		// TS 24.501 7.3.2 c): a PDU session ID that is unassigned (0) or reserved (16 to 255, TS 24.007 11.2.3.1b)
		// is answered with 5GMM cause #90 "payload was not forwarded"
		if pduSessionID < 1 || pduSessionID > 15 {
			ue.GmmLog.Warnf("PDU Session ID[%d] is unassigned or reserved", pduSessionID)
			gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
				smMessage, pduSessionID, ie.Cause5GMM_PayloadWasNotForwarded, nil, 0)
			return nil
		}
	} else {
		return errors.New("PDU Session ID is nil")
	}

	// No session is set up where the PLMN may not operate (TS 23.501 5.4.11.4); release messages carry no request type.
	if ulNasTransport.ReqType != nil && ntnLocationNotAllowed(ue, anType) {
		ue.GmmLog.Warnf("PDU Session ID[%d] refused: PLMN is not allowed to operate at the UE location", pduSessionID)
		gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
			smMessage, pduSessionID, ie.Cause5GMM_PayloadWasNotForwarded, nil, 0)
		return nil
	}

	// case 1): looks up a PDU session routing context for the UE and the PDU session ID IE in case the Old PDU
	// session ID IE is not included
	if ulNasTransport.OldPDUSessID == nil {
		smContext, smContextExist := ue.SmContextFindByPDUSessionID(pduSessionID)
		requestType := ulNasTransport.ReqType
		interpretRequestType(requestType)

		if requestType != nil {
			switch requestType.Value {
			case ie.ReqType_InitialEmergReq:
				fallthrough
			case ie.ReqType_ExistingEmergPDUSess:
				ue.GmmLog.Warnf("Emergency PDU Session is not supported")
				gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
					smMessage, pduSessionID, ie.Cause5GMM_PayloadWasNotForwarded, nil, 0)
				return nil
			}
		}

		// AMF has a PDU session routing context for the PDU session ID and the UE
		if smContextExist {
			// case i) Request type IE is either not included
			if requestType == nil {
				return forward5GSMMessageToSMF(ue, anType, pduSessionID, smContext, smMessage)
			}

			switch requestType.Value {
			case ie.ReqType_InitialReq:
				smContext.StoreULNASTransport(ulNasTransport, anType)
				//  perform a local release of the PDU session identified by the PDU session ID and shall request
				// the SMF to perform a local release of the PDU session
				updateData := models.Smf_PDUSess_SmContextUpdateData{
					Release: true,
					Cause:   models.Smf_PDUSess_Cause_REL_DUE_TO_DUPLICATE_SESSION_ID,
					SmContextStatusUri: fmt.Sprintf("%s"+factory.AmfCallbackResUriPrefix+"/smContextStatus/%s/%d",
						ue.ServingAMF().GetIPv4Uri(), ue.Supi, pduSessionID),
				}
				ue.GmmLog.Warningf("Duplicated PDU session ID[%d]", pduSessionID)
				smContext.SetDuplicatedPduSessionID(true)
				// On success, the request proceeds once the SMF notifies that the SM context is deleted
				// (TS 29.502 5.2.2.3.11); on failure, at once.
				response, errResponse, problemDetail, err := consumer.GetConsumer().SendUpdateSmContextRequest(
					smContext, &updateData, nil, nil)
				if err != nil || errResponse != nil || problemDetail != nil {
					ue.GmmLog.Errorf("Failed to update smContext, local release SmContext[%d]", pduSessionID)
					ue.DeleteSmContext(pduSessionID)
					_, err = CreatePDUSession(ulNasTransport, ue, anType, pduSessionID, smMessage)
					return err
				} else if response != nil {
					smContext.SetUserLocation(ue.Location)
					responseData := response.JsonData
					n2Info := relatedContentBytes(response.BinaryDataN2SmInformation)
					if n2Info != nil {
						if responseData.N2SmInfoType == models.Smf_PDUSess_N2SmInfoType_PDU_RES_REL_CMD {
							ue.GmmLog.Debugln("AMF Transfer NGAP PDU Session Resource Release Command from SMF")
							list := ngapType.PDUSessionResourceToReleaseListRelCmd{}
							ngap_message.AppendPDUSessionResourceToReleaseListRelCmd(&list, pduSessionID, n2Info)
							ngap_message.SendPDUSessionResourceReleaseCommand(ue.GetRanUe(anType), nil, list)
						}
					}
				}

			// case ii) AMF has a PDU session routing context, and Request type is "existing PDU session"
			case ie.ReqType_ExistingPDUSess:
				if ue.InAllowedNssai(smContext.Snssai(), anType) {
					return forward5GSMMessageToSMF(ue, anType, pduSessionID, smContext, smMessage)
				} else {
					ue.GmmLog.Errorf("S-NSSAI[%v] is not allowed for access type[%s] (PDU Session ID: %d)",
						smContext.Snssai(), anType, pduSessionID)
					gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
						smMessage, pduSessionID, ie.Cause5GMM_PayloadWasNotForwarded, nil, 0)
				}
			// other requestType: AMF forward the 5GSM message, and the PDU session ID IE towards the SMF identified
			// by the SMF ID of the PDU session routing context
			default:
				return forward5GSMMessageToSMF(ue, anType, pduSessionID, smContext, smMessage)
			}
		} else { // AMF does not have a PDU session routing context for the PDU session ID and the UE
			if requestType == nil {
				ue.GmmLog.Warnf("Request type is nil")
				gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
					smMessage, pduSessionID, ie.Cause5GMM_PayloadWasNotForwarded, nil, 0)
				return nil
			}
			switch requestType.Value {
			// case iii) if the AMF does not have a PDU session routing context for the PDU session ID and the UE
			// and the Request type IE is included and is set to "initial request"
			case ie.ReqType_InitialReq:
				_, err := CreatePDUSession(ulNasTransport, ue, anType, pduSessionID, smMessage)
				return err
			case ie.ReqType_ModReq:
				fallthrough
			case ie.ReqType_ExistingPDUSess:
				if ue.UeContextInSmfData != nil {
					// TS 24.501 5.4.5.2.5 case a) 3)
					pduSessionIDStr := fmt.Sprintf("%d", pduSessionID)
					if ueContextInSmf, ok := ue.UeContextInSmfData.PduSessions[pduSessionIDStr]; !ok {
						gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
							smMessage, pduSessionID, ie.Cause5GMM_PayloadWasNotForwarded, nil, 0)
					} else {
						// TS 24.501 5.4.5.2.3 case a) 1) iv)
						smContext = context.NewSmContext(pduSessionID)
						smContext.SetAccessType(anType)
						smContext.SetSmfID(ueContextInSmf.SmfInstanceId)
						smContext.SetDnn(ueContextInSmf.Dnn)
						smContext.SetPlmnID(*ueContextInSmf.PlmnId)
						ue.StoreSmContext(pduSessionID, smContext)
						return forward5GSMMessageToSMF(ue, anType, pduSessionID, smContext, smMessage)
					}
				} else {
					gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
						smMessage, pduSessionID, ie.Cause5GMM_PayloadWasNotForwarded, nil, 0)
				}
			default:
			}
		}
	} else {
		// TODO: implement SSC mode3 Op
		return fmt.Errorf("SSC mode3 operation has not been implemented yet")
	}
	return nil
}

// interpretRequestType interprets the Request type IE as the network does (TS 24.501 9.11.3.47): the unused value,
// and "MA PDU request" in a network that does not support MA PDU sessions, are "initial request".
func interpretRequestType(requestType *ie.ReqType) {
	if requestType != nil && (requestType.Value == 0 || requestType.Value == ie.ReqType_MAPDUReq) {
		requestType.Value = ie.ReqType_InitialReq
	}
}

func CreatePDUSession(ulNasTransport *nas_message.ULNASTransport,
	ue *context.AmfUe,
	anType models.AccessType,
	pduSessionID int32,
	smMessage []uint8,
) (setNewSmContext bool, err error) {
	var (
		snssai models.Snssai
		dnn    string
	)
	// A) AMF shall select an SMF

	// If the S-NSSAI IE is not included and the user's subscription context obtained from UDM. AMF shall
	// select a default snssai
	if ulNasTransport.SNSSAI != nil {
		snssai = models.Snssai{
			Sst: int32(ulNasTransport.SNSSAI.SST),
			Sd:  ulNasTransport.SNSSAI.SD,
		}
	} else {
		if allowedNssai, ok := ue.AllowedNssai[anType]; ok {
			snssai = *allowedNssai[0].AllowedSnssai
		} else {
			return false, errors.New("Ue doesn't have allowedNssai")
		}
	}

	if ulNasTransport.DNN != nil {
		dnn = ulNasTransport.DNN.Value
	} else {
		// if user's subscription context obtained from UDM does not contain the default DNN for the,
		// S-NSSAI, the AMF shall use a locally configured DNN as the DNN
		dnn = ue.ServingAMF().SupportDnnLists[0]

		if ue.SmfSelectionData != nil {
			snssaiStr := util.SnssaiModelsToHex(snssai)
			if snssaiInfo, ok := ue.SmfSelectionData.SubscribedSnssaiInfos[snssaiStr]; ok {
				for _, dnnInfo := range snssaiInfo.DnnInfos {
					if dnnInfo.DefaultDnnIndicator {
						dnn = dnnInfo.Dnn
					}
				}
			}
		}
	}

	if newSmContext, cause, errSelectSmf := consumer.GetConsumer().SelectSmf(
		ue, anType, pduSessionID, snssai, dnn); errSelectSmf != nil {
		ue.GmmLog.Errorf("Select SMF failed: %+v", errSelectSmf)
		gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
			smMessage, pduSessionID, cause, nil, 0)
	} else {
		ue.Lock.Lock()
		defer ue.Lock.Unlock()

		smContextRef, errResponse, problemDetail, errSendReq := consumer.GetConsumer().SendCreateSmContextRequest(
			ue, newSmContext, nil, smMessage)
		if errSendReq != nil {
			ue.GmmLog.Errorf("CreateSmContextRequest Error: %+v", errSendReq)
			return false, nil
		} else if problemDetail != nil {
			// TODO: error handling
			return false, fmt.Errorf("failed to Create smContext[pduSessionID: %d], Error[%v]", pduSessionID, problemDetail)
		} else if errResponse != nil {
			ue.GmmLog.Warnf("PDU Session Establishment Request is rejected by SMF[pduSessionId:%d]",
				pduSessionID)
			n1SmMsg := relatedContentBytes(errResponse.BinaryDataN1SmMessage)
			if n1SmMsg == nil {
				ue.GmmLog.Errorf("SMF rejected the request without an N1 SM message[pduSessionId:%d]", pduSessionID)
				return false, nil
			}
			gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
				n1SmMsg, pduSessionID, 0, nil, 0)
		} else {
			newSmContext.SetSmContextRef(smContextRef)
			newSmContext.SetUserLocation(deepcopy.Copy(ue.Location).(models.UserLocation))
			ue.StoreSmContext(pduSessionID, newSmContext)
			ue.GmmLog.Infof("create smContext[pduSessionID: %d] Success", pduSessionID)
			// TODO: handle response(response N2SmInfo to RAN if exists)
			return true, nil
		}
	}
	return false, nil
}

func forward5GSMMessageToSMF(
	ue *context.AmfUe,
	accessType models.AccessType,
	pduSessionID int32,
	smContext *context.SmContext,
	smMessage []byte,
) error {
	smContextUpdateData := models.Smf_PDUSess_SmContextUpdateData{
		N1SmMsg: &models.RefToBinaryData{
			ContentId: "N1SmMsg",
		},
	}
	smContextUpdateData.Pei = ue.Pei
	if !context.CompareUserLocation(ue.Location, smContext.UserLocation()) {
		smContextUpdateData.UeLocation = &ue.Location
	}

	if accessType != smContext.AccessType() {
		smContextUpdateData.AnType = accessType
	}

	response, errResponse, problemDetail, err := consumer.GetConsumer().SendUpdateSmContextRequest(smContext,
		&smContextUpdateData, smMessage, nil)

	if err != nil {
		// TODO: error handling
		ue.GmmLog.Errorf("Update SMContext error [pduSessionID: %d], Error[%v]", pduSessionID, err)
		return nil
	} else if problemDetail != nil {
		ue.GmmLog.Errorf("Update SMContext failed [pduSessionID: %d], problem[%v]", pduSessionID, problemDetail)
		return nil
	} else if errResponse != nil {
		errJSON := errResponse.JsonData
		n1Msg := relatedContentBytes(errResponse.BinaryDataN1SmMessage)
		ue.GmmLog.Warnf("PDU Session Modification Procedure is rejected by SMF[pduSessionId:%d], Error[%s]",
			pduSessionID, errJSON.Error.Cause)
		if n1Msg != nil {
			gmm_message.SendDLNASTransport(ue.GetRanUe(accessType), ie.PayloadCntrType_N1SMInfo,
				n1Msg, pduSessionID, 0, nil, 0)
		}
		// TODO: handle n2 info transfer
	} else if response != nil {
		// update SmContext in AMF
		smContext.SetAccessType(accessType)
		smContext.SetUserLocation(ue.Location)

		responseData := response.JsonData
		var n1Msg []byte
		n2SmInfo := relatedContentBytes(response.BinaryDataN2SmInformation)
		if response.BinaryDataN1SmMessage != nil {
			ue.GmmLog.Debug("Receive N1 SM Message from SMF")
			n1Msg, err = gmm_message.BuildDLNASTransport(ue, accessType, ie.PayloadCntrType_N1SMInfo,
				relatedContentBytes(response.BinaryDataN1SmMessage), uint8(pduSessionID), nil, nil, 0)
			if err != nil {
				return err
			}
		}

		if response.BinaryDataN2SmInformation != nil {
			ue.GmmLog.Debugf("Receive N2 SM Information[%s] from SMF", responseData.N2SmInfoType)
			switch responseData.N2SmInfoType {
			case models.Smf_PDUSess_N2SmInfoType_PDU_RES_MOD_REQ:
				list := ngapType.PDUSessionResourceModifyListModReq{}
				ngap_message.AppendPDUSessionResourceModifyListModReq(&list, pduSessionID, n1Msg, n2SmInfo)
				ngap_message.SendPDUSessionResourceModifyRequest(ue.GetRanUe(accessType), list)
			case models.Smf_PDUSess_N2SmInfoType_PDU_RES_REL_CMD:
				list := ngapType.PDUSessionResourceToReleaseListRelCmd{}
				ngap_message.AppendPDUSessionResourceToReleaseListRelCmd(&list, pduSessionID, n2SmInfo)
				ngap_message.SendPDUSessionResourceReleaseCommand(ue.GetRanUe(accessType), n1Msg, list)
			default:
				return fmt.Errorf("error N2 SM information type[%s]", responseData.N2SmInfoType)
			}
		} else if n1Msg != nil {
			ue.GmmLog.Debugf("AMF forward Only N1 SM Message to UE")
			ngap_message.SendDownlinkNasTransport(ue.GetRanUe(accessType), n1Msg, nil)
		}
	}
	return nil
}

// Handle cleartext IEs of Registration Request, which cleattext IEs defined in TS 24.501 4.4.6
func HandleRegistrationRequest(ue *context.AmfUe, anType models.AccessType, procedureCode int64,
	registrationRequest *nas_message.RegReq,
) error {
	var guamiFromUeGuti models.Guami
	amfSelf := context.GetSelf()

	if ue == nil {
		return fmt.Errorf("AmfUe is nil")
	}

	ue.GmmLog.Info("Handle Registration Request")

	if ue.GetRanUe(anType) == nil {
		return fmt.Errorf("RanUe is nil")
	}

	ue.SetOnGoing(anType, &context.OnGoing{
		Procedure: context.OnGoingProcedureRegistration,
	})

	ue.DeferredDeregistrationRequest = nil
	ue.StopT3513()
	ue.StopT3565()
	// TS 24.501 5.4.4.6 d): a registration request for mobility or periodic registration update aborts an
	// ongoing generic UE configuration update procedure. An initial registration aborts it too: a later
	// retransmission would be protected under the security context of the new registration.
	ue.StopT3555()

	registrationRequest, decipherErr := decipherRegistrationRequest(ue, anType, registrationRequest)
	if decipherErr != nil {
		return decipherErr
	}
	// TS 33.501 6.4.6 step 3: if the initial NAS message was protected but did not pass the integrity check
	ue.RetransmissionOfInitialNASMsg = ue.MacFailed

	ue.RegistrationRequest = registrationRequest
	ue.RegistrationType5GS = gmm_common.RegistrationType(registrationRequest.RegType5GS.Value)
	switch ue.RegistrationType5GS {
	case ie.RegType_InitialReg:
		ue.GmmLog.Infof("RegistrationType: Initial Registration")
		// An initial registration is authenticated anew. A request that passed the integrity check keeps
		// the 5G NAS security context until the new one is taken into use: the secure exchange of NAS
		// messages is established, so every message to the UE is integrity protected (TS 24.501 4.4.4.1).
		if ue.MacFailed {
			ue.SecurityContextAvailable = false
		}
	case ie.RegType_MobilityRegUpdating:
		ue.GmmLog.Infof("RegistrationType: Mobility Registration Updating")
		// A context with AuthenticatingFor set only authenticates the UE; the registration itself
		// continues on the registered context it names (continueOnStoredContext).
		if ue.State[anType].Is(context.Deregistered) && ue.AuthenticatingFor == nil {
			gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_ImplicitlyDeregistered, "")
			return fmt.Errorf("mobility registration updating was sent when the UE state was deregistered")
		}
	case ie.RegType_PeriodicRegUpdating:
		ue.GmmLog.Infof("RegistrationType: Periodic Registration Updating")
		if ue.State[anType].Is(context.Deregistered) && ue.AuthenticatingFor == nil {
			gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_ImplicitlyDeregistered, "")
			return fmt.Errorf("periodic registration updating was sent when the UE state was deregistered")
		}
	case ie.RegType_EmergReg:
		// TS 24.501 5.5.1.2.5: a registration request that cannot be accepted is
		// answered with REGISTRATION REJECT. Emergency services are not supported,
		// so use #111: the UE handles it as an abnormal case (5.5.1.2.7 d) and,
		// for an emergency registration, informs the upper layers (5.5.1.2.6)
		// without invalidating its USIM as #7 would. The reject ends the
		// registration procedure, so clear its data and ongoing state, as entering
		// the 5GMM state would, and return an error so the registration does not
		// continue with authentication.
		gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_ProtError, "")
		ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(anType), context.UeContextN2NormalRelease,
			ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
		ue.ClearRegistrationRequestData(anType)
		return fmt.Errorf("not supported RegistrationType: Emergency Registration")
	default:
		ue.GmmLog.Infof("RegistrationType: %v, chage state to InitialRegistration", ue.RegistrationType5GS)
		ue.RegistrationType5GS = ie.RegType_InitialReg
	}

	mobileIdentity := registrationRequest.MobileId5GS
	if mobileIdentity == nil {
		return errors.New("broken MobileIdentity5GS")
	}
	ue.IdentityTypeUsedForRegistration = mobileIdentity.TypeOfId
	switch ue.IdentityTypeUsedForRegistration { // get type of identity
	case ie.IdType_5GS_None:
		ue.GmmLog.Infof("MobileIdentity5GS: No Identity")
	case ie.IdType_5GS_SUCI:
		suci := mobileIdentity.SUCIStr()
		ue.SetSuci(suci)
		if mobileIdentity.MCC == "" || mobileIdentity.MNC == "" {
			return errors.New("empty plmnId")
		}
		ue.PlmnId = models.PlmnId{Mcc: mobileIdentity.MCC, Mnc: mobileIdentity.MNC}
		ue.GmmLog.Infof("MobileIdentity5GS: SUCI[%s]", suci)
	case ie.IdType_5GS_GUTI:
		guti := mobileIdentity.GUTIStr()
		if guti == "" {
			return errors.New("decode GUTI failed")
		}
		guamiFromUeGuti = models.Guami{
			PlmnId: &models.PlmnIdNid{Mcc: mobileIdentity.MCC, Mnc: mobileIdentity.MNC},
			AmfId:  mobileIdentity.AMFId,
		}
		ue.PlmnId = util.PlmnIdNidToModelsPlmnId(*guamiFromUeGuti.PlmnId)
		ue.GmmLog.Infof("MobileIdentity5GS: GUTI[%s]", guti)

		// TODO: support multiple ServedGuami
		servedGuami := amfSelf.ServedGuamiList[0]
		if reflect.DeepEqual(guamiFromUeGuti, servedGuami) {
			ue.ServingAmfChanged = false
			// TS 24.501 5.3.3: a new 5G-GUTI is assigned during a successful
			// registration, so it is allocated when the REGISTRATION ACCEPT is
			// sent and the UE's 5G-GUTI stays valid if this request is rejected.
		} else {
			ue.GmmLog.Infof("Serving AMF has changed: guamiFromUeGuti[%+v], servedGuami[%+v]",
				guamiFromUeGuti, servedGuami)
			ue.ServingAmfChanged = true
			previousTmsi := ue.SetGutiAndTmsi(guti, 0) // the previous 5G-TMSI is not the UE's any more
			context.GetSelf().FreeTmsi(int64(previousTmsi))
		}
	case ie.IdType_5GS_IMEI:
		imei := mobileIdentity.PEIStr()
		ue.Pei = imei
		ue.GmmLog.Infof("MobileIdentity5GS: PEI[%s]", imei)
	case ie.IdType_5GS_IMEISV:
		imeisv := mobileIdentity.PEIStr()
		ue.Pei = imeisv
		ue.GmmLog.Infof("MobileIdentity5GS: PEI[%s]", imeisv)
	}

	// NgKsi: TS 24.501 9.11.3.32
	ue.StoredNgKsi = ue.NgKsi
	if ue.AuthenticatingFor != nil {
		// A request that failed the integrity check is authenticated on a new UE context (ngap
		// handleInitialUEMessageMain): the AMF's 5G NAS security context is the one of the context it named.
		ue.StoredNgKsi = ue.AuthenticatingFor.NgKsi
	}
	switch registrationRequest.Ngksi.Tsc {
	case ie.SecCtxTypeNative:
		ue.NgKsi.Tsc = models.Amf_Comm_ScType_NATIVE
	case ie.SecCtxTypeMapped:
		ue.NgKsi.Tsc = models.Amf_Comm_ScType_MAPPED
	}
	ue.NgKsi.Ksi = int32(registrationRequest.Ngksi.Ksi)
	if ue.NgKsi.Tsc == models.Amf_Comm_ScType_NATIVE && ue.NgKsi.Ksi != 7 {
	} else {
		ue.NgKsi.Tsc = models.Amf_Comm_ScType_NATIVE
		ue.NgKsi.Ksi = 0
	}

	// Copy UserLocation from ranUe
	// TODO: This check due to RanUe may release during the process;it should be a better way to make this procedure
	// as an atomic operation
	if ranUe := ue.GetRanUe(anType); ranUe != nil {
		ue.Location = ranUe.Location
		ue.Tai = ranUe.Tai
		if ranUe.Ran != nil {
			// ue.Ratype TS 23.502 4.2.2.1
			// The AMF determines Access Type and RAT Type as defined in clause 5.3.2.3 of TS 23.501 .
			ue.RatType = ranUe.Ran.UeRatType(ranUe.Tai)
		}
	}

	// Check TAI
	if !context.InTaiList(ue.Tai, amfSelf.SupportTaiLists) {
		gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_TrackingAreaNotAllowed, "")
		return fmt.Errorf("registration reject[tracking area not allowed]")
	}

	if registrationRequest.UESecCapability != nil {
		// TS 24.501 5.5.1.2.8 i)
		if ue.RegistrationType5GS == ie.RegType_InitialReg && !hasSecurityAlgorithms(registrationRequest.UESecCapability) {
			gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_UESecCapabilitiesMismatch, "")
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(anType), context.UeContextN2NormalRelease,
				ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
			ue.ClearRegistrationRequestData(anType)
			return fmt.Errorf("UE security capabilities have no 5GS encryption or integrity algorithm")
		}
		ue.UESecurityCapability = *registrationRequest.UESecCapability
	} else if registrationRequest.RegType5GS.Value != ie.RegType_PeriodicRegUpdating {
		// TS 23.501 8.2.6.4
		// The UE shall include this IE, unless the UE performs a periodic registration updating procedure.
		gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_ProtError, "")
		return fmt.Errorf("UESecurityCapability is nil")
	}

	// TODO (TS 23.502 4.2.2.2 step 4): if UE's 5g-GUTI is included & serving AMF has changed
	// since last registration procedure, new AMF may invoke Namf_Communication_UEContextTransfer
	// to old AMF, including the complete registration request nas msg, to request UE's SUPI & UE Context
	if ue.ServingAmfChanged {
		if err := contextTransferFromOldAmf(ue, anType, guamiFromUeGuti); err != nil {
			ue.GmmLog.Warnf("[GMM] %+v", err)
			// if failed, give up to retrieve the old context and start a new authentication procedure.
			ue.ServingAmfChanged = false
			context.GetSelf().AllocateGutiToUe(ue) // refresh 5G-GUTI
		}
	}

	return nil
}

// hasSecurityAlgorithms reports whether UE security capabilities have at least one 5GS encryption
// algorithm and one 5GS integrity algorithm (TS 24.501 9.11.3.54: octets 3 and 4).
func hasSecurityAlgorithms(capability *ie.UESecCapability) bool {
	octets, err := capability.MarshalBinary()
	return err == nil && octets[0] != 0 && octets[1] != 0
}

// decipherRegistrationRequest returns the REGISTRATION REQUEST of the NAS message container IE, deciphered, if the
// request has one and passed the integrity check, and else the request itself.
func decipherRegistrationRequest(ue *context.AmfUe, anType models.AccessType,
	registrationRequest *nas_message.RegReq,
) (*nas_message.RegReq, error) {
	// TS 24.501 8.2.6.21: if the UE is sending a REGISTRATION REQUEST message as an initial NAS message,
	// the UE has a valid 5G NAS security context and the UE needs to send non-cleartext IEs
	// TS 24.501 4.4.6: When the UE sends a REGISTRATION REQUEST or SERVICE REQUEST message that includes a NAS message
	// container IE, the UE shall set the security header type of the initial NAS message to "integrity protected"
	if registrationRequest.NASMsgCntr != nil && !ue.MacFailed {
		contents := registrationRequest.NASMsgCntr.Contents

		// TS 24.501 4.4.6: When the UE sends a REGISTRATION REQUEST or SERVICE REQUEST message that includes a NAS
		// message container IE, the UE shall set the security header type of the initial NAS message to
		// "integrity protected"; then the AMF shall decipher the value part of the NAS message container IE
		ulCount, dlCount := ue.NASCounts()
		securityContext := &nas_message.SecCtx{
			Side:          nas_message.CoreNetworkSide,
			Bearer:        nas_security.GetBearerType(anType),
			UplinkCount:   &ulCount,
			DownlinkCount: &dlCount,
			CipheringAlg:  ie.AlgCiphering(ue.CipheringAlg),
			IntegrityAlg:  ie.AlgIntegrity(ue.IntegrityAlg),
			KnasEnc:       ue.KnasEnc,
			KnasInt:       ue.KnasInt,
		}
		contents, err := securityContext.NASEncrypt(nas_message.DirectionUplink, contents)
		if err != nil {
			ue.SecurityContextAvailable = false
		} else {
			decoded, decodeErr := nas_message.ParseGMM(contents)
			if decodeErr != nil {
				return nil, decodeErr
			}
			innerRegistrationRequest, ok := decoded.(*nas_message.RegReq)
			if !ok {
				return nil, errors.New("The payload of NAS Message Container is not Registration Request")
			}
			// TS 24.501 4.4.6: The AMF shall consider the NAS message that is obtained from the NAS message container
			// IE as the initial NAS message that triggered the procedure
			registrationRequest = innerRegistrationRequest
		}
	}
	return registrationRequest, nil
}

// handleRegistrationRequestDuringRegistration handles a REGISTRATION REQUEST that comes while a registration is
// ongoing, in the Authentication, SecurityMode or ContextSetup state (TS 24.501 5.4.2.7 c), 5.4.3.6 d),
// 5.5.1.2.8 d), e), g), 5.5.1.3.8 d), e)). The information elements compared are those of the request in the NAS
// message container, if it has one (TS 24.501 4.4.6).
func handleRegistrationRequestDuringRegistration(state *fsm.State, ue *context.AmfUe, anType models.AccessType,
	procedureCode int64, registrationRequest *nas_message.RegReq,
) error {
	initialRequest, err := decipherRegistrationRequest(ue, anType, registrationRequest)
	if err != nil {
		return err
	}
	if reflect.DeepEqual(initialRequest, ue.RegistrationRequest) {
		if ue.ResendRegistrationAccept() {
			// The information elements do not differ and the REGISTRATION ACCEPT has been sent: it is resent and
			// T3550, if configured, restarted, the retransmission counter related to T3550 not incremented
			ue.GmmLog.Info("Registration Request again, resend Registration Accept")
		} else {
			// The information elements do not differ and no REGISTRATION ACCEPT has been sent: the network goes
			// on with the ongoing registration and does not treat this request any further
			ue.GmmLog.Info("Registration Request again, continue with the ongoing registration")
		}
		return nil
	}

	// The information elements differ: the ongoing registration is aborted and the new one progressed
	ue.GmmLog.Info("New Registration Request, abort the ongoing registration")
	ue.StopT3550()
	ue.SetRegistrationAcceptResend(nil)
	ue.StopT3560()
	ue.StopT3570()
	ue.RequestIdentityType = ie.IdType_5GS_None // the identification, if any, is aborted too
	if err = HandleRegistrationRequest(ue, anType, procedureCode, registrationRequest); err != nil {
		return err
	}
	event := StartAuthEvent
	if state.Is(context.Authentication) {
		event = AuthRestartEvent
	}
	return GmmFSM.SendEvent(state, event, fsm.ArgsType{
		ArgAmfUe:         ue,
		ArgAccessType:    anType,
		ArgProcedureCode: procedureCode,
	}, logger.GmmLog)
}

func contextTransferFromOldAmf(ue *context.AmfUe, anType models.AccessType, oldAmfGuami models.Guami) error {
	ue.GmmLog.Infof("ContextTransfer from old AMF[%s %s]", oldAmfGuami.PlmnId, oldAmfGuami.AmfId)

	amfSelf := context.GetSelf()
	searchOpt := Nnrf_NFDiscovery.SearchNFInstancesRequest{
		Guami: &oldAmfGuami,
	}
	if err := consumer.GetConsumer().SearchAmfCommunicationInstance(ue, amfSelf.NrfUri, models.Nrf_NFMgmt_NFType_AMF,
		models.Nrf_NFMgmt_NFType_AMF, &searchOpt); err != nil {
		return err
	}

	var transferReason models.Amf_Comm_TransferReason
	switch ue.RegistrationType5GS {
	case ie.RegType_InitialReg:
		transferReason = models.Amf_Comm_TransferReason_INIT_REG
	case ie.RegType_MobilityRegUpdating:
		fallthrough
	case ie.RegType_PeriodicRegUpdating:
		transferReason = models.Amf_Comm_TransferReason_MOBI_REG
	}

	ueContextTransferRspData, pd, err := consumer.GetConsumer().UEContextTransferRequest(ue, anType, transferReason)
	if pd != nil {
		if pd.Cause == "INTEGRITY_CHECK_FAIL" || pd.Cause == causeContextNotFound {
			// TODO 9a. After successful authentication in new AMF, which is triggered by the integrity check failure
			// in old AMF at step 5, the new AMF invokes step 4 above again and indicates that the UE is validated
			// (i.e. through the reason parameter as specified in clause 5.2.2.2.2).
			return fmt.Errorf("can not retrieve UE context from old AMF[cause: %s]", pd.Cause)
		}
		return fmt.Errorf("UE Context Transfer Request Failed Problem[%+v]", pd)
	} else if err != nil {
		return fmt.Errorf("UE Context Transfer Request Error[%+v]", err)
	} else {
		ue.SecurityContextAvailable = true
		ue.MacFailed = false
		// The UE was authenticated by the old AMF, so the new AMF need not authenticate it again
		// (TS 23.502 4.2.2.2.2, step 8).
		ue.AuthenticatedElsewhere = true
	}

	ue.CopyDataFromUeContextModel(ueContextTransferRspData.UeContext)
	if ue.SecurityContextAvailable {
		ue.DerivateAlgKey()
	}
	return nil
}

func IdentityVerification(ue *context.AmfUe) bool {
	return ue.Supi != "" || len(ue.GetSuci()) != 0
}

// storedContextOfSubscriber returns the UE context that this AMF stores for the subscriber ue has
// authenticated as, if that is another context than ue and ue runs an initial registration. Such a
// registration continues there (continueOnStoredContext, TS 24.501 5.5.1.2.8 f)) however the UE
// identified itself: a concealed SUCI is fresh each time (TS 33.501 6.12.4), so only the
// authenticated SUPI finds the stored context. A UE context transferred from another AMF
// (ServingAmfChanged) registers on its own context as before.
func storedContextOfSubscriber(ue *context.AmfUe) *context.AmfUe {
	if ue.RegistrationType5GS != ie.RegType_InitialReg || ue.UnauthenticatedSupi || ue.ServingAmfChanged ||
		ue.Supi == "" {
		return nil
	}
	if storedUe, ok := context.GetSelf().AmfUeFindBySupi(ue.Supi); ok && storedUe != ue {
		return storedUe
	}
	return nil
}

// continueOnStoredContext moves a registration from ue, a new UE context that has authenticated the UE
// because the REGISTRATION REQUEST failed the integrity check against the UE context it named
// (ue.AuthenticatingFor), to the UE context stored for the authenticated SUPI. TS 24.501 4.4.4.3 requires
// this authentication; it runs on ue so that a sender that cannot complete it never changes the stored
// context. Once the security mode control procedure has taken the new 5G NAS security context into use,
// the stored context takes that security context and the N1 NAS connection, and runs the
// registration as it does for a REGISTRATION REQUEST that passes the integrity check: a mobility or
// periodic registration keeps the PDU sessions, an initial registration replaces the 5GMM context of the
// access (TS 24.501 5.5.1.2.8 f)). A mobility or periodic registration continues only on the context it
// named.
//
// It reports false when the registration continues on ue instead: an initial registration of a
// subscriber that has no stored UE context. When it reports true, ue has left ContextSetup.
func continueOnStoredContext(ue *context.AmfUe, anType models.AccessType) bool {
	namedUe := ue.AuthenticatingFor
	ue.AuthenticatingFor = nil
	// ue registers nothing itself. It leaves ContextSetup as a failed context setup does (it has no
	// UECM registration to undo).
	leaveContextSetup := func() {
		if err := GmmFSM.SendEvent(ue.State[anType], ContextSetupFailEvent, fsm.ArgsType{
			ArgAmfUe:      ue,
			ArgAccessType: anType,
		}, logger.GmmLog); err != nil {
			ue.GmmLog.Errorln(err)
		}
	}
	ranUe := ue.GetRanUe(anType)
	if ranUe == nil {
		ue.GmmLog.Warnln("RanUe is nil; abort the registration")
		leaveContextSetup()
		gmm_common.RemoveAmfUe(ue, false)
		return true
	}
	reject := func(cause uint8) bool {
		gmm_message.SendRegistrationReject(ranUe, cause, "")
		ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextReleaseUeContext,
			ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
		leaveContextSetup()
		return true
	}

	storedUe, stored := context.GetSelf().AmfUeFindBySupi(ue.Supi)
	if ue.RegistrationType5GS == ie.RegType_InitialReg {
		if !stored {
			return false
		}
	} else if !stored || storedUe != namedUe {
		// The named UE context belongs to another subscriber or no longer exists: as for a UE
		// context that is not found (ngap handleInitialUEMessageMain).
		ue.GmmLog.Warnln("The UE did not authenticate as the subscriber of the UE context it named")
		return reject(ie.Cause5GMM_ImplicitlyDeregistered)
	}
	if storedUe == ue {
		return false
	}
	// Finish an executing registration before examining its progress. In particular,
	// a PCF response must not send an old Accept after this connection takes over.
	storedUe.RegistrationMu.Lock()
	defer storedUe.RegistrationMu.Unlock()
	storedUe.Lock.Lock()
	locked := true
	defer func() {
		if locked {
			storedUe.Lock.Unlock()
		}
	}()
	state := storedUe.State[anType]
	if state.Is(context.Deregistered) && ue.RegistrationType5GS != ie.RegType_InitialReg {
		// As HandleRegistrationRequest answers on the stored context.
		return reject(ie.Cause5GMM_ImplicitlyDeregistered)
	}
	// TS 24.501 5.5.1.2.8 d/e: Handle overlapping initial registration requests.
	registrationCollision := state.Is(context.ContextSetup) &&
		ue.RegistrationType5GS == ie.RegType_InitialReg &&
		storedUe.RegistrationType5GS == ie.RegType_InitialReg && storedUe.RegistrationRequest != nil
	if !state.Is(context.Registered) && !state.Is(context.Deregistered) && !registrationCollision ||
		storedUe.OnGoing(anType).Procedure == context.OnGoingProcedureN2Handover {
		// Another procedure is running on the stored context, as for the N2 handover check in
		// ngap handleInitialUEMessageMain.
		ue.GmmLog.Warnf("The stored UE context is busy (state %s, procedure %s)",
			state.Current(), storedUe.OnGoing(anType).Procedure)
		return reject(ie.Cause5GMM_Congestion)
	}
	sameRequest := registrationCollision && reflect.DeepEqual(storedUe.RegistrationRequest, ue.RegistrationRequest)
	resendAccept, retries := storedUe.RegistrationAcceptResend()
	pendingIdentity := storedUe.RequestIdentityType
	if registrationCollision {
		gmm_common.StopAll5GSMMTimers(storedUe)
		if !sameRequest {
			storedUe.ClearRegistrationRequestData(anType)
			storedUe.RequestIdentityType = ie.IdType_5GS_None
		}
	}
	ue.GmmLog.Infoln("The UE authenticated; continue the registration on its stored UE context")

	// The 5G NAS security context that ue has taken into use, and the identities ue has obtained.
	storedUe.SecurityContextAvailable = true
	storedUe.MacFailed = false
	storedUe.UnauthenticatedSupi = false
	storedUe.NgKsi = ue.NgKsi
	storedUe.ABBA = ue.ABBA
	storedUe.Kseaf = ue.Kseaf
	storedUe.Kamf = ue.Kamf
	storedUe.KnasInt = ue.KnasInt
	storedUe.KnasEnc = ue.KnasEnc
	// The AN key of this access with NH and NCC, as UpdateSecurityContext(anType) derived them on ue.
	// The AN key of the other access stays as the stored context has it.
	if anType == models.AccessType_NON_3_GPP_ACCESS {
		storedUe.Kn3iwf = ue.Kn3iwf
	} else {
		storedUe.Kgnb = ue.Kgnb
	}
	storedUe.NH = ue.NH
	storedUe.NCC = ue.NCC
	storedUe.ULCount = ue.ULCount
	storedUe.DLCount = ue.DLCount
	storedUe.CipheringAlg = ue.CipheringAlg
	storedUe.IntegrityAlg = ue.IntegrityAlg
	storedUe.UESecurityCapability = ue.UESecurityCapability
	if suci := ue.GetSuci(); suci != "" {
		storedUe.SetSuci(suci)
	}
	if ue.Pei != "" {
		storedUe.Pei = ue.Pei
	}
	// The registration, as HandleRegistrationRequest stores it.
	storedUe.RegistrationRequest = ue.RegistrationRequest
	storedUe.RegistrationType5GS = ue.RegistrationType5GS
	storedUe.IdentityTypeUsedForRegistration = ue.IdentityTypeUsedForRegistration
	storedUe.Location = ue.Location
	storedUe.Tai = ue.Tai
	storedUe.RatType = ue.RatType
	storedUe.SetOnGoing(anType, &context.OnGoing{Procedure: context.OnGoingProcedureRegistration})
	storedUe.StopT3513()
	storedUe.StopT3565()
	// The new 5G-GUTI (TS 33.501 6.12.3) is allocated when the REGISTRATION ACCEPT is sent, and the
	// UE's 5G-GUTI stays valid until the UE acknowledges it (TS 24.501 5.5.1.2.8 a), 5.5.1.3.8 a)).

	ue.DetachRanUe(anType, ranUe)
	leaveContextSetup()
	ue.Remove()
	gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(storedUe, ranUe)
	storedUe.Lock.Unlock()
	locked = false
	if sameRequest {
		// TS 24.501 5.5.1.2.8 d)2), e)2): Resend Accept without increasing retries, or continue the earlier registration.
		if resendAccept != nil {
			resendAccept(retries)
		} else if pendingIdentity != ie.IdType_5GS_None {
			gmm_message.SendIdentityRequest(ranUe, anType, pendingIdentity)
		}
		return true
	}
	if registrationCollision {
		// TS 24.501 5.5.1.2.8 d)1), e)1): Abort the earlier registration and progress the new request.
		if err := HandleInitialRegistration(storedUe, anType); err != nil {
			storedUe.GmmLog.Errorln(err)
			if failErr := GmmFSM.SendEvent(state, ContextSetupFailEvent, fsm.ArgsType{
				ArgAmfUe: storedUe, ArgAccessType: anType,
			}, logger.GmmLog); failErr != nil {
				storedUe.GmmLog.Errorln(failErr)
			}
		}
		return true
	}
	// Authentication and security mode control are skipped: the security context is valid, and an
	// initial registration has been authenticated on ue.
	storedUe.AuthenticatedElsewhere = true
	if err := GmmFSM.SendEvent(state, StartAuthEvent, fsm.ArgsType{
		ArgAmfUe:              storedUe,
		ArgAccessType:         anType,
		argRegistrationLocked: storedUe,
	}, logger.GmmLog); err != nil {
		storedUe.GmmLog.Errorln(err)
	}
	return true
}

// terminateReplacedAMPolicyAssociation deletes the AM policy association that ue still holds when an
// initial registration over anType replaces its 5GMM context (TS 24.501 5.5.1.2.8 f), e.g. one that
// continues on the stored UE context in continueOnStoredContext): the association belongs to the
// replaced registration and is deleted like on de-registration (TS 29.507 4.2.5) before
// HandleInitialRegistration establishes a new one. Otherwise the new association overwrites
// PolicyAssociationId and the old one stays at the PCF with nothing to delete it.
//
// The association is forgotten once the PCF deleted it or answers that it has no such association
// (e.g. after a restart). After any other failure the PCF may still have it, so it is set aside in
// ReplacedAmPolicyAssociations and deleted again with the next association, e.g. on de-registration.
//
// The AMF keeps one association per UE. While the UE stays registered over the other access the
// association is left alone, as HandleDeregistrationRequest does: the PCF looks AM policies up by
// access type for the PDU sessions of that access.
func terminateReplacedAMPolicyAssociation(ue *context.AmfUe, anType models.AccessType) {
	if ue.AmPolicyAssociation == nil || ue.PolicyAssociationId == "" || ue.PcfUri == "" {
		return
	}
	otherAccess := models.AccessType_NON_3_GPP_ACCESS
	if anType == models.AccessType_NON_3_GPP_ACCESS {
		otherAccess = models.AccessType_3_GPP_ACCESS
	}
	if !ue.State[otherAccess].Is(context.Deregistered) {
		return
	}
	ue.GmmLog.Infof("Delete AM Policy Association[%s] of the replaced registration", ue.PolicyAssociationId)
	problemDetails, err := consumer.GetConsumer().AMPolicyControlDelete(ue)
	switch {
	case problemDetails == nil && err == nil:
		// AMPolicyControlDelete removed it.
	case consumer.AMPolicyAssociationNotFound(problemDetails):
		ue.GmmLog.Infof("PCF has no AM Policy Association[%s]", ue.PolicyAssociationId)
		ue.RemoveAmPolicyAssociation()
	default:
		ue.GmmLog.Warnf("AM Policy Control Delete failed, delete it later: Problem[%+v] Error[%v]", problemDetails, err)
		ue.SetAsideAmPolicyAssociation()
	}
}

// HandleInitialRegistration runs with RegistrationMu held, without holding the
// general UE lock across external NF calls.
// ratRestricted reports whether the subscriber's RAT restrictions cover the RAT type the UE is served in.
func ratRestricted(ue *context.AmfUe) bool {
	if ue.AccessAndMobilitySubscriptionData == nil {
		return false
	}
	return slices.Contains(ue.AccessAndMobilitySubscriptionData.RatRestrictions, ue.RatType)
}

// ntnLocationNotAllowed acts only on a location the RAN derived (TS 23.501 clause 5.4.11.4).
func ntnLocationNotAllowed(ue *context.AmfUe, anType models.AccessType) bool {
	ranUe := ue.GetRanUe(anType)
	if ranUe == nil || ranUe.Ran == nil || !isNRSatellite(ranUe.Ran.UeRatType(ranUe.Tai)) {
		return false
	}
	return context.GetSelf().PlmnNotAllowedAtUeLocation(ranUe.NTNUeLocationTai())
}

func isNRSatellite(ratType models.RatType) bool {
	switch ratType {
	case models.RatType_NR_LEO, models.RatType_NR_MEO, models.RatType_NR_GEO, models.RatType_NR_OTHER_SAT:
		return true
	default:
		return false
	}
}

func rejectNTNLocation(ue *context.AmfUe, anType models.AccessType) error {
	if !ntnLocationNotAllowed(ue, anType) {
		return nil
	}
	gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_PLMNNotAllowed_UELocation, "")
	return fmt.Errorf("PLMN is not allowed to operate at the UE location")
}

func rejectRestrictedRat(ue *context.AmfUe, anType models.AccessType) error {
	if !ratRestricted(ue) {
		return nil
	}
	gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_5GSSvcNotAllowed, "")
	return fmt.Errorf("RAT type %s is restricted for this subscriber", ue.RatType)
}

func HandleInitialRegistration(ue *context.AmfUe, anType models.AccessType) error {
	ue.GmmLog.Infoln("Handle InitialRegistration")

	amfSelf := context.GetSelf()

	// update Kgnb/Kn3iwf
	ue.UpdateSecurityContext(anType)

	// Registration with AMF re-allocation (TS 23.502 4.2.2.2.3)
	if len(ue.SubscribedNssai) == 0 {
		getSubscribedNssai(ue)
	}
	if err := handleRequestedNssai(ue, anType); err != nil {
		return err
	}
	if len(ue.AllowedNssai[anType]) == 0 {
		gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_NoNwSlicesAvailable, "")
		return fmt.Errorf("no allowed NSSAI for UE")
	}

	if ue.RegistrationRequest.Capability5GMM != nil {
		ue.Capability5GMM = *ue.RegistrationRequest.Capability5GMM
	} else {
		gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_ProtError, "")
		return fmt.Errorf("Capability5GMM is nil")
	}

	storeLastVisitedRegisteredTAI(ue, ue.RegistrationRequest.LastVisitedRegisteredTAI)

	if ue.RegistrationRequest.MICOInd != nil {
		ue.GmmLog.Warnf("Receive MICO Indication[RAAI: %t], Not Supported",
			ue.RegistrationRequest.MICOInd.RAAI)
	}

	// TODO: Negotiate DRX value if need (TS 23.501 5.4.5)
	negotiateDRXParameters(ue, ue.RegistrationRequest.ReqDRXParams)

	// TODO (step 10 optional): send Namf_Communication_RegistrationCompleteNotify to old AMF if need
	if ue.ServingAmfChanged {
		// If the AMF has changed the new AMF notifies the old AMF that the registration of the UE in the new AMF is completed
		req := models.Amf_Comm_UeRegStatusUpdateReqData{
			TransferStatus: models.Amf_Comm_UeContextTransferStatus_TRANSFERRED,
		}
		// TODO: based on locol policy, decide if need to change serving PCF for UE
		regStatusTransferComplete, problemDetails, err := consumer.GetConsumer().RegistrationStatusUpdate(ue, req)
		if problemDetails != nil {
			ue.GmmLog.Errorf("Registration Status Update Failed Problem[%+v]", problemDetails)
		} else if err != nil {
			ue.GmmLog.Errorf("Registration Status Update Error[%+v]", err)
		} else if regStatusTransferComplete {
			ue.GmmLog.Infof("Registration Status Transfer complete")
		}
	}

	if len(ue.Pei) == 0 {
		gmm_message.SendIdentityRequest(ue.GetRanUe(anType), anType, ie.IdType_5GS_IMEI)
		return nil
	}

	// TODO (step 12 optional): the new AMF initiates ME identity check by invoking the
	// N5g-eir_EquipmentIdentityCheck_Get service operation

	if ue.ServingAmfChanged || ue.State[models.AccessType_NON_3_GPP_ACCESS].Is(context.Registered) ||
		!ue.ContextValid {
		if err := communicateWithUDM(ue, anType); err != nil {
			ue.GmmLog.Errorf("communicateWithUDM error: %v", err)
			gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_PLMNNotAllowed, "")
			return errors.Wrap(err, "communicateWithUDM failed")
		}
	}

	if err := rejectRestrictedRat(ue, anType); err != nil {
		return err
	}
	if err := rejectNTNLocation(ue, anType); err != nil {
		return err
	}

	terminateReplacedAMPolicyAssociation(ue, anType)

	param := Nnrf_NFDiscovery.SearchNFInstancesRequest{
		Supi: &ue.Supi,
	}
	if amfSelf.Locality != "" {
		param.PreferredLocality = &amfSelf.Locality
	}

	// TODO: (step 15) Should use PCF ID to select PCF
	// Retrieve PCF ID from old AMF
	// if ue.PcfId != "" {

	// }
	for {
		resp, err := consumer.GetConsumer().SendSearchNFInstances(
			amfSelf.NrfUri, models.Nrf_NFMgmt_NFType_PCF, models.Nrf_NFMgmt_NFType_AMF, &param)
		if err != nil {
			ue.GmmLog.Error("AMF can not select an PCF by NRF")
		} else {
			pcf, pcfUri := util.SelectNFService(resp.NfInstances, models.Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL)
			if pcf != nil {
				ue.PcfId = pcf.NfInstanceId
			}
			if ue.PcfUri = pcfUri; ue.PcfUri == "" {
				ue.GmmLog.Error("AMF can not select an PCF by NRF")
			} else {
				break
			}
		}
		time.Sleep(500 * time.Millisecond) // sleep a while when search NF Instance fail
	}

	problemDetails, err := consumer.GetConsumer().AMPolicyControlCreate(ue, anType)
	if problemDetails != nil {
		ue.GmmLog.Errorf("AM Policy Control Create Failed Problem[%+v]", problemDetails)
	} else if err != nil {
		ue.GmmLog.Errorf("AM Policy Control Create Error[%+v]", err)
	}

	// Service Area Restriction are applicable only to 3GPP access
	if anType == models.AccessType_3_GPP_ACCESS {
		if ue.AmPolicyAssociation != nil && ue.AmPolicyAssociation.ServAreaRes != nil {
			servAreaRes := ue.AmPolicyAssociation.ServAreaRes
			if servAreaRes.RestrictionType == models.RestrictionType_ALLOWED_AREAS {
				numOfallowedTAs := 0
				for _, area := range servAreaRes.Areas {
					numOfallowedTAs += len(area.Tacs)
				}
				// if numOfallowedTAs < int(servAreaRes.MaxNumOfTAs) {
				// 	TODO: based on AMF Policy, assign additional allowed area for UE,
				// 	and the upper limit is servAreaRes.MaxNumOfTAs (TS 29.507 4.2.2.3)
				// }
			}
		}
	}

	// TODO (step 18 optional):
	// If the AMF has changed and the old AMF has indicated an existing NGAP UE association towards a N3IWF, the new AMF
	// creates an NGAP UE association towards the N3IWF to which the UE is connectedsend N2 AMF mobility request to N3IWF
	// if anType == models.AccessType_NON_3_GPP_ACCESS && ue.ServingAmfChanged {
	// 	TODO: send N2 AMF Mobility Request
	// }

	amfSelf.AllocateRegistrationArea(ue, anType)
	ue.GmmLog.Debugf("Use original GUTI[%s]", ue.GetGuti())

	assignLadnInfo(ue, anType)

	amfSelf.AddAmfUeToUePool(ue, ue.Supi)
	ue.T3502Value = amfSelf.T3502Value
	if anType == models.AccessType_3_GPP_ACCESS {
		ue.T3512Value = amfSelf.T3512Value
	} else {
		ue.Non3gppDeregTimerValue = amfSelf.Non3gppDeregTimerValue
	}

	gmm_message.SendRegistrationAccept(ue, anType, nil, nil, nil, nil, nil)
	return nil
}

func HandleMobilityAndPeriodicRegistrationUpdating(ue *context.AmfUe, anType models.AccessType) error {
	ue.GmmLog.Infoln("Handle MobilityAndPeriodicRegistrationUpdating")

	amfSelf := context.GetSelf()

	if ue.RegistrationRequest.UpdateType5GS != nil {
		if ue.RegistrationRequest.UpdateType5GS.NG_RAN_RCU {
			ue.UeRadioCapability = ""
			ue.UeRadioCapabilityForPaging = nil
		}
	}

	// Registration with AMF re-allocation (TS 23.502 4.2.2.2.3)
	if len(ue.SubscribedNssai) == 0 {
		getSubscribedNssai(ue)
	}
	if err := handleRequestedNssai(ue, anType); err != nil {
		return err
	}
	if ue.RegistrationRequest.Capability5GMM != nil {
		ue.Capability5GMM = *ue.RegistrationRequest.Capability5GMM
	} else if ue.RegistrationType5GS != ie.RegType_PeriodicRegUpdating {
		gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_ProtError, "")
		return fmt.Errorf("Capability5GMM is nil")
	}

	storeLastVisitedRegisteredTAI(ue, ue.RegistrationRequest.LastVisitedRegisteredTAI)

	if ue.RegistrationRequest.MICOInd != nil {
		ue.GmmLog.Warnf("Receive MICO Indication[RAAI: %t], Not Supported",
			ue.RegistrationRequest.MICOInd.RAAI)
	}

	// TODO: Negotiate DRX value if need (TS 23.501 5.4.5)
	negotiateDRXParameters(ue, ue.RegistrationRequest.ReqDRXParams)

	// TODO (step 10 optional): send Namf_Communication_RegistrationCompleteNotify to old AMF if need
	// if ue.ServingAmfChanged {
	// 	If the AMF has changed the new AMF notifies the old AMF that the registration of the UE in the new AMF is completed
	// }

	if len(ue.Pei) == 0 {
		gmm_message.SendIdentityRequest(ue.GetRanUe(anType), anType, ie.IdType_5GS_IMEI)
		return nil
	}

	// TODO (step 12 optional): the new AMF initiates ME identity check by invoking the
	// N5g-eir_EquipmentIdentityCheck_Get service operation

	if ue.ServingAmfChanged || ue.State[models.AccessType_NON_3_GPP_ACCESS].Is(context.Registered) ||
		!ue.ContextValid {
		if err := communicateWithUDM(ue, anType); err != nil {
			ue.GmmLog.Errorf("communicateWithUDM error: %v", err)
			gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_PLMNNotAllowed, "")
			return errors.Wrap(err, "communicateWithUDM failed")
		}
	}

	if err := rejectRestrictedRat(ue, anType); err != nil {
		return err
	}
	if err := rejectNTNLocation(ue, anType); err != nil {
		return err
	}

	var reactivationResult *[psiArraySize]bool
	var errPduSessionId, errCause []uint8
	cxtList := ngapType.PDUSessionResourceSetupListCxtReq{}

	if ue.RegistrationRequest.UplinkDataStatus != nil {
		uplinkDataPsi := ue.RegistrationRequest.UplinkDataStatus.PSI
		reactivationResult = new([psiArraySize]bool)
		allowReEstablishPduSession := true

		// determines that the UE is in non-allowed area or is not in allowed area
		if ue.AmPolicyAssociation != nil && ue.AmPolicyAssociation.ServAreaRes != nil {
			switch ue.AmPolicyAssociation.ServAreaRes.RestrictionType {
			case models.RestrictionType_ALLOWED_AREAS:
				allowReEstablishPduSession = context.TacInAreas(ue.Tai.Tac, ue.AmPolicyAssociation.ServAreaRes.Areas)
			case models.RestrictionType_NOT_ALLOWED_AREAS:
				allowReEstablishPduSession = !context.TacInAreas(ue.Tai.Tac, ue.AmPolicyAssociation.ServAreaRes.Areas)
			}
		}

		if !allowReEstablishPduSession {
			for pduSessionId, hasUplinkData := range uplinkDataPsi {
				if hasUplinkData {
					errPduSessionId = append(errPduSessionId, uint8(pduSessionId))
					errCause = append(errCause, ie.Cause5GMM_RestrictedSvcArea)
				}
			}
		} else {
			// There is no serviceType in MobilityAndPeriodicRegistrationUpdating
			errPduSessionId, errCause = reactivatePendingULDataPDUSession(ue, anType, 0, &uplinkDataPsi, 0, &cxtList,
				reactivationResult, errPduSessionId, errCause)
		}
	}
	var pduSessionStatus *[psiArraySize]bool
	if ue.RegistrationRequest.PDUSessStatus != nil {
		pduSessionStatus = new([psiArraySize]bool)
		pduSessionPsi := ue.RegistrationRequest.PDUSessStatus.PSI
		releaseInactivePDUSession(ue, anType, &pduSessionPsi, pduSessionStatus)
	}
	// AllowedPDUSessionStatus indicate to the network PDU sessions associated with non-3GPP access that
	// are allowed to be re-established over 3GPP access
	if ue.RegistrationRequest.AllowedPDUSessStatus != nil &&
		anType == models.AccessType_3_GPP_ACCESS && ue.N1N2Message != nil {
		allowedPsi := ue.RegistrationRequest.AllowedPDUSessStatus.PSI
		requestData := ue.N1N2Message.Request.JsonData
		n1Msg := relatedContentBytes(ue.N1N2Message.Request.BinaryDataN1Message)
		n2Info := relatedContentBytes(ue.N1N2Message.Request.BinaryDataN2Information)

		if n2Info == nil {
			// SMF has indicated pending downlink signaling only,
			// forward the received 5GSM message via 3GPP access to the UE
			// after the REGISTRATION ACCEPT message is sent
			gmm_message.SendRegistrationAccept(ue, anType, pduSessionStatus,
				reactivationResult, errPduSessionId, errCause, &cxtList)

			switch requestData.N1MessageContainer.N1MessageClass {
			case models.Amf_Comm_N1MessageClass_SM:
				gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_N1SMInfo,
					n1Msg, requestData.PduSessionId, 0, nil, 0)
			case models.Amf_Comm_N1MessageClass_LPP:
				gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_LPP,
					n1Msg, 0, 0, nil, 0)
			case models.Amf_Comm_N1MessageClass_SMS:
				gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_SMS,
					n1Msg, 0, 0, nil, 0)
			case models.Amf_Comm_N1MessageClass_UPDP:
				gmm_message.SendDLNASTransport(ue.GetRanUe(anType), ie.PayloadCntrType_UEPolicy,
					n1Msg, 0, 0, nil, 0)
			}
			ue.N1N2Message = nil
			return nil
		}

		// SMF has indicated pending downlink data
		// notify the SMF that reactivation of the user-plane resources for the corresponding PDU session(s)
		// associated with non-3GPP access
		smContext, exist := ue.SmContextFindByPDUSessionID(requestData.PduSessionId)
		if !exist {
			ue.N1N2Message = nil
			return fmt.Errorf("SmContext[PDU Session ID:%d] not found", requestData.PduSessionId)
		}

		errPduSessionId, errCause = reestablishAllowedPDUSessionOver3GPP(ue, anType, smContext, &allowedPsi, &cxtList,
			reactivationResult, errPduSessionId, errCause)
	}

	if ue.LocationChanged && ue.RequestTriggerLocationChange {
		updateReq := models.Pcf_AMPolCtrl_PolicyAssociationUpdateRequest{}
		updateReq.Triggers = append(updateReq.Triggers, models.Pcf_AMPolCtrl_RequestTrigger_LOC_CH)
		updateReq.UserLoc = &ue.Location
		problemDetails, err := consumer.GetConsumer().AMPolicyControlUpdate(ue, updateReq)
		if problemDetails != nil {
			ue.GmmLog.Errorf("AM Policy Control Update Failed Problem[%+v]", problemDetails)
		} else if err != nil {
			ue.GmmLog.Errorf("AM Policy Control Update Error[%v]", err)
		}
		ue.LocationChanged = false
	}

	// TODO (step 18 optional):
	// If the AMF has changed and the old AMF has indicated an existing NGAP UE association towards a N3IWF, the new AMF
	// creates an NGAP UE association towards the N3IWF to which the UE is connectedsend N2 AMF mobility request to N3IWF
	// if anType == models.AccessType_NON_3_GPP_ACCESS && ue.ServingAmfChanged {
	// 	TODO: send N2 AMF Mobility Request
	// }

	amfSelf.AllocateRegistrationArea(ue, anType)
	assignLadnInfo(ue, anType)

	// TODO: GUTI reassignment if need (based on operator poilcy)
	// TODO: T3512/Non3GPP de-registration timer reassignment if need (based on operator policy)

	gmm_message.SendRegistrationAccept(ue, anType, pduSessionStatus, reactivationResult,
		errPduSessionId, errCause, &cxtList)
	return nil
}

// TS 23.502 4.2.2.2.2 step 1
// If available, the last visited TAI shall be included in order to help the AMF produce Registration Area for the UE
func storeLastVisitedRegisteredTAI(ue *context.AmfUe, lastVisitedRegisteredTAI *ie.TrackingAreaId5GS) {
	if lastVisitedRegisteredTAI != nil {
		tai := models.Tai{
			PlmnId: &models.PlmnId{
				Mcc: lastVisitedRegisteredTAI.MCC,
				Mnc: lastVisitedRegisteredTAI.MNC,
			},
			Tac: lastVisitedRegisteredTAI.TAC,
		}

		ue.LastVisitedRegisteredTai = tai
		ue.GmmLog.Debugf("Ue Last Visited Registered Tai; %v", ue.LastVisitedRegisteredTai)
	}
}

func negotiateDRXParameters(ue *context.AmfUe, requestedDRXParameters *ie.DRXParams5GS) {
	if requestedDRXParameters != nil {
		switch requestedDRXParameters.Value {
		case ie.DRXCycleParameterT32:
			ue.GmmLog.Tracef("Requested DRX: T = 32")
			ue.UESpecificDRX = uint8(ie.DRXCycleParameterT32)
		case ie.DRXCycleParameterT64:
			ue.GmmLog.Tracef("Requested DRX: T = 64")
			ue.UESpecificDRX = uint8(ie.DRXCycleParameterT64)
		case ie.DRXCycleParameterT128:
			ue.GmmLog.Tracef("Requested DRX: T = 128")
			ue.UESpecificDRX = uint8(ie.DRXCycleParameterT128)
		case ie.DRXCycleParameterT256:
			ue.GmmLog.Tracef("Requested DRX: T = 256")
			ue.UESpecificDRX = uint8(ie.DRXCycleParameterT256)
		case ie.DRXValueNotSpecified:
			fallthrough
		default:
			ue.UESpecificDRX = uint8(ie.DRXValueNotSpecified)
			ue.GmmLog.Tracef("Requested DRX: Value not specified")
		}
	}
}

func communicateWithUDM(ue *context.AmfUe, accessType models.AccessType) error {
	ue.GmmLog.Debugln("communicateWithUDM")
	amfSelf := context.GetSelf()

	// UDM selection described in TS 23.501 6.3.8
	// TODO: consider udm group id, Routing ID part of SUCI, GPSI or External Group ID (e.g., by the NEF)
	param := Nnrf_NFDiscovery.SearchNFInstancesRequest{
		Supi: &ue.Supi,
	}
	resp, err := consumer.GetConsumer().SendSearchNFInstances(
		amfSelf.NrfUri, models.Nrf_NFMgmt_NFType_UDM, models.Nrf_NFMgmt_NFType_AMF, &param)
	if err != nil {
		return errors.Errorf("AMF can not select an UDM by NRF: SendSearchNFInstances failed")
	}

	// TS 23.502 4.2.2.2.2 steps 13-14: UECM registration and SDM go to the same
	// selected UDM, so it must provide both services.
	udm, uris := util.SelectNFServices(resp.NfInstances,
		models.Nrf_NFMgmt_ServiceName_NUDM_UECM, models.Nrf_NFMgmt_ServiceName_NUDM_SDM)
	if udm == nil {
		return errors.Errorf("AMF can not select an UDM by NRF: no UDM provides both UECM and SDM")
	}
	ue.UdmId = udm.NfInstanceId
	ue.NudmUECMUri, ue.NudmSDMUri = uris[0], uris[1]

	problemDetails, err := consumer.GetConsumer().UeCmRegistration(ue, accessType, true)
	if problemDetails != nil {
		return errors.Errorf("%s", problemDetails.Cause)
	} else if err != nil {
		return errors.Wrap(err, "UECM_Registration Error")
	}

	// TS 23.502 4.2.2.2.1 14a-c.
	// "After a successful response is received, the AMF subscribes to be notified
	// 		using Nudm_SDM_Subscribe when the data requested is modified"
	problemDetails, err = consumer.GetConsumer().SDMGetAmData(ue)
	if problemDetails != nil {
		return errors.Errorf("%s", problemDetails.Cause)
	} else if err != nil {
		return errors.Wrap(err, "SDM_Get AmData Error")
	}

	problemDetails, err = consumer.GetConsumer().SDMGetSmfSelectData(ue)
	if problemDetails != nil {
		return errors.Errorf("%s", problemDetails.Cause)
	} else if err != nil {
		return errors.Wrap(err, "SDM_Get SmfSelectData Error")
	}

	problemDetails, err = consumer.GetConsumer().SDMGetUeContextInSmfData(ue)
	if problemDetails != nil {
		return errors.Errorf("%s", problemDetails.Cause)
	} else if err != nil {
		return errors.Wrap(err, "SDM_Get UeContextInSmfData Error")
	}

	problemDetails, err = consumer.GetConsumer().SDMSubscribe(ue)
	if problemDetails != nil {
		return errors.Errorf("%s", problemDetails.Cause)
	} else if err != nil {
		return errors.Wrap(err, "SDM Subscribe Error")
	}
	ue.ContextValid = true
	return nil
}

func getSubscribedNssai(ue *context.AmfUe) {
	amfSelf := context.GetSelf()
	if ue.NudmSDMUri == "" {
		param := Nnrf_NFDiscovery.SearchNFInstancesRequest{
			Supi: &ue.Supi,
		}
		for {
			err := consumer.GetConsumer().SearchUdmSdmInstance(
				ue, amfSelf.NrfUri, models.Nrf_NFMgmt_NFType_UDM, models.Nrf_NFMgmt_NFType_AMF, &param)
			if err != nil {
				ue.GmmLog.Errorf("AMF can not select an Nudm_SDM Instance by NRF[Error: %+v]", err)
				time.Sleep(2 * time.Second)
			} else {
				break
			}
		}
	}
	problemDetails, err := consumer.GetConsumer().SDMGetSliceSelectionSubscriptionData(ue)
	if problemDetails != nil {
		ue.GmmLog.Errorf("SDM_Get Slice Selection Subscription Data Failed Problem[%+v]", problemDetails)
	} else if err != nil {
		ue.GmmLog.Errorf("SDM_Get Slice Selection Subscription Data Error[%+v]", err)
	}
}

// TS 23.502 4.2.2.2.3 Registration with AMF Re-allocation
func handleRequestedNssai(ue *context.AmfUe, anType models.AccessType) error {
	amfSelf := context.GetSelf()
	var err error

	// The rejected S-NSSAIs sent in the REGISTRATION ACCEPT are those of this
	// registration, not of an earlier one.
	ue.NetworkSliceInfo = nil

	if ue.RegistrationRequest.ReqNSSAI != nil {
		logger.GmmLog.Infof("RequestedNssai: %+v", ue.RegistrationRequest.ReqNSSAI)
		requestedNssai := make([]models.Nssf_NSSel_MappingOfSnssai, 0, len(ue.RegistrationRequest.ReqNSSAI.SNSSAIs))
		for _, requested := range ue.RegistrationRequest.ReqNSSAI.SNSSAIs {
			mapping := models.Nssf_NSSel_MappingOfSnssai{
				ServingSnssai: &models.Snssai{Sst: int32(requested.SST), Sd: requested.SD},
			}
			if requested.MappedHPLMNSST != 0 {
				mapping.HomeSnssai = &models.Snssai{
					Sst: int32(requested.MappedHPLMNSST),
					Sd:  requested.MappedHPLMNSD,
				}
			}
			requestedNssai = append(requestedNssai, mapping)
		}

		needSliceSelection := false
		for _, requestedSnssai := range requestedNssai {
			if requestedSnssai.ServingSnssai == nil {
				ue.GmmLog.Warn("RequestedNssai has nil ServingSnssai")
				needSliceSelection = true
				continue
			}
			ue.GmmLog.Infof("RequestedNssai - ServingSnssai: %+v, HomeSnssai: %+v",
				requestedSnssai.ServingSnssai, requestedSnssai.HomeSnssai)
			isSupported := ue.CheckSliceAvailabilityInCurrentRan(*requestedSnssai.ServingSnssai, anType)
			if !isSupported {
				logger.GmmLog.Warnf("RequestedNssai[%+v] is not supported in RA", requestedSnssai.ServingSnssai)
				needSliceSelection = true
				continue
			}
			if ue.InSubscribedNssai(*requestedSnssai.ServingSnssai) {
				allowedSnssai := models.Nssf_NSSel_AllowedSnssai{
					AllowedSnssai: &models.Snssai{
						Sst: requestedSnssai.ServingSnssai.Sst,
						Sd:  requestedSnssai.ServingSnssai.Sd,
					},
					MappedHomeSnssai: requestedSnssai.HomeSnssai,
				}
				if !ue.InAllowedNssai(*allowedSnssai.AllowedSnssai, anType) {
					ue.AllowedNssai[anType] = append(ue.AllowedNssai[anType], allowedSnssai)
				}
			} else {
				needSliceSelection = true
				break
			}

			reqSnssai := models.Snssai{
				Sst: requestedSnssai.ServingSnssai.Sst,
				Sd:  requestedSnssai.ServingSnssai.Sd,
			}

			if !amfSelf.InPlmnSupportList(reqSnssai) {
				needSliceSelection = true
				logger.GmmLog.Warnf("RequestedNssai[%+v] is not supported by AMF", reqSnssai)
				break
			}
		}

		if needSliceSelection {
			if ue.NssfUri == "" {
				if errSearchNssf := consumer.GetConsumer().SelectNssfWithTimeout(ue, amfSelf.NrfUri); errSearchNssf != nil {
					ue.GmmLog.Errorf("Select NSSF failed: %+v", errSearchNssf)
					return handleRequestedNssaiWithoutNssf(ue, anType, requestedNssai)
				}
			}

			// Step 4
			problemDetails, errNssfGetReg := consumer.GetConsumer().NSSelectionGetForRegistration(ue, requestedNssai)
			if problemDetails != nil {
				ue.GmmLog.Errorf("NSSelection Get Failed Problem[%+v]", problemDetails)
				return handleRequestedNssaiWithoutNssf(ue, anType, requestedNssai)
			} else if errNssfGetReg != nil {
				ue.GmmLog.Errorf("NSSelection Get Error[%+v]", errNssfGetReg)
				return handleRequestedNssaiWithoutNssf(ue, anType, requestedNssai)
			}

			// Step 5: Initial AMF send Namf_Communication_RegistrationCompleteNotify to old AMF
			req := models.Amf_Comm_UeRegStatusUpdateReqData{
				TransferStatus: models.Amf_Comm_UeContextTransferStatus_NOT_TRANSFERRED,
			}
			_, problemDetails, err = consumer.GetConsumer().RegistrationStatusUpdate(ue, req)
			if problemDetails != nil {
				ue.GmmLog.Errorf("Registration Status Update Failed Problem[%+v]", problemDetails)
			} else if err != nil {
				ue.GmmLog.Errorf("Registration Status Update Error[%+v]", err)
			}

			// Step 6
			searchTargetAmfQueryParam := Nnrf_NFDiscovery.SearchNFInstancesRequest{}
			if ue.NetworkSliceInfo != nil {
				networkSliceInfo := ue.NetworkSliceInfo
				if networkSliceInfo.TargetAmfSet != "" {
					// TS 29.531
					// TargetAmfSet format: ^[0-9]{3}-[0-9]{2-3}-[A-Fa-f0-9]{2}-[0-3][A-Fa-f0-9]{2}$
					// mcc-mnc-amfRegionId(8 bit)-AmfSetId(10 bit)
					targetAmfSetToken := strings.Split(networkSliceInfo.TargetAmfSet, "-")
					guami := amfSelf.ServedGuamiList[0]
					targetAmfPlmnId := models.PlmnId{
						Mcc: targetAmfSetToken[0],
						Mnc: targetAmfSetToken[1],
					}

					if !reflect.DeepEqual(util.PlmnIdNidToModelsPlmnId(*guami.PlmnId), targetAmfPlmnId) {
						searchTargetAmfQueryParam.TargetPlmnList = []models.PlmnId{targetAmfPlmnId}
						searchTargetAmfQueryParam.RequesterPlmnList = []models.PlmnId{util.PlmnIdNidToModelsPlmnId(*guami.PlmnId)}
					}

					searchTargetAmfQueryParam.AmfRegionId = &targetAmfSetToken[2]
					searchTargetAmfQueryParam.AmfSetId = &targetAmfSetToken[3]
				} else if len(networkSliceInfo.CandidateAmfList) > 0 {
					// TODO: select candidate Amf based on local poilcy
					searchTargetAmfQueryParam.TargetNfInstanceId = &networkSliceInfo.CandidateAmfList[0]
				}
			}

			sendReroute := true
			err = consumer.GetConsumer().SearchAmfCommunicationInstance(ue, amfSelf.NrfUri,
				models.Nrf_NFMgmt_NFType_AMF, models.Nrf_NFMgmt_NFType_AMF, &searchTargetAmfQueryParam)
			if err == nil {
				// Condition (A) Step 7: initial AMF find Target AMF via NRF ->
				// Send Namf_Communication_N1MessageNotify to Target AMF
				ueContext := consumer.GetConsumer().BuildUeContextModel(ue)
				anN2ApId := int32(ue.GetRanUe(anType).RanUeNgapId)
				registerContext := models.Amf_Comm_RegistrationContextContainer{
					UeContext:        &ueContext,
					AnType:           anType,
					AnN2ApId:         &anN2ApId,
					RanNodeId:        ue.GetRanUe(anType).Ran.RanId,
					InitialAmfName:   amfSelf.Name,
					UserLocation:     &ue.Location,
					RrcEstCause:      ue.GetRanUe(anType).RRCEstablishmentCause,
					UeContextRequest: ue.GetRanUe(anType).UeContextRequest,
					AnN2IPv4Addr:     ue.GetRanUe(anType).Ran.Conn.RemoteAddr().String(),
					AllowedNssai: &models.Nssf_NSSel_AllowedNssai{
						AllowedSnssaiList: ue.AllowedNssai[anType],
						AccessType:        anType,
					},
				}
				if len(ue.NetworkSliceInfo.RejectedNssaiInPlmn) > 0 {
					registerContext.RejectedNssaiInPlmn = ue.NetworkSliceInfo.RejectedNssaiInPlmn
				}
				if len(ue.NetworkSliceInfo.RejectedNssaiInTa) > 0 {
					registerContext.RejectedNssaiInTa = ue.NetworkSliceInfo.RejectedNssaiInTa
				}

				var n1Message bytes.Buffer
				encodedRegistrationRequest, encodeErr := ue.RegistrationRequest.MarshalBinary()
				err = encodeErr
				if err != nil {
					logger.GmmLog.Errorf("re-encoding registration request message is failed: %+v", err)
				} else {
					n1Message.Write(encodedRegistrationRequest)
					err = callback.SendN1MessageNotifyAtAMFReAllocation(ue, n1Message.Bytes(), &registerContext)
					if err != nil {
						logger.GmmLog.Errorf("send N1MessageNotify failed: %+v", err)
					} else {
						sendReroute = false
					}
				}
			}
			if sendReroute {
				// Condition (B) Step 7: initial AMF can not find Target AMF via NRF -> Send Reroute NAS Request to RAN
				allowedNssaiNgap := ngapConvert.AllowedNssaiToNgap(ue.AllowedNssai[anType])
				ngap_message.SendRerouteNasRequest(ue, anType, nil, ue.GetRanUe(anType).InitialUEMessage, &allowedNssaiNgap)
				return err
			}
			return nil
		}
	}

	// if registration request has no requested nssai, or non of snssai in requested nssai is permitted by nssf
	// then use ue subscribed snssai which is marked as default as allowed nssai
	if len(ue.AllowedNssai[anType]) == 0 {
		allowDefaultSubscribedNssai(ue, anType)
	}
	if len(ue.AllowedNssai[anType]) == 0 {
		logger.GmmLog.Warnf("No AllowedNssai %v", anType)
	}
	return nil
}

func allowDefaultSubscribedNssai(ue *context.AmfUe, anType models.AccessType) {
	amfSelf := context.GetSelf()
	for _, snssai := range ue.SubscribedNssai {
		if snssai.SubscribedSnssai == nil {
			logger.GmmLog.Warn("SubscribedNssai has nil SubscribedSnssai")
			continue
		}
		if snssai.DefaultIndication {
			isSupported := ue.CheckSliceAvailabilityInCurrentRan(*snssai.SubscribedSnssai, anType)
			if !isSupported {
				logger.GmmLog.Warnf("SubscribedNssai[%+v] is not supported in RA", snssai.SubscribedSnssai)
				continue
			}
			if amfSelf.InPlmnSupportList(*snssai.SubscribedSnssai) {
				allowedSnssai := models.Nssf_NSSel_AllowedSnssai{
					AllowedSnssai: snssai.SubscribedSnssai,
				}
				ue.AllowedNssai[anType] = append(ue.AllowedNssai[anType], allowedSnssai)
			}
		}
	}
}

// handleRequestedNssaiWithoutNssf determines the Allowed NSSAI and the rejected
// S-NSSAIs from the subscription and the current TA when the NSSF cannot be used
// (TS 23.501 5.15.5.2.1 (A)), instead of rejecting the whole registration.
// Every requested S-NSSAI is evaluated, and the result replaces any Allowed
// NSSAI of an earlier registration:
//   - not in the Subscribed S-NSSAIs: rejected for the PLMN;
//   - not available in the current TA: rejected for the registration area;
//   - not supported by this AMF: neither allowed nor rejected, since another AMF
//     of the PLMN may serve it (TS 23.501 5.15.4.1: the UE may request it again).
//
// When no requested S-NSSAI is allowed, the default Subscribed S-NSSAIs are
// used, and if there are none the registration is rejected with #62 and the
// rejected S-NSSAIs (TS 23.501 5.15.5.2.1, TS 24.501 5.5.1.2.5).
func handleRequestedNssaiWithoutNssf(ue *context.AmfUe, anType models.AccessType,
	requestedNssai []models.Nssf_NSSel_MappingOfSnssai,
) error {
	amfSelf := context.GetSelf()
	sliceInfo := &models.Nssf_NSSel_AuthorizedNetworkSliceInfo{}
	ue.AllowedNssai[anType] = nil
	for _, requested := range requestedNssai {
		if requested.ServingSnssai == nil {
			continue
		}
		snssai := *requested.ServingSnssai
		switch {
		case !ue.InSubscribedNssai(snssai):
			sliceInfo.RejectedNssaiInPlmn = append(sliceInfo.RejectedNssaiInPlmn, snssai)
		case !ue.CheckSliceAvailabilityInCurrentRan(snssai, anType):
			sliceInfo.RejectedNssaiInTa = append(sliceInfo.RejectedNssaiInTa, snssai)
		case !amfSelf.InPlmnSupportList(snssai):
			ue.GmmLog.Warnf("RequestedNssai[%+v] is not supported by AMF", snssai)
		case !ue.InAllowedNssai(snssai, anType):
			ue.AllowedNssai[anType] = append(ue.AllowedNssai[anType], models.Nssf_NSSel_AllowedSnssai{
				AllowedSnssai:    &snssai,
				MappedHomeSnssai: requested.HomeSnssai,
			})
		}
	}
	ue.NetworkSliceInfo = sliceInfo
	if len(ue.AllowedNssai[anType]) == 0 {
		allowDefaultSubscribedNssai(ue, anType)
	}
	if len(ue.AllowedNssai[anType]) == 0 {
		gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_NoNwSlicesAvailable, "")
		return fmt.Errorf("no allowed NSSAI for UE")
	}
	ue.GmmLog.Warnf("NSSF not available; Allowed NSSAI determined by the AMF: %d allowed, %d rejected",
		len(ue.AllowedNssai[anType]), len(sliceInfo.RejectedNssaiInPlmn)+len(sliceInfo.RejectedNssaiInTa))
	return nil
}

func assignLadnInfo(ue *context.AmfUe, accessType models.AccessType) {
	amfSelf := context.GetSelf()

	ue.LadnInfo = nil
	if ue.RegistrationRequest.LADNInd != nil {
		ue.LadnInfo = make([]factory.Ladn, 0)
		// request for LADN information
		if len(ue.RegistrationRequest.LADNInd.DNNs) == 0 {
			if ue.HasWildCardSubscribedDNN() {
				for _, ladn := range amfSelf.LadnPool {
					if ue.TaiListInRegistrationArea(ladn.TaiList, accessType) {
						ue.LadnInfo = append(ue.LadnInfo, ladn)
					}
				}
			} else {
				for _, snssaiInfos := range ue.SmfSelectionData.SubscribedSnssaiInfos {
					for _, dnnInfo := range snssaiInfos.DnnInfos {
						if ladn, ok := amfSelf.LadnPool[dnnInfo.Dnn]; ok { // check if this dnn is a ladn
							if ue.TaiListInRegistrationArea(ladn.TaiList, accessType) {
								ue.LadnInfo = append(ue.LadnInfo, ladn)
							}
						}
					}
				}
			}
		} else {
			for _, requestedLadn := range ue.RegistrationRequest.LADNInd.DNNs {
				if ladn, ok := amfSelf.LadnPool[requestedLadn.Value]; ok {
					if ue.TaiListInRegistrationArea(ladn.TaiList, accessType) {
						ue.LadnInfo = append(ue.LadnInfo, ladn)
					}
				}
			}
		}
	} else if ue.SmfSelectionData != nil {
		for _, snssaiInfos := range ue.SmfSelectionData.SubscribedSnssaiInfos {
			for _, dnnInfo := range snssaiInfos.DnnInfos {
				if dnnInfo.Dnn != "*" {
					if ladn, ok := amfSelf.LadnPool[dnnInfo.Dnn]; ok {
						if ue.TaiListInRegistrationArea(ladn.TaiList, accessType) {
							ue.LadnInfo = append(ue.LadnInfo, ladn)
						}
					}
				}
			}
		}
	}
}

func reactivatePendingULDataPDUSession(ue *context.AmfUe, anType models.AccessType, serviceType uint8,
	uplinkDataPsi *[psiArraySize]bool, dlPduSessionId int32, cxtList *ngapType.PDUSessionResourceSetupListCxtReq,
	reactivationResult *[psiArraySize]bool, errPduSessionId, errCause []uint8,
) ([]uint8, []uint8) {
	ranUe := ue.GetRanUe(anType)
	ue.SmContextList.Range(func(key, value interface{}) bool {
		pduSessionID := key.(int32)
		smContext := value.(*context.SmContext)

		// check pduSession id is valid
		if !validator.IsPduSessionIdInPsiRange(pduSessionID) {
			ue.GmmLog.Errorln("Invalid PDU Session ID:", pduSessionID)
			errPduSessionId = append(errPduSessionId, uint8(pduSessionID))
			errCause = append(errCause, ie.Cause5GMM_SemanticallyIncorrectMsg)
			return true
		}

		// uplink data are pending for the corresponding PDU session identity
		if !uplinkDataPsi[pduSessionID] ||
			(pduSessionID == dlPduSessionId && serviceType == uint8(ie.SvcType_MobileTermSvc)) {
			// Skipping SendUpdateSmContextActivateUpCnxState for the following reason:
			//   In Step 4 of 4.2.3.2 UE Triggered Service Request in TS23.502
			//   > This procedure is triggered by the SMF but the PDU Session(s) identified by the UE
			//   > correlates to other PDU Session ID(s) than the one triggering the procedure
			// However, in the case of Mo-data etc., it cannot be skipped because AMF need to know
			// latest N2SmInformation even if the UE has known the N2Information received at
			// previous N1N2MessageTransfer.
			return true
		}

		if !ue.CheckSliceAvailabilityInCurrentRan(smContext.Snssai(), anType) {
			ue.GmmLog.Warnf("NS-AoS Check Failed: PDU Session[%d] S-NSSAI[%+v] not supported by current RAN",
				pduSessionID, smContext.Snssai())
			// update ConfigurationUpdateCommandFlags
			if ue.ConfigurationUpdateCommandFlags == nil {
				ue.ConfigurationUpdateCommandFlags = &context.ConfigurationUpdateCommandFlags{}
			}
			ue.ConfigurationUpdateCommandFlags.NeedAllowedNSSAI = true
			// TS 24.501 5.6.1.4 return #69
			reactivationResult[pduSessionID] = false
			errPduSessionId = append(errPduSessionId, uint8(pduSessionID))
			errCause = append(errCause, ie.Cause5GMM_InsufRsrcForSpecificSlice)
			return true
		}

		// indicate the SMF to re-establish the user-plane resources for the corresponding PDU session
		// TODO: determine the UE presence in LADN service area and forward the UE presence
		// in LADN service area towards the SMF, if the corresponding PDU session is
		// a PDU session for LADN
		var response *models.UpdateSmContextResponse200
		var errRsp *models.UpdateSmContextResponse400
		var problemDetail *models.ProblemDetails
		var err error
		smContext.ActivateUpCnx(ranUe.Ran, ranUe, func() bool {
			response, errRsp, problemDetail, err = consumer.GetConsumer().SendUpdateSmContextActivateUpCnxState(
				ue, smContext, anType)
			return err == nil && errRsp == nil && problemDetail == nil
		})
		if err != nil {
			reactivationResult[pduSessionID] = true
			ue.GmmLog.Errorf("SendUpdateSmContextActivateUpCnxState[pduSessionID:%d] Error: %+v",
				pduSessionID, err)
		} else if response == nil {
			reactivationResult[pduSessionID] = true
			errPduSessionId = append(errPduSessionId, uint8(pduSessionID))
			cause := ie.Cause5GMM_ProtError
			if errRsp != nil {
				switch errRsp.JsonData.Error.Cause {
				case "OUT_OF_LADN_SERVICE_AREA":
					cause = ie.Cause5GMM_LADNNotAvailable
				case "PRIORITIZED_SERVICES_ONLY":
					cause = ie.Cause5GMM_RestrictedSvcArea
				case "DNN_CONGESTION", "S-NSSAI_CONGESTION":
					cause = ie.Cause5GMM_InsufUserPlaneRsrcForThePDUSess
				}
			}
			errCause = append(errCause, cause)

			if problemDetail != nil {
				ue.GmmLog.Errorf("Update SmContext Failed Problem[%+v]", problemDetail)
			} else if err != nil {
				ue.GmmLog.Errorf("Update SmContext Error[%v]", err.Error())
			}
		} else {
			ue.GmmLog.Infof("Re-active the pending uplink PDU Session[%d] over %q successfully",
				pduSessionID, smContext.AccessType())
			ngap_message.AppendPDUSessionResourceSetupListCxtReq(cxtList, pduSessionID,
				smContext.Snssai(),
				relatedContentBytes(response.BinaryDataN1SmMessage),
				relatedContentBytes(response.BinaryDataN2SmInformation),
			)
		}
		return true
	})
	return errPduSessionId, errCause
}

func releaseInactivePDUSession(ue *context.AmfUe, anType models.AccessType, uePduStatus *[psiArraySize]bool,
	pduStatusResult *[psiArraySize]bool,
) {
	ue.SmContextList.Range(func(key, value interface{}) bool {
		pduSessionID := key.(int32)
		smContext := value.(*context.SmContext)

		// the PDU session status is of the PDU sessions associated with the access type the message is sent over
		if smContext.AccessType() != anType {
			return true
		}

		// check pduSession id is valid
		if !validator.IsPduSessionIdInPsiRange(pduSessionID) {
			ue.GmmLog.Errorln("Invalid PDU Session ID:", pduSessionID)
			return true
		}

		if uePduStatus[pduSessionID] {
			pduStatusResult[pduSessionID] = true
			return true
		}

		// perform a local release of all those PDU session which are in 5GSM state PDU SESSION ACTIVE
		// on the AMF side associated with the access type the REGISTRATION REQUEST message is sent over,
		// but are indicated by the UE as being in 5GSM state PDU SESSION INACTIVE
		cause := models.Smf_PDUSess_Cause_PDU_SESSION_STATUS_MISMATCH
		causeAll := &context.CauseAll{
			Cause: &cause,
		}
		ue.GmmLog.Infof("Release Inactive PDU Session[%d] over  %q", pduSessionID, smContext.AccessType())
		problemDetail, err := consumer.GetConsumer().SendReleaseSmContextRequest(ue, smContext, causeAll, "", nil)
		if problemDetail != nil {
			ue.GmmLog.Errorf("Release SmContext Failed Problem[%+v]", problemDetail)
		} else if err != nil {
			ue.GmmLog.Errorf("Release SmContext Error[%v]", err.Error())
		}
		return true
	})
}

func reestablishAllowedPDUSessionOver3GPP(ue *context.AmfUe, anType models.AccessType, smContext *context.SmContext,
	allowedPsi *[psiArraySize]bool, cxtList *ngapType.PDUSessionResourceSetupListCxtReq,
	reactivationResult *[psiArraySize]bool, errPduSessionId, errCause []uint8,
) ([]uint8, []uint8) {
	requestData := ue.N1N2Message.Request.JsonData

	if ue.N1N2Message == nil || ue.N1N2Message.Request.BinaryDataN2Information == nil {
		// no pending downlink data
		return errPduSessionId, errCause
	}

	if smContext == nil || smContext.AccessType() != models.AccessType_NON_3_GPP_ACCESS {
		return errPduSessionId, errCause
	}

	// SMF has indicated pending downlink data
	// notify the SMF that reactivation of the user-plane resources for the corresponding PDU session(s)
	// associated with non-3GPP access
	if reactivationResult == nil {
		reactivationResult = new([psiArraySize]bool)
	}
	// check pduSession id is valid
	if !validator.IsPduSessionIdInPsiRange(requestData.PduSessionId) {
		ue.GmmLog.Errorln("Invalid PDU Session ID:", requestData.PduSessionId)
		callback.SendN1N2TransferFailureNotification(
			ue,
			models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_REACHABLE_FOR_SESSION,
		)
		errPduSessionId = append(errPduSessionId, uint8(requestData.PduSessionId))
		errCause = append(errCause, ie.Cause5GMM_SemanticallyIncorrectMsg)
	} else if allowedPsi[requestData.PduSessionId] {
		// re-establish the PDU session associated with non-3GPP access over 3GPP access.
		// notify the SMF if the corresponding PDU session ID(s) associated with non-3GPP access
		// are indicated in the Allowed PDU session status IE
		// TODO: error handling
		response, errRes, _, err := consumer.GetConsumer().SendUpdateSmContextChangeAccessType(ue, smContext, true)
		if err != nil {
			reactivationResult[requestData.PduSessionId] = true
			ue.GmmLog.Errorf("SendUpdateSmContextActivateUpCnxState[pduSessionID:%d] Error: %+v",
				requestData.PduSessionId, err)
		} else if response == nil {
			ue.GmmLog.Warnf("failed to re-establish allowed PDU Session[%d] over 3GPP access",
				requestData.PduSessionId)
			reactivationResult[requestData.PduSessionId] = true
			errPduSessionId = append(errPduSessionId, uint8(requestData.PduSessionId))
			cause := ie.Cause5GMM_ProtError
			if errRes != nil {
				switch errRes.JsonData.Error.Cause {
				case "OUT_OF_LADN_SERVICE_AREA":
					cause = ie.Cause5GMM_LADNNotAvailable
				case "PRIORITIZED_SERVICES_ONLY":
					cause = ie.Cause5GMM_RestrictedSvcArea
				case "DNN_CONGESTION", "S-NSSAI_CONGESTION":
					cause = ie.Cause5GMM_InsufUserPlaneRsrcForThePDUSess
				}
			}
			errCause = append(errCause, cause)
		} else {
			ue.GmmLog.Infof("re-establish allowed PDU Session[%d] over 3GPP access successfully",
				requestData.PduSessionId)
			// the AMF and SMF update the associated access type of the corresponding PDU session
			smContext.SetUserLocation(deepcopy.Copy(ue.Location).(models.UserLocation))
			smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
			if response.BinaryDataN2SmInformation != nil &&
				response.JsonData.N2SmInfoType == models.Smf_PDUSess_N2SmInfoType_PDU_RES_SETUP_REQ {
				// discard the received 5GSM message for PDU session(s) associated with non-3GPP access
				ngap_message.AppendPDUSessionResourceSetupListCxtReq(cxtList, requestData.PduSessionId,
					smContext.Snssai(), nil, relatedContentBytes(response.BinaryDataN2SmInformation))
			}
		}
	} else {
		// notify the SMF if the corresponding PDU session ID(s) associated with non-3GPP access
		// are not indicated in the Allowed PDU session status IE
		ue.GmmLog.Warnf("UE was reachable but did not accept to re-activate the PDU Session[%d]",
			requestData.PduSessionId)
		callback.SendN1N2TransferFailureNotification(ue,
			models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_REACHABLE_FOR_SESSION)
	}
	return errPduSessionId, errCause
}

func getPDUSessionStatus(ue *context.AmfUe, anType models.AccessType) *[psiArraySize]bool {
	var pduStatusResult [psiArraySize]bool
	ue.SmContextList.Range(func(key, value interface{}) bool {
		pduSessionID := key.(int32)
		smContext := value.(*context.SmContext)

		if smContext.AccessType() != anType {
			return true
		}
		// check pduSession id is valid
		if !validator.IsPduSessionIdInPsiRange(pduSessionID) {
			ue.GmmLog.Errorln("Invalid PDU Session ID:", pduSessionID)
			return true
		}
		pduStatusResult[pduSessionID] = true
		return true
	})
	return &pduStatusResult
}

func HandleIdentityResponse(ue *context.AmfUe, identityResponse *nas_message.IdRsp) error {
	if ue == nil {
		return fmt.Errorf("AmfUe is nil")
	}

	ue.GmmLog.Info("Handle Identity Response")

	mobileIdentity := identityResponse.MobileId
	if mobileIdentity == nil {
		return errors.New("empty Mobile Identity")
	}
	// TS 24.501 5.4.3.4: an IDENTITY RESPONSE completes the identification
	// procedure. A response without an outstanding IDENTITY REQUEST (e.g. the
	// answer to a retransmitted one) must not restart the ongoing procedure.
	if ue.RequestIdentityType == ie.IdType_5GS_None {
		return errors.New("IDENTITY RESPONSE without an ongoing identification procedure")
	}
	if mobileIdentity.TypeOfId != ue.RequestIdentityType {
		return fmt.Errorf("received identity type doesn't match request type")
	}

	// Validate the response into locals first: nothing is recorded on the UE
	// before T3570 is stopped, so a T3570 expiry cannot start the abort
	// procedure (which removes the UE) in the middle of these writes.
	var (
		suci   string
		plmnId models.PlmnId
		guti   string
		tmsi   int32
		pei    string
	)
	switch mobileIdentity.TypeOfId {
	case ie.IdType_5GS_SUCI:
		if mobileIdentity.MCC == "" || mobileIdentity.MNC == "" {
			return errors.New("empty plmnId")
		}
		suci = mobileIdentity.SUCIStr()
		plmnId = models.PlmnId{Mcc: mobileIdentity.MCC, Mnc: mobileIdentity.MNC}
		ue.GmmLog.Debugf("get SUCI: %s", suci)
	case ie.IdType_5GS_GUTI:
		if ue.MacFailed {
			return fmt.Errorf("NAS message integrity check failed")
		}
		guti = mobileIdentity.GUTIStr()
		ue.GmmLog.Debugf("get GUTI: %s", guti)
	case ie.IdType_5GS_TMSI:
		if ue.MacFailed {
			return fmt.Errorf("NAS message integrity check failed")
		}
		sTmsi := mobileIdentity.FiveGSTMSIStr()
		tmp, err := strconv.ParseUint(mobileIdentity.TMSIStr(), 16, 32)
		if err != nil {
			return err
		}
		tmsi = int32(tmp)
		ue.GmmLog.Debugf("get 5G-S-TMSI: %s", sTmsi)
	case ie.IdType_5GS_IMEI:
		if ue.MacFailed {
			return fmt.Errorf("NAS message integrity check failed")
		}
		pei = mobileIdentity.PEIStr()
		ue.GmmLog.Debugf("get PEI: %s", pei)
	case ie.IdType_5GS_IMEISV:
		if ue.MacFailed {
			return fmt.Errorf("NAS message integrity check failed")
		}
		pei = mobileIdentity.PEIStr()
		ue.GmmLog.Debugf("get PEI: %s", pei)
	}

	// TS 24.501 5.4.3.4: the IDENTITY RESPONSE completes the identification
	// procedure, so stop T3570 only once the response is usable. A response
	// rejected above is ignored (TS 24.501 7.5.1, 7.8): T3570 keeps running and
	// retransmits the IDENTITY REQUEST or aborts the procedure (5.4.3.6 b).
	ue.StopT3570()

	switch mobileIdentity.TypeOfId {
	case ie.IdType_5GS_SUCI:
		ue.SetSuci(suci)
		ue.PlmnId = plmnId
	case ie.IdType_5GS_GUTI:
		ue.SetGuti(guti)
	case ie.IdType_5GS_TMSI:
		ue.SetTmsi(tmsi)
	case ie.IdType_5GS_IMEI, ie.IdType_5GS_IMEISV:
		ue.Pei = pei
	}
	ue.RequestIdentityType = ie.IdType_5GS_None
	return nil
}

// TS 24501 5.6.3.2
func HandleNotificationResponse(ue *context.AmfUe, notificationResponse *nas_message.NotifRsp) error {
	ue.GmmLog.Info("Handle Notification Response")

	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	ue.StopT3565()

	if notificationResponse != nil && notificationResponse.PDUSessStatus != nil {
		psiArray := notificationResponse.PDUSessStatus.PSI
		for psi := 1; psi <= 15; psi++ {
			pduSessionId := int32(psi)
			if smContext, ok := ue.SmContextFindByPDUSessionID(pduSessionId); ok {
				if !psiArray[psi] {
					cause := models.Smf_PDUSess_Cause_PDU_SESSION_STATUS_MISMATCH
					causeAll := &context.CauseAll{
						Cause: &cause,
					}
					problemDetail, err := consumer.GetConsumer().SendReleaseSmContextRequest(ue, smContext, causeAll, "", nil)
					if problemDetail != nil {
						ue.GmmLog.Errorf("Release SmContext Failed Problem[%+v]", problemDetail)
					} else if err != nil {
						ue.GmmLog.Errorf("Release SmContext Error[%v]", err.Error())
					}
				}
			}
		}
	}
	return nil
}

func HandleConfigurationUpdateComplete(ue *context.AmfUe,
	configurationUpdateComplete *nas_message.CfgUpdateComplete,
) error {
	ue.GmmLog.Info("Handle Configuration Update Complete")

	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	// Stop timer T3555 in TS 24.501 Figure 5.4.4.1.1 in handler
	ue.StopT3555()
	// TS 24.501 5.3.3, 5.4.4.4: the old 5G-GUTI is invalid once the configuration update is acknowledged
	context.GetSelf().ReleaseOldGuti(ue)
	// TODO: Send acknowledgment by Nudm_SMD_Info_Service to UDM in handler
	//		import "github.com/free5gc/openapi/Nudm_SubscriberDataManagement" client.Info

	return nil
}

func AuthenticationProcedure(ue *context.AmfUe, accessType models.AccessType) (bool, error) {
	ue.GmmLog.Info("Authentication procedure")

	// Check whether UE has SUCI and SUPI
	if IdentityVerification(ue) {
		ue.GmmLog.Debugln("UE has SUCI / SUPI")
		// An initial registration is authenticated anew, unless another UE context or the old AMF has authenticated it.
		if ue.SecurityContextIsValid() && (ue.RegistrationType5GS != ie.RegType_InitialReg || ue.AuthenticatedElsewhere) {
			ue.GmmLog.Debugln("UE has a valid security context - skip the authentication procedure")
			return true, nil
		}
	} else {
		// Request UE's SUCI by sending identity request
		ue.IdentityRequestSendTimes++
		gmm_message.SendIdentityRequest(ue.GetRanUe(accessType), accessType, ie.IdType_5GS_SUCI)
		return false, nil
	}

	amfSelf := context.GetSelf()

	// TODO: consider ausf group id, Routing ID part of SUCI
	param := Nnrf_NFDiscovery.SearchNFInstancesRequest{}
	resp, err := consumer.GetConsumer().SendSearchNFInstances(
		amfSelf.NrfUri, models.Nrf_NFMgmt_NFType_AUSF, models.Nrf_NFMgmt_NFType_AMF, &param)
	if err != nil {
		ue.GmmLog.Error("AMF can not select an AUSF by NRF")
		gmm_message.SendRegistrationReject(ue.GetRanUe(accessType), ie.Cause5GMM_Congestion, "")
		return false, err
	}

	ausf, ausfUri := util.SelectNFService(resp.NfInstances, models.Nrf_NFMgmt_ServiceName_NAUSF_AUTH)
	if ausf != nil {
		ue.AusfId = ausf.NfInstanceId
	}
	if ausfUri == "" {
		err = fmt.Errorf("AMF can not select an AUSF by NRF")
		ue.GmmLog.Error(err)
		gmm_message.SendRegistrationReject(ue.GetRanUe(accessType), ie.Cause5GMM_Congestion, "")
		return false, err
	}
	ue.AusfUri = ausfUri

	response, problemDetails, err := consumer.GetConsumer().SendUEAuthenticationAuthenticateRequest(ue, nil)
	if problemDetails != nil {
		ue.GmmLog.Warnf("Nausf_UEAU Authenticate Request Failed: %+v", problemDetails)
		ranUe := ue.GetRanUe(accessType)
		switch {
		case problemDetails.Status == http.StatusForbidden && problemDetails.Cause == "SERVING_NETWORK_NOT_AUTHORIZED":
			gmm_message.SendRegistrationReject(ranUe, ie.Cause5GMM_ServingNwNotAutho, "")
		case problemDetails.Status == http.StatusForbidden && (problemDetails.Cause == "AUTHENTICATION_REJECTED" ||
			problemDetails.Cause == "INVALID_HN_PUBLIC_KEY_IDENTIFIER"):
			gmm_message.SendAuthenticationReject(ranUe, "", 0, "")
		case problemDetails.Status == http.StatusNotFound &&
			(problemDetails.Cause == "USER_NOT_FOUND" || problemDetails.Cause == causeContextNotFound):
			gmm_message.SendAuthenticationReject(ranUe, "", 0, "")
		case problemDetails.Status == http.StatusInternalServerError && problemDetails.Cause == "AV_GENERATION_PROBLEM":
			gmm_message.SendAuthenticationReject(ranUe, "", 0, "")
		case problemDetails.Status == http.StatusNotImplemented && problemDetails.Cause == "UNSUPPORTED_PROTECTION_SCHEME":
			gmm_message.SendAuthenticationReject(ranUe, "", 0, "")
		default:
			gmm_message.SendRegistrationReject(ranUe, ie.Cause5GMM_Congestion, "")
		}
		return false, fmt.Errorf("Authentication procedure failed")
	} else if err != nil {
		ue.GmmLog.Errorf("Nausf_UEAU Authenticate Request Error: %+v", err)
		gmm_message.SendRegistrationReject(ue.GetRanUe(accessType), ie.Cause5GMM_Congestion, "")
		err = fmt.Errorf("Authentication procedure failed")
		ue.GmmLog.Error(err)
		return false, err
	}
	ue.AuthenticationCtx = response
	ue.ABBA = []uint8{0x00, 0x00} // set ABBA value as described at TS 33.501 Annex A.7.1
	selectNewNgKsi(ue)

	gmm_message.SendAuthenticationRequest(ue.GetRanUe(accessType))
	return false, nil
}

// selectNewNgKsi gives a new AUTHENTICATION REQUEST an ngKSI other than the one of the initial NAS message
// (TS 24.501 5.4.1.3.2, 5.4.1.2.2.2) and the one of the AMF's security context (TS 24.501 5.4.1.3.4).
func selectNewNgKsi(ue *context.AmfUe) {
	request := ue.RegistrationRequest.Ngksi
	for (request.Tsc == ie.SecCtxTypeNative && int32(request.Ksi) == ue.NgKsi.Ksi) ||
		(ue.StoredNgKsi.Tsc == models.Amf_Comm_ScType_NATIVE && ue.StoredNgKsi.Ksi == ue.NgKsi.Ksi) {
		if ue.NgKsi.Ksi < 6 { // ksi is range from 0 to 6
			ue.NgKsi.Ksi += 1
		} else {
			ue.NgKsi.Ksi = 0
		}
	}
}

// TS 24501 5.6.1
func HandleServiceRequest(ue *context.AmfUe, anType models.AccessType,
	serviceRequest *nas_message.SvcReq,
) error {
	if ue == nil {
		return fmt.Errorf("AmfUe is nil")
	}

	ue.GmmLog.Info("Handle Service Request")
	ranUe := ue.GetRanUe(anType)

	amfSelf := context.GetSelf()
	if ranUe != nil {
		ue.Location = ranUe.Location
		ue.Tai = ranUe.Tai
	}
	if ntnLocationNotAllowed(ue, anType) {
		ue.GmmLog.Warnln("Service Request rejected: PLMN is not allowed to operate at the UE location")
		gmm_message.SendServiceReject(ranUe, nil, ie.Cause5GMM_PLMNNotAllowed_UELocation)
		ngap_message.SendUEContextReleaseCommand(ranUe,
			context.UeContextN2NormalRelease, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
		return nil
	}
	// Check TAI
	if !context.InTaiList(ue.Tai, amfSelf.SupportTaiLists) {
		ue.GmmLog.Warnf("Service Request rejected: UE TAI %v is not in AMF SupportTaiLists", ue.Tai)
		gmm_message.SendServiceReject(ranUe, nil, ie.Cause5GMM_TrackingAreaNotAllowed)
		ngap_message.SendUEContextReleaseCommand(ranUe,
			context.UeContextN2NormalRelease, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
		return nil
	}

	var pduStatusResult *[psiArraySize]bool
	if serviceRequest.PDUSessStatus != nil {
		pduStatusResult = getPDUSessionStatus(ue, anType)
	}

	// Send Authtication / Security Procedure not support
	if !ue.SecurityContextIsValid() {
		ue.GmmLog.Warnf("No Security Context : SUPI[%s]", ue.Supi)
		gmm_message.SendServiceReject(ranUe, pduStatusResult,
			ie.Cause5GMM_UEIdCannotBeDerivedByTheNw)
		ngap_message.SendUEContextReleaseCommand(ranUe,
			context.UeContextN2NormalRelease, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
		return nil
	}

	// TS 24.501 5.6.2.2.1: T3513 is stopped only by a response that passed the
	// integrity check. A SERVICE REQUEST that failed it was answered above with
	// SERVICE REJECT #9 (4.4.4.3) and leaves the paging running. T3565 is kept
	// running in the same way, although 5.6.3.3 stops it on any SERVICE REQUEST.
	ue.StopT3513()
	ue.StopT3565()

	// Set No ongoing
	pagingResponse := false
	if procedure := ue.OnGoing(anType).Procedure; procedure == context.OnGoingProcedurePaging {
		pagingResponse = true
		ue.SetOnGoing(anType, &context.OnGoing{
			Procedure: context.OnGoingProcedureNothing,
		})
	} else if procedure != context.OnGoingProcedureNothing {
		ue.GmmLog.Warnf("UE should not in OnGoing[%s]", procedure)
	}

	// TS 24.501 8.2.6.21: if the UE is sending a REGISTRATION REQUEST message as an initial NAS message,
	// the UE has a valid 5G NAS security context and the UE needs to send non-cleartext IEs
	// TS 24.501 4.4.6: When the UE sends a REGISTRATION REQUEST or SERVICE REQUEST message that includes a NAS message
	// container IE, the UE shall set the security header type of the initial NAS message to "integrity protected"
	if serviceRequest.NASMsgCntr != nil {
		contents := serviceRequest.NASMsgCntr.Contents

		// TS 24.501 4.4.6: When the UE sends a REGISTRATION REQUEST or SERVICE REQUEST message that includes a NAS
		// message container IE, the UE shall set the security header type of the initial NAS message to
		// "integrity protected"; then the AMF shall decipher the value part of the NAS message container IE
		ulCount, dlCount := ue.NASCounts()
		securityContext := &nas_message.SecCtx{
			Side:          nas_message.CoreNetworkSide,
			Bearer:        nas_security.GetBearerType(anType),
			UplinkCount:   &ulCount,
			DownlinkCount: &dlCount,
			CipheringAlg:  ie.AlgCiphering(ue.CipheringAlg),
			IntegrityAlg:  ie.AlgIntegrity(ue.IntegrityAlg),
			KnasEnc:       ue.KnasEnc,
			KnasInt:       ue.KnasInt,
		}
		contents, err := securityContext.NASEncrypt(nas_message.DirectionUplink, contents)

		if err != nil {
			ue.SecurityContextAvailable = false
		} else {
			decoded, decodeErr := nas_message.ParseGMM(contents)
			if decodeErr != nil {
				return decodeErr
			}
			innerServiceRequest, ok := decoded.(*nas_message.SvcReq)
			if !ok {
				return errors.New("The payload of NAS message Container is not service request")
			}
			// TS 24.501 4.4.6: The AMF shall consider the NAS message that is obtained from the NAS message container
			// IE as the initial NAS message that triggered the procedure
			serviceRequest = innerServiceRequest
		}
		// TS 33.501 6.4.6 step 3: if the initial NAS message was protected but did not pass the integrity check
		ue.RetransmissionOfInitialNASMsg = ue.MacFailed
		// The PDU session status IE is not a cleartext IE: it is in the NAS message container (TS 24.501 4.4.6)
		pduStatusResult = nil
		if serviceRequest.PDUSessStatus != nil {
			pduStatusResult = getPDUSessionStatus(ue, anType)
		}
	}

	// TS 24.501 5.5.1.3.8 a): the UE uses the new 5G-GUTI, so the old one is invalid.
	if ue.HasOldGuti() && serviceRequest.TMSI5GS != nil &&
		serviceRequest.TMSI5GS.TMSIStr() == fmt.Sprintf("%08x", uint32(ue.GetTmsi())) {
		amfSelf.ReleaseOldGuti(ue)
	}

	serviceType := uint8(serviceRequest.SvcType.Value)
	var reactivationResult *[psiArraySize]bool
	var errPduSessionId, errCause []uint8
	var dlPduSessionId int32
	cxtList := ngapType.PDUSessionResourceSetupListCxtReq{}

	if serviceType == uint8(ie.SvcType_EmergSvc) ||
		serviceType == uint8(ie.SvcType_EmergSvcFlbk) {
		ue.GmmLog.Warnf("emergency service is not supported")
		gmm_message.SendServiceReject(ranUe, pduStatusResult, ie.Cause5GMM_5GSSvcNotAllowed)
		ngap_message.SendUEContextReleaseCommand(ranUe,
			context.UeContextN2NormalRelease, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
		return nil
	}

	if serviceRequest.PDUSessStatus != nil {
		uePduStatus := serviceRequest.PDUSessStatus.PSI
		pduStatusResult = new([psiArraySize]bool)
		releaseInactivePDUSession(ue, anType, &uePduStatus, pduStatusResult)
	}

	// This spelling is the name exported by the NAS API.
	if serviceType == uint8(ie.SvcType_Signalling) { //nolint:misspell
		err := gmm_message.SendServiceAccept(ue, anType, cxtList, pduStatusResult, nil, nil, nil)
		return err
	}

	var N1N2ReqData *models.Amf_Comm_N1N2MessageTransferReqData
	var n1Msg, n2Info []byte
	if ue.N1N2Message != nil {
		N1N2ReqData = ue.N1N2Message.Request.JsonData
		n1Msg = relatedContentBytes(ue.N1N2Message.Request.BinaryDataN1Message)
		n2Info = relatedContentBytes(ue.N1N2Message.Request.BinaryDataN2Information)
		if n2Info != nil {
			if N1N2ReqData.N2InfoContainer.N2InformationClass == models.Amf_Comm_N2InformationClass_SM {
				dlPduSessionId = N1N2ReqData.N2InfoContainer.SmInfo.PduSessionId
			} else {
				ue.N1N2Message = nil
				return fmt.Errorf("service request triggered by network has not implemented about non SM N2Info")
			}
		}
	}

	if serviceRequest.UplinkDataStatus != nil {
		uplinkDataPsi := serviceRequest.UplinkDataStatus.PSI
		if reactivationResult == nil {
			reactivationResult = new([psiArraySize]bool)
		}
		errPduSessionId, errCause = reactivatePendingULDataPDUSession(ue, anType, serviceType, &uplinkDataPsi,
			dlPduSessionId, &cxtList, reactivationResult, errPduSessionId, errCause)
	}

	switch serviceType {
	case uint8(ie.SvcType_MobileTermSvc): // Trigger by Network
		if ue.N1N2Message != nil {
			// downlink signaling only
			if n2Info == nil {
				err := gmm_message.SendServiceAccept(ue, anType, cxtList, pduStatusResult,
					reactivationResult, errPduSessionId, errCause)
				if err != nil {
					return err
				}
				switch N1N2ReqData.N1MessageContainer.N1MessageClass {
				case models.Amf_Comm_N1MessageClass_SM:
					gmm_message.SendDLNASTransport(ranUe,
						ie.PayloadCntrType_N1SMInfo, n1Msg, N1N2ReqData.PduSessionId, 0, nil, 0)
				case models.Amf_Comm_N1MessageClass_LPP:
					gmm_message.SendDLNASTransport(ranUe,
						ie.PayloadCntrType_LPP, n1Msg, 0, 0, nil, 0)
				case models.Amf_Comm_N1MessageClass_SMS:
					gmm_message.SendDLNASTransport(ranUe,
						ie.PayloadCntrType_SMS, n1Msg, 0, 0, nil, 0)
				case models.Amf_Comm_N1MessageClass_UPDP:
					gmm_message.SendDLNASTransport(ranUe,
						ie.PayloadCntrType_UEPolicy, n1Msg, 0, 0, nil, 0)
				}
				break
			}

			// TODO: Area of validity for the N2 SM information
			smInfo := N1N2ReqData.N2InfoContainer.SmInfo
			smContext, ok := ue.SmContextFindByPDUSessionID(N1N2ReqData.PduSessionId)
			if !ok {
				return fmt.Errorf("service request triggered by network error for pduSession[%d] does not exist",
					N1N2ReqData.PduSessionId)
			}

			if smContext.AccessType() == models.AccessType_NON_3_GPP_ACCESS {
				if serviceRequest.AllowedPDUSessStatus != nil {
					allowPduSessionPsi := serviceRequest.AllowedPDUSessStatus.PSI
					errPduSessionId, errCause = reestablishAllowedPDUSessionOver3GPP(ue, anType, smContext,
						&allowPduSessionPsi, &cxtList, reactivationResult, errPduSessionId, errCause)
				}
			} else if smInfo.N2InfoContent.NgapIeType == models.Amf_Comm_NgapIeType_PDU_RES_SETUP_REQ {
				var nasPdu []byte
				var err error
				if n1Msg != nil {
					pduSessionId := uint8(smInfo.PduSessionId)
					nasPdu, err = gmm_message.BuildDLNASTransport(ue, anType, ie.PayloadCntrType_N1SMInfo,
						n1Msg, pduSessionId, nil, nil, 0)
					if err != nil {
						return err
					}
				}
				ngap_message.AppendPDUSessionResourceSetupListCxtReq(&cxtList, smInfo.PduSessionId, *smInfo.SNssai,
					nasPdu, n2Info)
			}
			err := gmm_message.SendServiceAccept(ue, anType, cxtList, pduStatusResult,
				reactivationResult, errPduSessionId, errCause)
			if err != nil {
				return err
			}
		}

		// downlink signaling (sent after the switch) or nothing pending: the request is accepted (TS 24.501 5.6.1.4)
		if ue.N1N2Message == nil {
			err := gmm_message.SendServiceAccept(ue, anType, cxtList,
				pduStatusResult, reactivationResult, errPduSessionId, errCause)
			if err != nil {
				return err
			}
		}
	case uint8(ie.SvcType_Data):
		if anType == models.AccessType_3_GPP_ACCESS {
			if ue.AmPolicyAssociation != nil && ue.AmPolicyAssociation.ServAreaRes != nil {
				var accept bool
				switch ue.AmPolicyAssociation.ServAreaRes.RestrictionType {
				case models.RestrictionType_ALLOWED_AREAS:
					accept = context.TacInAreas(ue.Tai.Tac, ue.AmPolicyAssociation.ServAreaRes.Areas)
				case models.RestrictionType_NOT_ALLOWED_AREAS:
					accept = !context.TacInAreas(ue.Tai.Tac, ue.AmPolicyAssociation.ServAreaRes.Areas)
				}

				if !accept {
					gmm_message.SendServiceReject(ranUe, nil, ie.Cause5GMM_RestrictedSvcArea)
					return nil
				}
			}
		}
		err := gmm_message.SendServiceAccept(ue, anType, cxtList, pduStatusResult,
			reactivationResult, errPduSessionId, errCause)
		if err != nil {
			return err
		}
	case uint8(ie.SvcType_HighPriorityAccess), uint8(ie.SvcType_ElevatedSignalling):
		// TODO: support HighPriorityAccess
		err := gmm_message.SendServiceAccept(ue, anType, cxtList, pduStatusResult,
			reactivationResult, errPduSessionId, errCause)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("service type[%d] is not supported", serviceType)
	}
	if len(errPduSessionId) != 0 {
		ue.GmmLog.Info(errPduSessionId, errCause)
	}
	// TS 24.501 5.3.3 c), TS 33.501 6.12.3: a service request that answers a paging gets a new
	// 5G-GUTI, in a CONFIGURATION UPDATE COMMAND after the SERVICE ACCEPT. It is assigned now that
	// the request is accepted. An old 5G-GUTI is still valid only if the UE used it in this request
	// (see above), and stays valid.
	if pagingResponse {
		if ue.ConfigurationUpdateCommandFlags == nil {
			ue.ConfigurationUpdateCommandFlags = &context.ConfigurationUpdateCommandFlags{}
		}
		ue.ConfigurationUpdateCommandFlags.NeedGUTI = true
		amfSelf.ReallocateGuti(ue, "")
	}
	// Send Configuration Update Command if needed
	if ue.ConfigurationUpdateCommandFlags != nil {
		ue.GmmLog.Info("Triggering Configuration Update due to Service Request results")
		gmm_message.SendConfigurationUpdateCommand(ue, anType, ue.ConfigurationUpdateCommandFlags)
		ue.ConfigurationUpdateCommandFlags = nil
	}
	ue.N1N2Message = nil
	return nil
}

// TS 24.501 5.4.1
func HandleAuthenticationResponse(ue *context.AmfUe, accessType models.AccessType,
	authenticationResponse *nas_message.AuthRsp,
) error {
	ue.GmmLog.Info("Handle Authentication Response")
	ranUe := ue.GetRanUe(accessType)

	if ue.AuthenticationCtx == nil {
		return fmt.Errorf("ue authentication context is nil")
	}

	switch ue.AuthenticationCtx.AuthType {
	case models.Ausf_UEAU_AuthType_5_G_AKA:
		var av5gAka models.Ausf_UEAU_Av5gAka
		if err := mapstructure.Decode(ue.AuthenticationCtx.Var5gAuthData, &av5gAka); err != nil {
			return fmt.Errorf("Var5gAuthData Convert Type Error")
		}
		if authenticationResponse.AuthRspParam == nil {
			// TS 24.501 8.2.2.2, 7.7.2: RES* is missing, so the message is
			// ignored and T3560 keeps supervising the challenge (5.4.1.3.7 b).
			return fmt.Errorf("AuthenticationResponseParamete is nil")
		}
		// TS 24.501 5.4.1.3.4: stop T3560 and check RES*.
		ue.StopT3560()
		resStar := authenticationResponse.AuthRspParam.Res

		// Calculate HRES* (TS 33.501 Annex A.5)
		p0, err := hex.DecodeString(av5gAka.Rand)
		if err != nil {
			return err
		}
		p1 := resStar
		concat := []byte{}
		concat = append(concat, p0...)
		concat = append(concat, p1...)
		hResStarBytes := sha256.Sum256(concat)
		hResStar := hex.EncodeToString(hResStarBytes[16:])
		hResStarMatches := hResStar == av5gAka.HxresStar
		if !hResStarMatches {
			ue.GmmLog.Errorf("HRES* Validation Failure (received: %s, expected: %s)", hResStar, av5gAka.HxresStar)
		}

		// TS 33.501 6.1.3.2.2: the SEAF sends the RES* to the AUSF even when HRES* and HXRES* differ, and the
		// authentication fails when the SEAF or the AUSF finds the RES* wrong, or the AUSF does not answer.
		response, problemDetails, err := consumer.GetConsumer().SendAuth5gAkaConfirmRequest(
			ue, hex.EncodeToString(resStar))
		if err != nil {
			ue.GmmLog.Errorf("Auth5gAkaConfirm Error[%+v]", err)
		} else if problemDetails != nil {
			ue.GmmLog.Errorf("Auth5gAkaConfirm Error[Problem Detail: %+v]", problemDetails)
		} else if hResStarMatches && response.AuthResult == models.Ausf_UEAU_AuthResult_SUCCESS {
			ue.UnauthenticatedSupi = false
			ue.Kseaf = response.Kseaf
			ue.Supi = response.Supi
			ue.DerivateKamf()
			ue.GmmLog.Debugln("ue.DerivateKamf()", ue.Kamf)
			return GmmFSM.SendEvent(ue.State[accessType], AuthSuccessEvent, fsm.ArgsType{
				ArgAmfUe:      ue,
				ArgAccessType: accessType,
				ArgEAPSuccess: false,
				ArgEAPMessage: "",
			}, logger.GmmLog)
		}

		cause := nasMetrics.AUSF_AUTH_ERR
		if !hResStarMatches {
			cause = nasMetrics.HRES_AUTH_ERR
		}
		return authenticationFailed(ue, accessType, cause)
	case models.Ausf_UEAU_AuthType_EAP_AKA_PRIME:
		ue.StopT3560()
		// EAPMessage IE is optional in the NAS-AuthenticationResponse;
		// reject the UE if it is omitted instead of dereferencing nil.
		if authenticationResponse.EAPMsg == nil {
			ue.GmmLog.Errorln("EAP-AKA' AuthenticationResponse missing mandatory EAPMessage; rejecting")
			gmm_message.SendAuthenticationReject(ranUe, "", 0, nasMetrics.AUSF_AUTH_ERR)
			return GmmFSM.SendEvent(ue.State[accessType], AuthFailEvent, fsm.ArgsType{
				ArgAmfUe:      ue,
				ArgAccessType: accessType,
			}, logger.GmmLog)
		}
		response, pd, err := consumer.GetConsumer().SendEapAuthConfirmRequest(ue, *authenticationResponse.EAPMsg)
		if err != nil || pd != nil {
			ue.GmmLog.Errorf("EapAuthConfirm Error[%v][Problem Detail: %+v]", err, pd)
			return authenticationFailed(ue, accessType, nasMetrics.AUSF_AUTH_ERR)
		}

		switch response.AuthResult {
		case models.Ausf_UEAU_AuthResult_SUCCESS:
			ue.UnauthenticatedSupi = false
			ue.Kseaf = response.KSeaf
			ue.Supi = response.Supi
			ue.DerivateKamf()
			// TODO: select enc/int algorithm based on ue security capability & amf's policy,
			// then generate KnasEnc, KnasInt
			return GmmFSM.SendEvent(ue.State[accessType], AuthSuccessEvent, fsm.ArgsType{
				ArgAmfUe:      ue,
				ArgAccessType: accessType,
				ArgEAPSuccess: true,
				ArgEAPMessage: response.EapPayload,
			}, logger.GmmLog)
		case models.Ausf_UEAU_AuthResult_FAILURE:
			if ue.IdentityTypeUsedForRegistration == ie.IdType_5GS_GUTI && ue.IdentityRequestSendTimes == 0 {
				ue.IdentityRequestSendTimes++
				gmm_message.SendAuthenticationResult(ranUe, false, response.EapPayload)
				gmm_message.SendIdentityRequest(ranUe, accessType, ie.IdType_5GS_SUCI)
				return nil
			} else {
				gmm_message.SendAuthenticationReject(ranUe, response.EapPayload, 0, nasMetrics.AUSF_AUTH_ERR)
				return GmmFSM.SendEvent(ue.State[accessType], AuthFailEvent, fsm.ArgsType{
					ArgAmfUe:      ue,
					ArgAccessType: accessType,
				}, logger.GmmLog)
			}
		case models.Ausf_UEAU_AuthResult_ONGOING:
			ue.AuthenticationCtx.Var5gAuthData = response.EapPayload
			if _, exists := response.Links["eap-session"]; exists {
				ue.AuthenticationCtx.Links = response.Links
			}
			gmm_message.SendAuthenticationRequest(ranUe)
		}
	}

	return nil
}

// authenticationFailed ends an authentication that failed with no EAP message for the UE (TS 33.501 6.1.3.2.2):
// a UE that registered with its 5G-GUTI is asked for its SUCI once, and any other gets AUTHENTICATION REJECT.
func authenticationFailed(ue *context.AmfUe, accessType models.AccessType, cause string) error {
	ranUe := ue.GetRanUe(accessType)
	if ue.IdentityTypeUsedForRegistration == ie.IdType_5GS_GUTI && ue.IdentityRequestSendTimes == 0 {
		ue.IdentityRequestSendTimes++
		gmm_message.SendIdentityRequest(ranUe, accessType, ie.IdType_5GS_SUCI)
		return nil
	}
	gmm_message.SendAuthenticationReject(ranUe, "", 0, cause)
	return GmmFSM.SendEvent(ue.State[accessType], AuthFailEvent, fsm.ArgsType{
		ArgAmfUe:      ue,
		ArgAccessType: accessType,
	}, logger.GmmLog)
}

func HandleAuthenticationError(ue *context.AmfUe, anType models.AccessType) error {
	ue.GmmLog.Info("Handle Authentication Error")
	// AuthenticationProcedure has already sent the REGISTRATION REJECT for the error.
	return nil
}

func HandleAuthenticationFailure(ue *context.AmfUe, anType models.AccessType,
	authenticationFailure *nas_message.AuthFailure,
) error {
	ue.GmmLog.Info("Handle Authentication Failure")

	ue.StopT3560()

	cause5GMM := authenticationFailure.Cause5GMM.Value

	if ue.AuthenticationCtx == nil {
		return fmt.Errorf("AuthenticationFailure received but AuthenticationCtx is nil")
	}

	switch ue.AuthenticationCtx.AuthType {
	case models.Ausf_UEAU_AuthType_5_G_AKA:
		switch cause5GMM {
		case ie.Cause5GMM_MACFailure:
			ue.GmmLog.Warnln("Authentication Failure Cause: Mac Failure")
			gmm_message.SendAuthenticationReject(ue.GetRanUe(anType), "", cause5GMM, "")
			return GmmFSM.SendEvent(
				ue.State[anType],
				AuthFailEvent,
				fsm.ArgsType{
					ArgAmfUe:      ue,
					ArgAccessType: anType,
				},
				logger.GmmLog,
			)
		case ie.Cause5GMM_Non5GAuthUnacceptable:
			ue.GmmLog.Warnln("Authentication Failure Cause: Non-5G Authentication Unacceptable")
			gmm_message.SendAuthenticationReject(ue.GetRanUe(anType), "", cause5GMM, "")
			return GmmFSM.SendEvent(
				ue.State[anType],
				AuthFailEvent,
				fsm.ArgsType{
					ArgAmfUe:      ue,
					ArgAccessType: anType,
				},
				logger.GmmLog,
			)
		case ie.Cause5GMM_NgksiAlreadyInUse:
			ue.GmmLog.Warnln("Authentication Failure Cause: NgKSI Already In Use")
			ue.AuthFailureCauseSynchFailureTimes = 0
			ue.GmmLog.Warnln("Select new NgKsi")
			// select new ngksi
			if ue.NgKsi.Ksi < 6 { // ksi is range from 0 to 6
				ue.NgKsi.Ksi += 1
			} else {
				ue.NgKsi.Ksi = 0
			}
			gmm_message.SendAuthenticationRequest(ue.GetRanUe(anType))
		case ie.Cause5GMM_SynchFailure: // TS 24.501 5.4.1.3.7 case f
			ue.GmmLog.Warn("Authentication Failure 5GMM Cause: Synch Failure")

			ue.AuthFailureCauseSynchFailureTimes++
			if ue.AuthFailureCauseSynchFailureTimes >= 2 {
				ue.GmmLog.Warnf("2 consecutive Synch Failure, terminate authentication procedure")
				gmm_message.SendAuthenticationReject(ue.GetRanUe(anType), "", cause5GMM, "")
				return GmmFSM.SendEvent(
					ue.State[anType],
					AuthFailEvent,
					fsm.ArgsType{
						ArgAmfUe:      ue,
						ArgAccessType: anType,
					},
					logger.GmmLog,
				)
			}

			var av5gAka models.Ausf_UEAU_Av5gAka
			if err := mapstructure.Decode(ue.AuthenticationCtx.Var5gAuthData, &av5gAka); err != nil {
				ue.GmmLog.Error("Var5gAuthData Convert Type Error")
				return err
			}

			if authenticationFailure.AuthFailureParam == nil {
				return errors.New("AuthenticationFailureParameter is nil")
			}
			auts := authenticationFailure.AuthFailureParam.Value
			resynchronizationInfo := &models.Udm_UEAU_ResynchronizationInfo{
				Auts: hex.EncodeToString(auts),
				Rand: av5gAka.Rand,
			}

			response, pd, err := consumer.GetConsumer().SendUEAuthenticationAuthenticateRequest(ue, resynchronizationInfo)
			if err != nil {
				return err
			} else if pd != nil {
				ue.GmmLog.Errorf("Nausf_UEAU Authenticate Request Error[Problem Detail: %+v]", pd)
				return nil
			}
			ue.AuthenticationCtx = response
			ue.ABBA = []uint8{0x00, 0x00}

			gmm_message.SendAuthenticationRequest(ue.GetRanUe(anType))
		}
	case models.Ausf_UEAU_AuthType_EAP_AKA_PRIME:
		switch cause5GMM {
		case ie.Cause5GMM_NgksiAlreadyInUse:
			ue.GmmLog.Warn("Authentication Failure 5GMM Cause: NgKSI Already In Use")
			if ue.NgKsi.Ksi < 6 { // ksi is range from 0 to 6
				ue.NgKsi.Ksi += 1
			} else {
				ue.NgKsi.Ksi = 0
			}
			gmm_message.SendAuthenticationRequest(ue.GetRanUe(anType))
		default:
		}
	}

	return nil
}

func HandleRegistrationComplete(ue *context.AmfUe, accessType models.AccessType,
	registrationComplete *nas_message.RegComplete,
) error {
	ue.GmmLog.Info("Handle Registration Complete")

	// Check and stop T3550 in one step: its last expiry clears the
	// registration request data that is read below. A configuration without
	// T3550 has no timer to supervise the acknowledgement, so it cannot be
	// required there either.
	if context.GetSelf().T3550Cfg.Enable && !ue.StopT3550() {
		return fmt.Errorf("unexpected Registration Complete: T3550 not running")
	}
	context.GetSelf().ReleaseOldGuti(ue)

	// Release existed old SmContext when Initial Registration completed
	if ue.RegistrationType5GS == ie.RegType_InitialReg {
		ue.SmContextList.Range(func(key, value interface{}) bool {
			smContext := value.(*context.SmContext)

			if smContext.AccessType() == accessType {
				problemDetail, err := consumer.GetConsumer().SendReleaseSmContextRequest(ue, smContext, nil, "", nil)
				if problemDetail != nil {
					ue.GmmLog.Errorf("Release SmContext Failed Problem[%+v]", problemDetail)
				} else if err != nil {
					ue.GmmLog.Errorf("Release SmContext Error[%v]", err.Error())
				}
			}
			return true
		})
	}

	// Send NITZ information to UE
	configurationUpdateCommandFlags := &context.ConfigurationUpdateCommandFlags{
		NeedNITZ: true,
	}
	gmm_message.SendConfigurationUpdateCommand(ue, accessType, configurationUpdateCommandFlags)

	// if registrationComplete.SORTransparentContainer != nil {
	// 	TODO: if at regsitration procedure 14b, udm provide amf Steering of Roaming info & request an ack,
	// 	AMF provides the UE's ack with Nudm_SDM_Info (SOR not supportted in this stage)
	// }

	// TODO: if
	//	1. AMF has evaluated the support of IMS Voice over PS Sessions (TS 23.501 5.16.3.2)
	//	2. AMF determines that it needs to update the Homogeneous Support of IMS Voice over PS Sessions (TS 23.501 5.16.3.3)
	// Then invoke Nudm_UECM_Update to send "Homogeneous Support of IMS Voice over PS Sessions" indication to udm

	// A de-registration that came before this completion releases the connection itself
	if ue.RegistrationRequest.UplinkDataStatus == nil &&
		!ue.RegistrationRequest.RegType5GS.FOR_Pending && ue.DeferredDeregistrationRequest == nil {
		ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(accessType), context.UeContextN2NormalRelease,
			ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
	}
	return GmmFSM.SendEvent(ue.State[accessType], ContextSetupSuccessEvent, fsm.ArgsType{
		ArgAmfUe:      ue,
		ArgAccessType: accessType,
	}, logger.GmmLog)
}

// TS 33.501 6.7.2
func HandleSecurityModeComplete(ue *context.AmfUe, anType models.AccessType, procedureCode int64,
	securityModeComplete *nas_message.SecModeComplete,
) error {
	ue.GmmLog.Info("Handle Security Mode Complete")

	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	ue.StopT3560()

	if ue.SecurityContextIsValid() {
		// update Kgnb/Kn3iwf
		ue.UpdateSecurityContext(anType)
	}

	if securityModeComplete.IMEISV != nil {
		ue.GmmLog.Debugln("receieve IMEISV")
		if pei := securityModeComplete.IMEISV.PEIStr(); pei == "" {
			gmm_message.SendRegistrationReject(ue.GetRanUe(anType), ie.Cause5GMM_ProtError, "")
			return fmt.Errorf("decode PEI failed")
		} else {
			ue.Pei = pei
		}
	}

	// TODO: AMF shall set the NAS COUNTs to zero if horizontal derivation of KAMF is performed
	if securityModeComplete.NASMsgCntr != nil {
		decoded, err := nas_message.ParseGMM(securityModeComplete.NASMsgCntr.Contents)
		if err != nil {
			return err
		}

		argsType := fsm.ArgsType{ArgAmfUe: ue, ArgAccessType: anType, ArgProcedureCode: procedureCode}
		event := SecurityModeSuccessEvent
		switch msg := decoded.(type) {
		case *nas_message.RegReq:
			argsType[ArgNASMessage] = msg
		case *nas_message.SvcReq:
			argsType[ArgNASMessage] = msg
			if !ue.State[anType].Is(context.Registered) {
				gmm_message.SendServiceReject(ue.GetRanUe(anType), nil, ie.Cause5GMM_UEIdCannotBeDerivedByTheNw)
				ue.GmmLog.Warnf("Service Request was sent when UE state was not Registered")
				ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(anType),
					context.UeContextN2NormalRelease, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
				event = SecurityModeFailEvent
			}
		default:
			ue.GmmLog.Errorln("nas message container Iei type error")
			return errors.New("nas message container Iei type error")
		}
		return GmmFSM.SendEvent(ue.State[anType], event, argsType, logger.GmmLog)
	}
	return GmmFSM.SendEvent(ue.State[anType], SecurityModeSuccessEvent, fsm.ArgsType{
		ArgAmfUe:         ue,
		ArgAccessType:    anType,
		ArgProcedureCode: procedureCode,
		ArgNASMessage:    ue.RegistrationRequest,
	}, logger.GmmLog)
}

func HandleSecurityModeReject(ue *context.AmfUe, anType models.AccessType,
	securityModeReject *nas_message.SecModeRej,
) error {
	ue.GmmLog.Info("Handle Security Mode Reject")

	ue.StopT3560()

	cause := securityModeReject.Cause5GMM.Value
	ue.GmmLog.Warnf("Reject Cause: %s", (&ie.Cause5GMM{Value: cause}).String())
	ue.GmmLog.Error("UE reject the security mode command, abort the ongoing procedure")
	return nil
}

// TS 23.502 4.2.2.3
func HandleDeregistrationRequest(ue *context.AmfUe, anType models.AccessType,
	deregistrationRequest *nas_message.DeregReqUEOrig,
) error {
	ue.GmmLog.Info("Handle Deregistration Request(UE Originating)")

	// TS 24.501 5.4.4.6 c): abort an ongoing generic UE configuration update procedure
	ue.StopT3555()

	targetDeregistrationAccessType := deregistrationRequest.DeregType.AccessType
	// TS 24.501 5.6.2.2.1: a DEREGISTRATION REQUEST that answers a paging stops T3513 only once it passed the integrity
	// check. The de-registration also ends the UE's other 5GMM procedures, so all their timers stop.
	if anType == models.AccessType_3_GPP_ACCESS && !ue.MacFailed {
		gmm_common.StopAll5GSMMTimers(ue)
	}

	ue.SmContextList.Range(func(key, value interface{}) bool {
		smContext := value.(*context.SmContext)

		if smContext.AccessType() == anType ||
			targetDeregistrationAccessType == ie.AccessType_3gppAndNon3gpp {
			problemDetail, err := consumer.GetConsumer().SendReleaseSmContextRequest(ue, smContext, nil, "", nil)
			if problemDetail != nil {
				ue.GmmLog.Errorf("Release SmContext Failed Problem[%+v]", problemDetail)
			} else if err != nil {
				ue.GmmLog.Errorf("Release SmContext Error[%v]", err.Error())
			}
		}
		return true
	})

	if ue.AmPolicyAssociation != nil {
		terminateAmPolicyAssocaition := true
		switch anType {
		case models.AccessType_3_GPP_ACCESS:
			terminateAmPolicyAssocaition = ue.State[models.AccessType_NON_3_GPP_ACCESS].Is(context.Deregistered)
		case models.AccessType_NON_3_GPP_ACCESS:
			terminateAmPolicyAssocaition = ue.State[models.AccessType_3_GPP_ACCESS].Is(context.Deregistered)
		}

		if terminateAmPolicyAssocaition {
			problemDetails, err := consumer.GetConsumer().AMPolicyControlDelete(ue)
			if problemDetails != nil {
				ue.GmmLog.Errorf("AM Policy Control Delete Failed Problem[%+v]", problemDetails)
			} else if err != nil {
				ue.GmmLog.Errorf("AM Policy Control Delete Error[%v]", err.Error())
			}
		}
	}

	gmm_common.PurgeAmfUeSubscriberData(ue)

	// if Deregistration type is not switch-off, send Deregistration Accept
	if !deregistrationRequest.DeregType.Switchoff {
		gmm_message.SendDeregistrationAccept(ue.GetRanUe(anType))
	}

	// TS 23.502 4.2.6, 4.12.3
	switch targetDeregistrationAccessType {
	case ie.AccessType_3gpp:
		if ue.GetRanUe(models.AccessType_3_GPP_ACCESS) != nil {
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(models.AccessType_3_GPP_ACCESS),
				context.UeContextReleaseUeContext, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentDeregister)
		}
		return GmmFSM.SendEvent(ue.State[models.AccessType_3_GPP_ACCESS], DeregistrationAcceptEvent, fsm.ArgsType{
			ArgAmfUe:      ue,
			ArgAccessType: anType,
		}, logger.GmmLog)
	case ie.AccessType_Non3gpp:
		if ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS) != nil {
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS),
				context.UeContextReleaseUeContext, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentDeregister)
		}
		return GmmFSM.SendEvent(ue.State[models.AccessType_NON_3_GPP_ACCESS], DeregistrationAcceptEvent, fsm.ArgsType{
			ArgAmfUe:      ue,
			ArgAccessType: anType,
		}, logger.GmmLog)
	case ie.AccessType_3gppAndNon3gpp:
		if ue.GetRanUe(models.AccessType_3_GPP_ACCESS) != nil {
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(models.AccessType_3_GPP_ACCESS),
				context.UeContextReleaseUeContext, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentDeregister)
		}
		if ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS) != nil {
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS),
				context.UeContextReleaseUeContext, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentDeregister)
		}

		err := GmmFSM.SendEvent(ue.State[models.AccessType_3_GPP_ACCESS], DeregistrationAcceptEvent, fsm.ArgsType{
			ArgAmfUe:      ue,
			ArgAccessType: anType,
		}, logger.GmmLog)
		if err != nil {
			ue.GmmLog.Errorln(err)
		}
		return GmmFSM.SendEvent(ue.State[models.AccessType_NON_3_GPP_ACCESS], DeregistrationAcceptEvent, fsm.ArgsType{
			ArgAmfUe:      ue,
			ArgAccessType: anType,
		}, logger.GmmLog)
	}

	return nil
}

// TS 24.501 5.3.7: the implicit de-registration timer expired before the UE contacted the network
// over 3GPP access, so the AMF de-registers the UE: its PDU sessions, its AM policy association,
// its registration and subscription in the UDM, and its context.
func HandleImplicitDeregistration(ue *context.AmfUe) {
	ue.Lock.Lock()
	defer ue.Lock.Unlock()

	if ue.CmConnect(models.AccessType_3_GPP_ACCESS) {
		return
	}
	if !ue.State[models.AccessType_NON_3_GPP_ACCESS].Is(context.Deregistered) {
		ue.GmmLog.Warnln("Implicit De-registration over 3GPP access of a UE registered over non-3GPP access " +
			"is not supported")
		return
	}

	ue.GmmLog.Info("Implicit De-registration")
	if current, ok := context.GetSelf().AmfUeFindBySupi(ue.Supi); ok && current != ue {
		// A new registration of the UE replaced this context: the registration in the UDM is the new one's
		ue.UeCmRegistered[models.AccessType_3_GPP_ACCESS] = false
	}
	if err := gmm_common.PurgeSubscriberData(ue, models.AccessType_3_GPP_ACCESS); err != nil {
		ue.GmmLog.Errorf("Purge subscriber data Error[%v]", err)
	}
	gmm_common.RemoveAmfUe(ue, true)
}

// handleDeregistrationRequestDuringRegistration handles a DEREGISTRATION REQUEST that comes while a registration
// is ongoing, in the Authentication, SecurityMode or ContextSetup state. One for switch off aborts the ongoing
// procedure (TS 24.501 5.4.3.6 f), 5.5.1.3.8 g)). One not for switch off aborts the security mode control (TS 24.501
// 5.4.2.7 c)) and, once the REGISTRATION ACCEPT has been sent, a registration for initial registration (TS 24.501
// 5.5.1.2.8 h)). The de-registration is then progressed. One not for switch off during an identification (of the
// SUCI or of the IMEI), or before the REGISTRATION COMPLETE of a registration for mobility and periodic registration
// update, is progressed once that procedure completes (TS 24.501 5.4.3.6 f), 5.5.1.3.8 g)).
func handleDeregistrationRequestDuringRegistration(state *fsm.State, ue *context.AmfUe, anType models.AccessType,
	deregistrationRequest *nas_message.DeregReqUEOrig,
) error {
	// An IDENTITY REQUEST is outstanding, or the REGISTRATION ACCEPT waits for its completion, with or without the
	// timers T3570 and T3550 in the configuration
	if !deregistrationRequest.DeregType.Switchoff && (ue.RequestIdentityType != ie.IdType_5GS_None ||
		(state.Is(context.ContextSetup) && ue.RegistrationAcceptSent() &&
			ue.RegistrationType5GS != ie.RegType_InitialReg)) {
		// The identification (TS 24.501 5.4.3.6 f)), or the registration for mobility and periodic registration
		// update (TS 24.501 5.5.1.3.8 g)), completes first: the de-registration is progressed then
		ue.GmmLog.Info("Deregistration Request, progressed once the ongoing procedure completes")
		ue.DeferredDeregistrationRequest = deregistrationRequest
		return nil
	}
	if !deregistrationRequest.DeregType.Switchoff && !state.Is(context.SecurityMode) &&
		(!ue.RegistrationAcceptSent() || ue.RegistrationType5GS != ie.RegType_InitialReg) {
		return fmt.Errorf("deregistration request (not switch off) at %s state is not handled before the "+
			"registration is complete", state.Current())
	}
	ue.GmmLog.Info("Deregistration Request, abort the ongoing registration")
	ue.StopT3550()
	ue.StopT3560()
	ue.StopT3570()
	return GmmFSM.SendEvent(state, InitDeregistrationEvent, fsm.ArgsType{
		ArgAmfUe:      ue,
		ArgAccessType: anType,
		ArgNASMessage: deregistrationRequest,
	}, logger.GmmLog)
}

// progressDeferredDeregistration progresses deregistrationRequest, the DEREGISTRATION REQUEST that came during the
// procedure that has just completed, if there is one (TS 24.501 5.4.3.6 f), 5.5.1.3.8 g)), and reports whether there
// was one.
func progressDeferredDeregistration(state *fsm.State, ue *context.AmfUe, anType models.AccessType,
	deregistrationRequest *nas_message.DeregReqUEOrig,
) (bool, error) {
	if deregistrationRequest == nil {
		return false, nil
	}
	ue.DeferredDeregistrationRequest = nil
	ue.GmmLog.Info("Progress the Deregistration Request received during the procedure")
	return true, GmmFSM.SendEvent(state, InitDeregistrationEvent, fsm.ArgsType{
		ArgAmfUe:      ue,
		ArgAccessType: anType,
		ArgNASMessage: deregistrationRequest,
	}, logger.GmmLog)
}

// TS 23.502 4.2.2.3
func HandleDeregistrationAccept(ue *context.AmfUe, anType models.AccessType,
	deregistrationAccept *nas_message.DeregAcceptUETerm,
) error {
	ue.GmmLog.Info("Handle Deregistration Accept(UE Terminated)")

	ue.StopT3522()

	switch ue.DeregistrationTargetAccessType {
	case ie.AccessType_3gpp:
		if ue.GetRanUe(models.AccessType_3_GPP_ACCESS) != nil {
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(models.AccessType_3_GPP_ACCESS),
				context.UeContextReleaseUeContext, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentDeregister)
		}
	case ie.AccessType_Non3gpp:
		if ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS) != nil {
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS),
				context.UeContextReleaseUeContext, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentDeregister)
		}
	case ie.AccessType_3gppAndNon3gpp:
		if ue.GetRanUe(models.AccessType_3_GPP_ACCESS) != nil {
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(models.AccessType_3_GPP_ACCESS),
				context.UeContextReleaseUeContext, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentDeregister)
		}
		if ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS) != nil {
			ngap_message.SendUEContextReleaseCommand(ue.GetRanUe(models.AccessType_NON_3_GPP_ACCESS),
				context.UeContextReleaseUeContext, ngap_message.CauseChoiceNas, ngapType.CauseNasPresentDeregister)
		}
	}

	ue.DeregistrationTargetAccessType = 0
	return nil
}

func HandleStatus5GMM(ue *context.AmfUe, anType models.AccessType, status5GMM *nas_message.Status5GMM) error {
	ue.GmmLog.Info("Handle Staus 5GMM")
	if ue.MacFailed {
		return fmt.Errorf("NAS message integrity check failed")
	}

	cause := status5GMM.Cause5GMM.Value
	ue.GmmLog.Errorf("Error condition [Cause Value: %s]", (&ie.Cause5GMM{Value: cause}).String())
	return nil
}

func upuAckToModels(payload []byte) (string, error) {
	if len(payload) != 17 || payload[0] != 0x01 {
		return "", fmt.Errorf("NAS UPU Ack is not valid")
	}
	return hex.EncodeToString(payload[1:]), nil
}
