package processor

import (
	"fmt"
	"net/http"
	"runtime/debug"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	gmm_message "github.com/free5gc/amf/internal/gmm/message"
	"github.com/free5gc/amf/internal/logger"
	amf_nas "github.com/free5gc/amf/internal/nas"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	nas_message "github.com/free5gc/nas/message"
	ngapType "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/metrics/sbi"
)

// createPDUSession forwards an initial request for a PDU session to an SMF; a variable for the tests.
var createPDUSession = gmm.CreatePDUSession

func (p *Processor) HandleSmContextStatusNotify(c *gin.Context,
	smContextStatusNotification models.Smf_PDUSess_SmContextStatusNotification,
) {
	logger.ProducerLog.Infoln("[AMF] Handle SmContext Status Notify")

	supi := c.Param("supi")
	pduSessionIDString := c.Param("pduSessionId")
	var pduSessionID int
	if pduSessionIDTmp, err := strconv.Atoi(pduSessionIDString); err != nil {
		logger.ProducerLog.Warnf("PDU Session ID atoi failed: %+v", err)
	} else {
		pduSessionID = pduSessionIDTmp
	}

	problemDetails := p.SmContextStatusNotifyProcedure(supi, int32(pduSessionID), smContextStatusNotification)
	if problemDetails != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
	} else {
		c.Status(http.StatusNoContent)
	}
}

func (p *Processor) SmContextStatusNotifyProcedure(supi string, pduSessionID int32,
	smContextStatusNotification models.Smf_PDUSess_SmContextStatusNotification,
) *models.ProblemDetails {
	amfSelf := context.GetSelf()

	ue, ok := amfSelf.AmfUeFindBySupi(supi)
	if !ok {
		problemDetails := &models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "CONTEXT_NOT_FOUND",
			Detail: fmt.Sprintf("Supi[%s] Not Found", supi),
		}
		return problemDetails
	}

	ue.Lock.Lock()
	defer ue.Lock.Unlock()

	smContext, ok := ue.SmContextFindByPDUSessionID(pduSessionID)
	if !ok {
		ue.ProducerLog.Errorf("SmContext[PDU Session ID:%d] not found", pduSessionID)
		problemDetails := &models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "CONTEXT_NOT_FOUND",
			Detail: fmt.Sprintf("PDUSessionID[%d] Not Found", pduSessionID),
		}
		return problemDetails
	}

	if smContextStatusNotification.StatusInfo == nil {
		problemDetails := &models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "INVALID_MSG_FORMAT",
			InvalidParams: []models.InvalidParam{
				{Param: "StatusInfo", Reason: "is required"},
			},
		}
		return problemDetails
	}

	if smContextStatusNotification.StatusInfo.ResourceStatus == models.Smf_PDUSess_ResourceStatus_RELEASED {
		var (
			initialRequest *nas_message.ULNASTransport
			anType         models.AccessType
		)
		if smContext.PduSessionIDDuplicated() {
			ue.ProducerLog.Infof("Local release duplicated SmContext[%d]", pduSessionID)
			smContext.SetDuplicatedPduSessionID(false)
			initialRequest, anType = smContext.ULNASTransport()
		} else {
			ue.ProducerLog.Infof("Release SmContext[%d] (Cause: %s)", pduSessionID,
				smContextStatusNotification.StatusInfo.Cause)
		}
		ue.CompareAndDeleteSmContext(pduSessionID, smContext)
		if initialRequest != nil {
			// TS 29.502 5.2.2.3.11: once the SM context is deleted in the SMF, proceed with the
			// "initial request" (TS 24.501 5.4.5.2.5 a) 12)). CreatePDUSession takes the UE lock,
			// which this procedure holds until it returns.
			go func() {
				defer func() {
					if p := recover(); p != nil {
						logger.CallbackLog.Errorf("panic: %v\n%s", p, string(debug.Stack()))
					}
				}()

				if _, err := createPDUSession(initialRequest, ue, anType, pduSessionID,
					initialRequest.PayloadCntr.Contents); err != nil {
					ue.ProducerLog.Errorf("Create PDU session[%d] after the duplicated one failed: %+v",
						pduSessionID, err)
				}
			}()
		}
	} else {
		problemDetails := &models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "INVALID_MSG_FORMAT",
			InvalidParams: []models.InvalidParam{
				{Param: "StatusInfo.ResourceStatus", Reason: "invalid value"},
			},
		}
		return problemDetails
	}
	return nil
}

func (p *Processor) HandleAmPolicyControlUpdateNotifyUpdate(c *gin.Context,
	policyUpdate models.Pcf_AMPolCtrl_PolicyUpdate,
) {
	logger.ProducerLog.Infoln("Handle AM Policy Control Update Notify [Policy update notification]")

	polAssoID := c.Param("polAssoId")
	problemDetails := p.AmPolicyControlUpdateNotifyUpdateProcedure(polAssoID, policyUpdate)

	if problemDetails != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
	} else {
		c.Status(http.StatusNoContent)
	}
}

func (p *Processor) AmPolicyControlUpdateNotifyUpdateProcedure(polAssoID string,
	policyUpdate models.Pcf_AMPolCtrl_PolicyUpdate,
) *models.ProblemDetails {
	amfSelf := context.GetSelf()

	ue, ok := amfSelf.AmfUeFindByPolicyAssociationID(polAssoID)
	if !ok {
		problemDetails := &models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "CONTEXT_NOT_FOUND",
			Detail: fmt.Sprintf("Policy Association ID[%s] Not Found", polAssoID),
		}
		return problemDetails
	}

	ue.Lock.Lock()
	defer ue.Lock.Unlock()

	if ue.IsClosing() || ue.PolicyAssociationId != polAssoID || ue.AmPolicyAssociation == nil {
		return &models.ProblemDetails{Status: http.StatusNotFound, Cause: "CONTEXT_NOT_FOUND"}
	}
	ue.AmPolicyAssociation.Triggers = policyUpdate.Triggers
	ue.RequestTriggerLocationChange = false

	for _, trigger := range policyUpdate.Triggers {
		if trigger == models.Pcf_AMPolCtrl_RequestTrigger_LOC_CH {
			ue.RequestTriggerLocationChange = true
		}
		// if trigger == models.RequestTrigger_PRA_CH {
		// TODO: Presence Reporting Area handling (TS 23.503 6.1.2.5, TS 23.501 5.6.11)
		// }
	}

	if policyUpdate.ServAreaRes != nil {
		ue.AmPolicyAssociation.ServAreaRes = policyUpdate.ServAreaRes
	}

	if policyUpdate.Rfsp != 0 {
		ue.AmPolicyAssociation.Rfsp = policyUpdate.Rfsp
	}

	if ue != nil {
		expectedPolicy := ue.AmPolicyAssociation
		// use go routine to write response first to ensure the order of the procedure
		go func() {
			defer func() {
				if p := recover(); p != nil {
					// Print stack for panic to log. Fatalf() will let program exit.
					logger.CallbackLog.Fatalf("panic: %v\n%s", p, string(debug.Stack()))
				}
			}()

			configurationUpdateCommandFlags := &context.ConfigurationUpdateCommandFlags{
				NeedGUTI:            true,
				NeedAllowedNSSAI:    true,
				NeedConfiguredNSSAI: true,
				NeedRejectNSSAI:     true,
				NeedTaiList:         true,
				NeedNITZ:            true,
				NeedLadnInformation: true,
			}

			// UE is CM-Connected State
			ue.RegistrationMu.Lock()
			defer ue.RegistrationMu.Unlock()
			ue.Lock.Lock()
			ownsPolicy := ue.PolicyAssociationId == polAssoID && ue.AmPolicyAssociation == expectedPolicy
			ue.Lock.Unlock()
			if !ownsPolicy {
				return
			}
			if !ue.AccessAdmitted(models.AccessType_3_GPP_ACCESS) {
				return
			}
			if ue.CmConnect(models.AccessType_3_GPP_ACCESS) {
				gmm_message.SendConfigurationUpdateCommand(ue,
					models.AccessType_3_GPP_ACCESS,
					configurationUpdateCommandFlags,
				)
			} else {
				// UE is CM-IDLE => paging
				ue.ConfigurationUpdateCommandFlags = configurationUpdateCommandFlags

				ue.SetOnGoing(models.AccessType_3_GPP_ACCESS, &context.OnGoing{
					Procedure: context.OnGoingProcedurePaging,
				})

				pkg, err := ngap_message.BuildPaging(ue, nil, false)
				if err != nil {
					logger.NgapLog.Errorf("Build Paging failed : %s", err.Error())
					return
				}
				ngap_message.SendPaging(ue, pkg, context.SingleAccessTimerScope(models.AccessType_3_GPP_ACCESS, nil))
			}
		}()
	}
	return nil
}

// TS 29.507 4.2.4.3
func (p *Processor) HandleAmPolicyControlUpdateNotifyTerminate(c *gin.Context,
	terminationNotification models.Pcf_AMPolCtrl_TerminationNotification,
) {
	logger.ProducerLog.Infoln("Handle AM Policy Control Update Notify [Request for termination of the policy association]")

	polAssoID := c.Param("polAssoId")

	problemDetails := p.AmPolicyControlUpdateNotifyTerminateProcedure(polAssoID, terminationNotification)
	if problemDetails != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
	} else {
		c.Status(http.StatusNoContent)
	}
}

func (p *Processor) AmPolicyControlUpdateNotifyTerminateProcedure(polAssoID string,
	terminationNotification models.Pcf_AMPolCtrl_TerminationNotification,
) *models.ProblemDetails {
	amfSelf := context.GetSelf()

	ue, ok := amfSelf.AmfUeFindByPolicyAssociationID(polAssoID)
	if !ok {
		problemDetails := &models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "CONTEXT_NOT_FOUND",
			Detail: fmt.Sprintf("Policy Association ID[%s] Not Found", polAssoID),
		}
		return problemDetails
	}

	ue.Lock.Lock()
	defer ue.Lock.Unlock()

	logger.CallbackLog.Infof("Cause of AM Policy termination[%+v]", terminationNotification.Cause)

	// use go routine to write response first to ensure the order of the procedure
	go func() {
		defer func() {
			if p := recover(); p != nil {
				// Print stack for panic to log. Fatalf() will let program exit.
				logger.CallbackLog.Fatalf("panic: %v\n%s", p, string(debug.Stack()))
			}
		}()

		ue.RegistrationMu.Lock()
		defer ue.RegistrationMu.Unlock()
		ue.Lock.Lock()
		current := !ue.IsClosing() && ue.PolicyAssociationId == polAssoID
		ue.Lock.Unlock()
		if !current {
			return
		}
		problem, err := p.Consumer().AMPolicyControlDelete(ue)
		if problem != nil {
			logger.ProducerLog.Errorf("AM Policy Control Delete Failed Problem[%+v]", problem)
		} else if err != nil {
			logger.ProducerLog.Errorf("AM Policy Control Delete Error[%v]", err.Error())
		}
	}()
	return nil
}

// TS 23.502 4.2.2.2.3 Registration with AMF re-allocation
func (p *Processor) HandleN1MessageNotify(c *gin.Context, n1MessageNotify models.N1MessageNotifyRequestBody) {
	logger.ProducerLog.Infoln("[AMF] Handle N1 Message Notify")

	problemDetails := p.N1MessageNotifyProcedure(n1MessageNotify)
	if problemDetails != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
	} else {
		c.Status(http.StatusNoContent)
	}
}

func (p *Processor) N1MessageNotifyProcedure(n1MessageNotify models.N1MessageNotifyRequestBody) *models.ProblemDetails {
	logger.ProducerLog.Debugf("n1MessageNotify: %+v", n1MessageNotify)

	amfSelf := context.GetSelf()

	// TS 29.518 6.1.6.2.20
	registrationCtxtContainer := n1MessageNotify.JsonData.RegistrationCtxtContainer
	if registrationCtxtContainer == nil || registrationCtxtContainer.UeContext == nil ||
		registrationCtxtContainer.RanNodeId == nil || registrationCtxtContainer.UserLocation == nil ||
		registrationCtxtContainer.AnType == "" || registrationCtxtContainer.InitialAmfName == "" ||
		registrationCtxtContainer.AnN2ApId == nil {
		problemDetails := &models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "MANDATORY_IE_MISSING",
			Detail: "Missing mandatory IE in RegistrationCtxtContainer",
		}
		return problemDetails
	}

	if registrationCtxtContainer.RanNodeId == nil {
		problemDetails := &models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "MANDATORY_IE_MISSING",
			Detail: "Missing IE [RanNodeId] in RegistrationCtxtContainer",
		}
		return problemDetails
	}

	if registrationCtxtContainer.UserLocation == nil {
		problemDetails := &models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "MANDATORY_IE_MISSING",
			Detail: "Missing IE [UserLocation] in RegistrationCtxtContainer",
		}
		return problemDetails
	}

	ran, ok := amfSelf.AmfRanFindByRanID(*registrationCtxtContainer.RanNodeId)
	if !ok {
		logger.CallbackLog.Warnln("AmfRanFindByRanID not found: ", *registrationCtxtContainer.RanNodeId)

		problemDetails := &models.ProblemDetails{
			Status: http.StatusBadRequest,
			Cause:  "MANDATORY_IE_INCORRECT",
			Detail: fmt.Sprintf("Can not find RAN[RanId: %+v]", *registrationCtxtContainer.RanNodeId),
		}
		return problemDetails
	}

	anN2ApId := *registrationCtxtContainer.AnN2ApId
	ranUe := ran.RanUeFindByRanUeNgapID(int64(anN2ApId))
	if ranUe == nil {
		logger.CallbackLog.Warnf("RanUe Context[AnN2ApId:%d] not found in RAN[RanId: %+v]",
			anN2ApId, *registrationCtxtContainer.RanNodeId)

		problemDetails := &models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "CONTEXT_NOT_FOUND",
			Detail: fmt.Sprintf("RanUe Context[AnN2ApId:%d] not found", anN2ApId),
		}
		return problemDetails
	}

	go func() {
		defer func() {
			if p := recover(); p != nil {
				logger.CallbackLog.Errorf("panic: %v\n%s", p, string(debug.Stack()))
			}
		}()

		var amfUe *context.AmfUe
		ueContext := registrationCtxtContainer.UeContext
		if ueContext.Supi != "" {
			amfUe = amfSelf.NewAmfUe(ueContext.Supi)
		} else {
			amfUe = amfSelf.NewAmfUe("")
		}

		amfUe.RegistrationMu.Lock()
		defer amfUe.RegistrationMu.Unlock()
		current, published := amfSelf.AmfUeFindBySupi(amfUe.Supi)
		if amfUe.IsClosing() || (amfUe.Supi != "" && (!published || current != amfUe)) {
			logger.CallbackLog.Warn("N1 import context closed or replaced before admission")
			return
		}
		amfUe.Lock.Lock()

		amfUe.CopyDataFromUeContextModel(ueContext)

		amfUe.Lock.Unlock()
		currentRanUe := ran.RanUeFindByRanUeNgapID(int64(anN2ApId))
		if currentRanUe == nil {
			logger.CallbackLog.Warnf("RanUe not found for AnN2ApId: %d", anN2ApId)
			return
		}

		amfUe.Lock.Lock()
		currentRanUe.SetLocation(*registrationCtxtContainer.UserLocation)
		amfUe.Location = *registrationCtxtContainer.UserLocation
		currentRanUe.UeContextRequest = registrationCtxtContainer.UeContextRequest
		currentRanUe.OldAmfName = registrationCtxtContainer.InitialAmfName

		if registrationCtxtContainer.AllowedNssai != nil {
			allowedNssai := registrationCtxtContainer.AllowedNssai
			amfUe.AllowedNssai[allowedNssai.AccessType] = allowedNssai.AllowedSnssaiList
		}

		if len(registrationCtxtContainer.ConfiguredNssai) > 0 {
			amfUe.ConfiguredNssai = registrationCtxtContainer.ConfiguredNssai
		}

		gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAnyLocked(amfUe, currentRanUe)

		amfUe.Lock.Unlock()
		amf_nas.HandleNASLocked(
			amfUe, currentRanUe,
			ngapType.ProcedureCodeInitialUEMessage,
			n1MessageNotify.BinaryDataN1Message.Content,
			true,
		)
	}()
	return nil
}
