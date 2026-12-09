package message

import (
	"fmt"

	"github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/nas/nas_security"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	callback "github.com/free5gc/amf/internal/sbi/processor/notifier"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	ngapType "github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi/models"
	nasMetrics "github.com/free5gc/util/metrics/nas"
)

// n2Released reports whether ue, the UE-associated logical NG-connection that a
// NAS message was sent on, has been removed since, for example by UE CONTEXT
// RELEASE COMPLETE, NG Reset or the loss of the SCTP association.
// The retransmission timers below keep the RanUe they were started with, so
// they must not resend on a connection that no longer exists: NG-RAN has
// released its AP IDs (TS 38.413 8.7.4.2.2) and the AMF may already have
// reallocated the AMF UE NGAP ID. The retransmission is then skipped and the
// procedure is left to the timer's last expiry, which aborts it. On a lower
// layer failure TS 24.501 5.4.1.3.7 a), 5.4.2.7 a), 5.4.3.6 a) and 5.5.2.3.5 b)
// ask for that abort as soon as the failure is detected, so it happens a few
// retransmission intervals later than they ask. Only the RanUePool sync.Map and
// the RanUe's immutable AMF-UE-NGAP-ID are read, so the timer goroutine may
// call this.
func n2Released(ue *context.RanUe) bool {
	return context.GetSelf().RanUeFindByAmfUeNgapID(ue.AmfUeNgapId) != ue
}

// backOffTimerUint = 7 means backoffTimer is null
func SendDLNASTransport(ue *context.RanUe, payloadContainerType uint8, nasPdu []byte,
	pduSessionId int32, cause uint8, backOffTimerUint *uint8, backOffTimer uint8,
) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.DL_NAS_TRANSPORT, &isNasMsgSent, cause, &additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendDLNASTransport: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendDLNASTransport: AmfUe is nil")
		return
	}
	amfUe.GmmLog.Info("Send DL NAS Transport")

	var causePtr *uint8
	if cause != 0 {
		causePtr = &cause
	}
	nasMsg, err := BuildDLNASTransport(amfUe, ue.Ran.AnType, payloadContainerType, nasPdu,
		uint8(pduSessionId), causePtr, backOffTimerUint, backOffTimer)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}

	isNasMsgSent = true
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendNotification(ue *context.RanUe, nasMsg []byte, scopes ...context.TimerScope) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.NOTIFICATION, &isNasMsgSent, 0, &additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendNotification: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendNotification: AmfUe is nil")
		return
	}
	amfUe.GmmLog.Info("Send Notification")
	// Legacy callers still capture the pending attempt, but do not infer the
	// logical affected access from NAS bytes. Such scope fails retirement preflight.
	scope := context.TimerScope{Pending: amfUe.PendingN1N2Message()}
	if len(scopes) == 1 {
		scope = scopes[0]
	}
	pending := scope.Pending

	if context.GetSelf().T3565Cfg.Enable {
		cfg := context.GetSelf().T3565Cfg
		amfUe.GmmLog.Infof("Start T3565 timer")
		amfUe.StartT3565(cfg, func(expireTimes int32) {
			if n2Released(ue) {
				amfUe.GmmLog.Warnf("T3565 expires, N2 connection released: Notification not retransmitted (retry: %d)",
					expireTimes)
				return
			}
			amfUe.GmmLog.Warnf("T3565 expires, retransmit Notification (retry: %d)", expireTimes)
			timerAdditionalCause := "Timer expired, retransmit Notification"
			isNasMsgSent = true
			defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.NOTIFICATION_TIMER, &isNasMsgSent, 0, &timerAdditionalCause)
			ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
		}, func() {
			amfUe.GmmLog.Warnf("T3565 Expires %d times, abort notification procedure", cfg.MaxRetryTimes)
			if amfUe.OnGoing(models.AccessType_3_GPP_ACCESS).Procedure != context.OnGoingProcedureN2Handover {
				callback.QueueN1N2TransferFailureNotificationFor(
					amfUe,
					pending,
					models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING,
				)
			}
		}, scope)
	}
}

func SendIdentityRequest(ue *context.RanUe, accessType models.AccessType, typeOfIdentity uint8) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.IDENTITY_REQUEST, &isNasMsgSent, 0, &additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendIdentityRequest: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendIdentityRequest: AmfUe is nil")
		return
	}
	amfUe.GmmLog.Info("Send Identity Request")

	nasMsg, err := BuildIdentityRequest(amfUe, accessType, typeOfIdentity)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}

	amfUe.RequestIdentityType = typeOfIdentity
	isNasMsgSent = true

	if context.GetSelf().T3570Cfg.Enable {
		cfg := context.GetSelf().T3570Cfg
		amfUe.StartT3570(cfg, func(expireTimes int32) {
			if n2Released(ue) {
				amfUe.GmmLog.Warnf("T3570 expires, N2 connection released: Identity Request not retransmitted (retry: %d)",
					expireTimes)
				return
			}
			amfUe.GmmLog.Warnf("T3570 expires, retransmit Identity Request (retry: %d)", expireTimes)
			isRetransmitted := false
			timerAdditionalCause := "Timer expired, retransmit Identity Request"
			defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.IDENTITY_REQUEST, &isRetransmitted, 0, &timerAdditionalCause)
			// TS 24.501 4.4.3.1: a retransmission is protected under the next NAS COUNT
			retransmission, errBuild := BuildIdentityRequest(amfUe, accessType, typeOfIdentity)
			if errBuild != nil {
				timerAdditionalCause = nasMetrics.NAS_MSG_BUILD_ERR
				amfUe.GmmLog.Error(errBuild.Error())
				return
			}
			isRetransmitted = true
			ngap_message.SendDownlinkNasTransport(ue, retransmission, nil)
		}, func() {
			amfUe.GmmLog.Warnf("T3570 Expires %d times, abort identification procedure & ongoing 5GMM procedure",
				cfg.MaxRetryTimes)
			gmm_common.RemoveAmfUe(amfUe, false)
		}, context.SingleAccessTimerScope(accessType, ue))
	}

	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendAuthenticationRequest(ue *context.RanUe) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.AUTHENTICATION_REQUEST, &isNasMsgSent, 0, &additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendAuthenticationRequest: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendAuthenticationRequest: AmfUe is nil")
		return
	}
	if ue.Ran == nil {
		additionalCause = nasMetrics.RAN_NIL_ERR
		logger.GmmLog.Error("SendAuthenticationRequest: Ran is nil")
		return
	}
	ran := ue.Ran
	amfUe.GmmLog.Infof("Send Authentication Request")

	if amfUe.AuthenticationCtx == nil {
		additionalCause = nasMetrics.AUTH_CTX_UE_NIL_ERR
		amfUe.GmmLog.Error("Authentication Context of UE is nil")
		return
	}

	msg, err := authenticationRequest(amfUe)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}
	nasMsg, err := nas_security.Encode(amfUe, msg, ran.AnType, protectedAndCiphered)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}

	isNasMsgSent = true

	// TS 24.501 5.4.1.3.2: T3560 supervises the AUTHENTICATION REQUEST just
	// sent. Stop the timer of a superseded challenge first; otherwise it keeps
	// retransmitting the obsolete challenge and its fifth expiry (5.4.1.3.7 b)
	// removes the UE context even after the registration has completed.
	amfUe.StopT3560()

	if context.GetSelf().T3560Cfg.Enable {
		cfg := context.GetSelf().T3560Cfg
		amfUe.StopT3560()
		amfUe.GmmLog.Infof("Start T3560 timer")
		amfUe.StartT3560(cfg, func(expireTimes int32) {
			if n2Released(ue) {
				amfUe.GmmLog.Warnf("T3560 expires, N2 connection released: Authentication Request not retransmitted "+
					"(retry: %d)", expireTimes)
				return
			}
			amfUe.GmmLog.Warnf("T3560 expires, retransmit Authentication Request (retry: %d)", expireTimes)
			isRetransmitted := false
			timerAdditionalCause := "Timer expired, retry authentication request"
			defer nasMetrics.IncrMetricsSentNasMsgs(
				nasMetrics.AUTHENTICATION_REQUEST, &isRetransmitted, 0, &timerAdditionalCause)
			// TS 24.501 4.4.3.1: a retransmission is protected under the next NAS COUNT
			retransmission, errEncode := nas_security.Encode(amfUe, msg, ran.AnType, protectedAndCiphered)
			if errEncode != nil {
				timerAdditionalCause = nasMetrics.NAS_MSG_BUILD_ERR
				amfUe.GmmLog.Error(errEncode.Error())
				return
			}
			isRetransmitted = true
			ngap_message.SendDownlinkNasTransport(ue, retransmission, nil)
		}, func() {
			amfUe.GmmLog.Warnf("T3560 Expires %d times, abort authentication procedure & ongoing 5GMM procedure",
				cfg.MaxRetryTimes)
			gmm_common.RemoveAmfUe(amfUe, false)
		}, context.SingleAccessTimerScope(ran.AnType, ue))
	}

	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendServiceAccept(amfUe *context.AmfUe, anType models.AccessType,
	cxtList ngapType.PDUSessionResourceSetupListCxtReq, pDUSessionStatus *[16]bool,
	reactivationResult *[16]bool, errPduSessionId, errCause []uint8,
) error {
	isNasMsgSent := false
	additionalCause := getErrCauseSingleStr(errCause)
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.SERVICE_ACCEPT, &isNasMsgSent, 0, &additionalCause)

	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		return fmt.Errorf("SendServiceAccept: AmfUe is nil")
	}
	ranUe := amfUe.GetRanUe(anType)
	if ranUe == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		return fmt.Errorf("SendServiceAccept: RanUe is nil")
	}
	amfUe.GmmLog.Info("Send Service Accept")

	nasMsg, err := BuildServiceAccept(amfUe, anType, pDUSessionStatus, reactivationResult,
		errPduSessionId, errCause)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return err
	}

	if ranUe.UeContextRequest ||
		(!ranUe.InitialContextSetup && len(cxtList.List) > 0) {
		// update Kgnb/Kn3iwf
		amfUe.UpdateSecurityContext(anType)
	}

	isNasMsgSent = true
	ngap_message.SendN2Message(amfUe, anType, nasMsg, &cxtList, nil, nil, nil, nil)
	return nil
}

func SendConfigurationUpdateCommand(amfUe *context.AmfUe,
	accessType models.AccessType,
	flags *context.ConfigurationUpdateCommandFlags,
) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.CONFIGURATION_UPDATE_COMMAND, &isNasMsgSent, 0, &additionalCause)

	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendConfigurationUpdateCommand: AmfUe is nil")
		return
	}
	ranUe := amfUe.GetRanUe(accessType)
	if ranUe == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendConfigurationUpdateCommand: RanUe is nil")
		return
	}

	msg, err, startT3555 := configurationUpdateCommand(amfUe, accessType, flags)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Errorf("BuildConfigurationUpdateCommand Error: %+v", err)
		return
	}
	nasMsg, err := nas_security.Encode(amfUe, msg, accessType, protectedAndCiphered)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Errorf("BuildConfigurationUpdateCommand Error: %+v", err)
		return
	}
	amfUe.GmmLog.Info("Send Configuration Update Command")

	mobilityRestrictionList := ngap_message.BuildIEMobilityRestrictionList(amfUe)
	isNasMsgSent = true

	if startT3555 && context.GetSelf().T3555Cfg.Enable {
		cfg := context.GetSelf().T3555Cfg
		amfUe.GmmLog.Infof("Start T3555 timer")
		amfUe.StartT3555(cfg, func(expireTimes int32) {
			amfUe.GmmLog.Warnf("T3555 expires, retransmit Configuration Update Command (retry: %d)",
				expireTimes)
			isRetransmitted := false
			timerAdditionalCause := "Timer expired, retry configuration update command"
			defer nasMetrics.IncrMetricsSentNasMsgs(
				nasMetrics.CONFIGURATION_UPDATE_COMMAND_TIMER, &isRetransmitted, 0, &timerAdditionalCause)
			// TS 24.501 4.4.3.1: a retransmission is protected under the next NAS COUNT
			retransmission, errEncode := nas_security.Encode(amfUe, msg, accessType, protectedAndCiphered)
			if errEncode != nil {
				timerAdditionalCause = nasMetrics.NAS_MSG_BUILD_ERR
				amfUe.GmmLog.Errorf("BuildConfigurationUpdateCommand Error: %+v", errEncode)
				return
			}
			isRetransmitted = true
			ngap_message.SendDownlinkNasTransport(ranUe, retransmission, &mobilityRestrictionList)
		}, func() {
			amfUe.GmmLog.Warnf("T3555 Expires %d times, abort configuration update procedure",
				cfg.MaxRetryTimes)
		}, context.SingleAccessTimerScope(accessType, ranUe))
	}

	ngap_message.SendDownlinkNasTransport(ranUe, nasMsg, &mobilityRestrictionList)
}

func SendAuthenticationReject(ue *context.RanUe, eapMsg string, cause5GMM uint8, otherCause string) {
	isNasMsgSent := false
	additionalCause := otherCause
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.AUTHENTICATION_REJECT, &isNasMsgSent, cause5GMM, &additionalCause)

	if ue == nil {
		// We keep the latest error even if there were a cause added in the argument
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendAuthenticationReject: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendAuthenticationReject: AmfUe is nil")
		return
	}
	if ue.Ran == nil {
		additionalCause = nasMetrics.RAN_NIL_ERR
		logger.GmmLog.Error("SendAuthenticationReject: Ran is nil")
		return
	}
	ran := ue.Ran
	amfUe.GmmLog.Info("Send Authentication Reject")

	nasMsg, err := BuildAuthenticationReject(amfUe, ran.AnType, eapMsg)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}

	isNasMsgSent = true
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendAuthenticationResult(ue *context.RanUe, eapSuccess bool, eapMsg string) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.AUTHENTICATION_RESULT, &isNasMsgSent, 0, &additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendAuthenticationResult: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendAuthenticationResult: AmfUe is nil")
		return
	}
	if ue.Ran == nil {
		additionalCause = nasMetrics.RAN_NIL_ERR
		logger.GmmLog.Error("SendAuthenticationResult: Ran is nil")
		return
	}
	ran := ue.Ran
	amfUe.GmmLog.Info("Send Authentication Result")

	nasMsg, err := BuildAuthenticationResult(amfUe, ran.AnType, eapSuccess, eapMsg)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}

	isNasMsgSent = true
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendServiceReject(ue *context.RanUe, pDUSessionStatus *[16]bool, cause uint8) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.SERVICE_REJECT, &isNasMsgSent, cause, &additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendServiceReject: RanUe is nil")
		return
	}
	if ue.Ran == nil {
		additionalCause = nasMetrics.RAN_NIL_ERR
		logger.GmmLog.Error("SendServiceReject: Ran is nil")
		return
	}
	ran := ue.Ran
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		ue.Log.Info("Send Service Reject")
	} else {
		amfUe.GmmLog.Info("Send Service Reject")
	}

	nasMsg, err := BuildServiceReject(amfUe, ran.AnType, pDUSessionStatus, cause)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		if amfUe == nil {
			ue.Log.Error(err.Error())
		} else {
			amfUe.GmmLog.Error(err.Error())
		}
		return
	}

	isNasMsgSent = true
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

// T3502: This IE may be included to indicate a value for timer T3502 during the initial registration
// eapMessage: if the REGISTRATION REJECT message is used to convey EAP-failure message
func SendRegistrationReject(ue *context.RanUe, cause5GMM uint8, eapMessage string) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.REGISTRATION_REJECT, &isNasMsgSent, cause5GMM,
		&additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendRegistrationReject: RanUe is nil")
		return
	}
	if ue.Ran == nil {
		additionalCause = nasMetrics.RAN_NIL_ERR
		logger.GmmLog.Error("SendRegistrationReject: Ran is nil")
		return
	}
	ran := ue.Ran
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		ue.Log.Info("Send Registration Reject")
	} else {
		amfUe.GmmLog.Info("Send Registration Reject")
	}

	nasMsg, err := BuildRegistrationReject(amfUe, ran.AnType, cause5GMM, eapMessage)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		if amfUe == nil {
			ue.Log.Error(err.Error())
		} else {
			amfUe.GmmLog.Error(err.Error())
		}
		return
	}

	isNasMsgSent = true
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

// eapSuccess: only used when authType is EAP-AKA', set the value to false if authType is not EAP-AKA'
// eapMessage: only used when authType is EAP-AKA', set the value to "" if authType is not EAP-AKA'
func SendSecurityModeCommand(ue *context.RanUe, accessType models.AccessType, eapSuccess bool, eapMessage string) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.SECURITY_MODE_COMMAND, &isNasMsgSent, 0, &additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendSecurityModeCommand: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendSecurityModeCommand: AmfUe is nil")
		return
	}
	amfUe.GmmLog.Info("Send Security Mode Command")

	msg, nasMsg, err := initialSecurityModeCommand(amfUe, accessType, eapSuccess, eapMessage)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}

	isNasMsgSent = true

	if context.GetSelf().T3560Cfg.Enable {
		cfg := context.GetSelf().T3560Cfg
		amfUe.GmmLog.Infof("Start T3560 timer")
		amfUe.StartT3560(cfg, func(expireTimes int32) {
			if n2Released(ue) {
				amfUe.GmmLog.Warnf("T3560 expires, N2 connection released: Security Mode Command not retransmitted "+
					"(retry: %d)", expireTimes)
				return
			}
			amfUe.GmmLog.Warnf("T3560 expires, retransmit Security Mode Command (retry: %d)", expireTimes)
			isRetransmitted := false
			timerAdditionalCause := "Retry Security Mode Command"
			defer nasMetrics.IncrMetricsSentNasMsgs(
				nasMetrics.SECURITY_MODE_COMMAND, &isRetransmitted, 0, &timerAdditionalCause)
			// TS 24.501 4.4.3.1: a retransmission is protected under the next NAS COUNT; only the
			// initial SECURITY MODE COMMAND is at NAS COUNT 0 (5.4.2.2)
			retransmission, errEncode := nas_security.Encode(amfUe, msg, accessType,
				nas_message.SecHdrTypeIntegrityProtectedWithNew5gNasSecCtx)
			if errEncode != nil {
				timerAdditionalCause = nasMetrics.NAS_MSG_BUILD_ERR
				amfUe.GmmLog.Error(errEncode.Error())
				return
			}
			isRetransmitted = true
			ngap_message.SendDownlinkNasTransport(ue, retransmission, nil)
		}, func() {
			amfUe.GmmLog.Warnf("T3560 Expires %d times, abort security mode control procedure", cfg.MaxRetryTimes)
			gmm_common.RemoveAmfUe(amfUe, false)
		}, context.SingleAccessTimerScope(accessType, ue))
	}

	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendDeregistrationRequest(ue *context.RanUe, accessType uint8, reRegistrationRequired bool, cause5GMM uint8) {
	if ue == nil {
		logger.GmmLog.Error("SendDeregistrationRequest: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		logger.GmmLog.Error("SendDeregistrationRequest: AmfUe is nil")
		return
	}
	amfUe.GmmLog.Info("Send Deregistration Request")

	nasMsg, err := BuildDeregistrationRequest(ue, accessType, reRegistrationRequired, cause5GMM)
	if err != nil {
		amfUe.GmmLog.Error(err.Error())
		return
	}

	scope := context.TimerScope{RequiredAccess: ue.Ran.AnType, RanUe: ue}
	switch accessType {
	case ie.AccessType_3gpp:
		scope.AffectedAccess = context.Access3GPP
	case ie.AccessType_Non3gpp:
		scope.AffectedAccess = context.AccessNon3GPP
	case ie.AccessType_3gppAndNon3gpp:
		scope.AffectedAccess = context.AccessBoth
	}

	if context.GetSelf().T3522Cfg.Enable {
		cfg := context.GetSelf().T3522Cfg
		amfUe.GmmLog.Infof("Start T3522 timer")
		amfUe.StartT3522(cfg, func(expireTimes int32) {
			if n2Released(ue) {
				amfUe.GmmLog.Warnf("T3522 expires, N2 connection released: Deregistration Request not retransmitted "+
					"(retry: %d)", expireTimes)
				return
			}
			amfUe.GmmLog.Warnf("T3522 expires, retransmit Deregistration Request (retry: %d)", expireTimes)
			// TS 24.501 4.4.3.1: a retransmission is protected under the next NAS COUNT
			retransmission, errBuild := BuildDeregistrationRequest(ue, accessType, reRegistrationRequired, cause5GMM)
			if errBuild != nil {
				amfUe.GmmLog.Error(errBuild.Error())
				return
			}
			ngap_message.SendDownlinkNasTransport(ue, retransmission, nil)
		}, func() {
			amfUe.GmmLog.Warnf("T3522 Expires %d times, abort deregistration procedure", cfg.MaxRetryTimes)
			switch accessType {
			case ie.AccessType_3gpp:
				amfUe.GmmLog.Warnln("UE accessType[3GPP] transfer to Deregistered state")
				amfUe.State[models.AccessType_3_GPP_ACCESS].Set(context.Deregistered)
			case ie.AccessType_Non3gpp:
				amfUe.GmmLog.Warnln("UE accessType[Non3GPP] transfer to Deregistered state")
				amfUe.State[models.AccessType_NON_3_GPP_ACCESS].Set(context.Deregistered)
			default:
				amfUe.GmmLog.Warnln("UE accessType[3GPP] transfer to Deregistered state")
				amfUe.State[models.AccessType_3_GPP_ACCESS].Set(context.Deregistered)
				amfUe.GmmLog.Warnln("UE accessType[Non3GPP] transfer to Deregistered state")
				amfUe.State[models.AccessType_NON_3_GPP_ACCESS].Set(context.Deregistered)
			}
		}, scope)
	}

	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendDeregistrationAccept(ue *context.RanUe) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(
		nasMetrics.DEREGISTRATION_ACCEPT_UE_ORIGINATING_DEREGISTRATION, &isNasMsgSent, 0, &additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendDeregistrationAccept: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendDeregistrationAccept: AmfUe is nil")
		return
	}
	if ue.Ran == nil {
		additionalCause = nasMetrics.RAN_NIL_ERR
		logger.GmmLog.Error("SendDeregistrationAccept: Ran is nil")
		return
	}
	ran := ue.Ran
	amfUe.GmmLog.Info("Send Deregistration Accept")

	nasMsg, err := BuildDeregistrationAccept(amfUe, ran.AnType)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}

	isNasMsgSent = true
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func SendRegistrationAccept(
	amfUe *context.AmfUe, anType models.AccessType,
	pDUSessionStatus *[16]bool, reactivationResult *[16]bool,
	errPduSessionId, errCause []uint8,
	cxtList *ngapType.PDUSessionResourceSetupListCxtReq,
) {
	sendRegistrationAccept(amfUe, anType, pDUSessionStatus, reactivationResult, errPduSessionId, errCause,
		cxtList, nil, 0)
}

func sendRegistrationAccept(
	amfUe *context.AmfUe, anType models.AccessType,
	pDUSessionStatus *[16]bool, reactivationResult *[16]bool,
	errPduSessionId, errCause []uint8, cxtList *ngapType.PDUSessionResourceSetupListCxtReq,
	savedAccept *nas_message.RegAccept, retries int32,
) {
	isNasMsgSent := false
	additionalCause := getErrCauseSingleStr(errCause)

	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.REGISTRATION_ACCEPT, &isNasMsgSent, 0, &additionalCause)

	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendRegistrationAccept: AmfUe is nil")
		return
	}
	ranUe := amfUe.GetRanUe(anType)
	if ranUe == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendRegistrationAccept: RanUe is nil")
		return
	}
	amfUe.GmmLog.Info("Send Registration Accept")

	if savedAccept == nil {
		usedGuti := ""
		if req := amfUe.RegistrationRequest; req != nil && req.MobileId5GS != nil &&
			req.MobileId5GS.TypeOfId == ie.IdType_5GS_GUTI {
			usedGuti = req.MobileId5GS.GUTIStr()
		}
		context.GetSelf().ReallocateGuti(amfUe, usedGuti)
		var buildErr error
		savedAccept, buildErr = registrationAccept(amfUe, anType,
			pDUSessionStatus, reactivationResult, errPduSessionId, errCause)
		if buildErr != nil {
			additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
			amfUe.GmmLog.Error(buildErr.Error())
			return
		}
	}

	// Preserve the original Accept IEs, including indications consumed by the
	// builder, while protecting each authenticated resend with the current keys/count.
	nasMsg, err := nas_security.Encode(amfUe, savedAccept, anType, protectedAndCiphered)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}

	isNasMsgSent = true
	amfUe.SetRegistrationAcceptResendWithRetryCount(func(retryCount int32) {
		// Rebuild under the authenticated connection's keys and NAS COUNT; keep
		// the GUTI and the policy/session decisions of the original accept.
		sendRegistrationAccept(amfUe, anType, pDUSessionStatus, reactivationResult, errPduSessionId, errCause,
			cxtList, savedAccept, retryCount)
	}, context.SingleAccessTimerScope(anType, ranUe))
	if anType == models.AccessType_NON_3_GPP_ACCESS {
		amfUe.RegistrationAcceptForNon3GPPAccess = nasMsg
	}

	if context.GetSelf().T3550Cfg.Enable {
		cfg := context.GetSelf().T3550Cfg
		amfUe.GmmLog.Infof("Start T3550 timer")
		amfUe.StartT3550Scoped(
			context.SingleAccessTimerScope(anType, ranUe),
			cfg,
			func(expireTimes int32, abort func() bool) {
				if amfUe.GetRanUe(anType) == nil {
					// TS 24.501 5.5.1.2.8 case a, 5.5.1.3.8 case a: after a lower layer failure, abort the
					// procedure, enter 5GMM-REGISTERED and do not resend the Registration Accept
					if abort() {
						amfUe.GmmLog.Warnf("[NAS] UE Context released, abort retransmission of Registration Accept")
						amfUe.State[anType].Set(context.Registered)
						amfUe.ClearRegistrationRequestData(anType)
					}
				} else {
					amfUe.GmmLog.Warnf("T3550 expires, retransmit Registration Accept (retry: %d)", expireTimes)
					isRetransmitted := false
					timerAdditionalCause := "Retry Registration Accept"
					defer nasMetrics.IncrMetricsSentNasMsgs(
						nasMetrics.REGISTRATION_ACCEPT_TIMER, &isRetransmitted, 0, &timerAdditionalCause)
					// TS 24.501 4.4.3.1: a retransmission is protected under the next NAS COUNT
					retransmission, errEncode := nas_security.Encode(amfUe, savedAccept, anType, protectedAndCiphered)
					if errEncode != nil {
						timerAdditionalCause = nasMetrics.NAS_MSG_BUILD_ERR
						amfUe.GmmLog.Error(errEncode.Error())
						return
					}
					isRetransmitted = true
					ngap_message.SendN2Message(amfUe, anType, retransmission, cxtList, nil, nil, nil, nil)
				}
			},
			func() {
				amfUe.GmmLog.Warnf("T3550 Expires %d times, abort retransmission of Registration Accept", cfg.MaxRetryTimes)
				// TS 24.501 5.5.1.2.8 case c, 5.5.1.3.8 case c
				amfUe.State[anType].Set(context.Registered)
				amfUe.ClearRegistrationRequestData(anType)
			},
			retries,
		)
	}

	if anType == models.AccessType_NON_3_GPP_ACCESS && !ranUe.InitialContextSetup {
		// TS 23.502 4.12.2.2 10a ~ 13: if non-3gpp, AMF should send initial context setup request to N3IWF first,
		// and send registration accept after receiving initial context setup response
		ngap_message.SendInitialContextSetupRequest(amfUe, anType, nil, cxtList, nil, nil, nil)
	} else {
		// Reuse an established context, including non-3GPP access.
		ngap_message.SendN2Message(amfUe, anType, nasMsg, cxtList, nil, nil, nil, nil)
	}
}

func SendStatus5GMM(ue *context.RanUe, cause uint8) {
	isNasMsgSent := false
	additionalCause := ""
	defer nasMetrics.IncrMetricsSentNasMsgs(nasMetrics.STATUS_5GMM, &isNasMsgSent, cause, &additionalCause)

	if ue == nil {
		additionalCause = nasMetrics.RAN_UE_NIL_ERR
		logger.GmmLog.Error("SendStatus5GMM: RanUe is nil")
		return
	}
	amfUe := ue.GetAmfUe()
	if amfUe == nil {
		additionalCause = nasMetrics.AMF_UE_NIL_ERR
		logger.GmmLog.Error("SendStatus5GMM: AmfUe is nil")
		return
	}
	if ue.Ran == nil {
		additionalCause = nasMetrics.RAN_NIL_ERR
		logger.GmmLog.Error("SendStatus5GMM: Ran is nil")
		return
	}
	ran := ue.Ran
	amfUe.GmmLog.Info("Send Status 5GMM")

	nasMsg, err := BuildStatus5GMM(amfUe, ran.AnType, cause)
	if err != nil {
		additionalCause = nasMetrics.NAS_MSG_BUILD_ERR
		amfUe.GmmLog.Error(err.Error())
		return
	}
	ngap_message.SendDownlinkNasTransport(ue, nasMsg, nil)
}

func getErrCauseSingleStr(errCause []uint8) string {
	result := ""
	// transform errCause into a single string
	if len(errCause) > 1 {
		result += "Multiple Causes : "
		for i, c := range errCause {
			result += (&ie.Cause5GMM{Value: c}).String()
			if i < len(errCause)-1 {
				result += "; "
			}
		}
	} else if len(errCause) == 1 {
		result = (&ie.Cause5GMM{Value: errCause[0]}).String()
	}
	return result
}
