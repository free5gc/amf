package ngap

import (
	"encoding/hex"
	"fmt"
	"runtime/debug"
	"slices"
	"strconv"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	gmm_message "github.com/free5gc/amf/internal/gmm/message"
	business_metrics "github.com/free5gc/amf/internal/metrics/business"
	amf_nas "github.com/free5gc/amf/internal/nas"
	"github.com/free5gc/amf/internal/nas/nas_security"
	ngapConvert "github.com/free5gc/amf/internal/ngap/convert"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/ngap/aper"
	ngapType "github.com/free5gc/ngap/ie"
	ngapProcedure "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/metrics/ngap"
	"github.com/free5gc/util/metrics/utils"
)

const (
	nasIDType5GGUTI  = "5G-GUTI"
	nasIDType5GSTMSI = "5G-S-TMSI"
)

func relatedContentBytes(content *multipart.RelatedContent) []byte {
	if content == nil {
		return nil
	}
	return content.Content
}

func handleNGSetupRequestMain(ran *context.AmfRan,
	globalRANNodeID *ngapType.GlobalRANNodeID,
	rANNodeName *ngapType.RANNodeName,
	supportedTAList *ngapType.SupportedTAList,
	pagingDRX *ngapType.PagingDRX,
	iesCriticalityDiagnostics *ngapType.CriticalityDiagnosticsIEList,
) {
	var cause ngapType.Cause

	ran.SetRanId(globalRANNodeID)
	if rANNodeName != nil {
		ran.Name = string(rANNodeName.Value)
	}
	if pagingDRX != nil {
		ran.Log.Tracef("PagingDRX[%d]", pagingDRX.Value)
	}

	// TS 38.413 8.7.1.1: the NG Setup procedure erases any existing application level configuration data and
	// replaces it by the one received. The AMF does not agree on retaining the UE contexts (it never answers the UE
	// Retention Information), so the procedure also erases the UE-associated logical NG-connections of the gNB, as an
	// NG Reset does.
	completeUeContextReleases(ran)
	ran.RemoveAllRanUe(false)
	ran.SupportedTAList = context.NewSupportedTAIList()
	for i := 0; i < len(supportedTAList.List); i++ {
		supportedTAItem := supportedTAList.List[i]
		if supportedTAItem.TAC == nil || supportedTAItem.BroadcastPLMNList == nil {
			continue
		}
		tac := hex.EncodeToString(supportedTAItem.TAC.Value)
		capOfSupportTai := cap(ran.SupportedTAList)
		for j := 0; j < len(supportedTAItem.BroadcastPLMNList.List); j++ {
			supportedTAI := context.NewSupportedTAI()
			supportedTAI.Tai.Tac = tac
			broadcastPLMNItem := supportedTAItem.BroadcastPLMNList.List[j]
			if broadcastPLMNItem.PLMNIdentity == nil || broadcastPLMNItem.TAISliceSupportList == nil {
				continue
			}
			plmnId := ngapConvert.PlmnIdToModels(*broadcastPLMNItem.PLMNIdentity)
			supportedTAI.Tai.PlmnId = &plmnId
			capOfSNssaiList := cap(supportedTAI.SNssaiList)
			for k := 0; k < len(broadcastPLMNItem.TAISliceSupportList.List); k++ {
				tAISliceSupportItem := broadcastPLMNItem.TAISliceSupportList.List[k]
				if len(supportedTAI.SNssaiList) < capOfSNssaiList {
					if tAISliceSupportItem.SNSSAI != nil {
						supportedTAI.SNssaiList = append(
							supportedTAI.SNssaiList,
							ngapConvert.SNssaiToModels(*tAISliceSupportItem.SNSSAI),
						)
					}
				} else {
					break
				}
			}
			ran.Log.Tracef("PLMN_ID[MCC:%s MNC:%s] TAC[%s]", plmnId.Mcc, plmnId.Mnc, tac)
			if len(ran.SupportedTAList) < capOfSupportTai {
				ran.SupportedTAList = append(ran.SupportedTAList, supportedTAI)
			} else {
				break
			}
		}
	}

	if len(ran.SupportedTAList) == 0 {
		ran.Log.Warn("NG-Setup failure: No supported TA exist in NG-Setup request")
		cause.Choice = &ngapType.CauseMisc{
			Value: ngapType.CauseMiscPresentUnspecified,
		}
	} else {
		var found bool
		for i, tai := range ran.SupportedTAList {
			if context.InTaiList(tai.Tai, context.GetSelf().SupportTaiLists) {
				ran.Log.Tracef("SERVED_TAI_INDEX[%d]", i)
				found = true
				break
			}
		}
		if !found {
			ran.Log.Warn("NG-Setup failure: Cannot find Served TAI in AMF")
			cause.Choice = &ngapType.CauseMisc{
				Value: ngapType.CauseMiscPresentUnknownPLMNOrSNPN,
			}
		}
	}
	var criticalityDiagnostics ngapType.CriticalityDiagnostics
	if iesCriticalityDiagnostics != nil && len(iesCriticalityDiagnostics.List) > 0 {
		procedureCode := ngapProcedure.ProcedureCodeNGSetup
		triggeringMessage := ngapType.TriggeringMessagePresentInitiatingMessage
		procedureCriticality := ngapType.CriticalityPresentNotify
		criticalityDiagnostics = buildCriticalityDiagnostics(
			&procedureCode,
			&triggeringMessage,
			&procedureCriticality,
			iesCriticalityDiagnostics,
		)
	}
	if cause.Choice == nil {
		ngap_message.SendNGSetupResponse(ran, &criticalityDiagnostics)
	} else {
		ngap_message.SendNGSetupFailure(ran, cause, &criticalityDiagnostics)
	}
}

func handleUplinkNASTransportMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	nASPDU *ngapType.NASPDU,
	userLocationInformation *ngapType.UserLocationInformation,
) {
	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Error(err)
		}
		ran.Log.Errorf("No UE Context of RanUe with RANUENGAPID[%d] AMFUENGAPID[%d] ",
			ranUe.RanUeNgapId, ranUe.AmfUeNgapId)
		return
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	amf_nas.HandleNAS(ranUe, ngapProcedure.ProcedureCodeUplinkNASTransport, nASPDU.Value, false)
}

func handleNGResetMain(ran *context.AmfRan,
	cause *ngapType.Cause,
	resetType *ngapType.ResetType,
) {
	releaseCause := ngapCause(ngap_message.CauseChoiceMisc, ngapType.CauseMiscPresentUnspecified)
	if cause != nil {
		releaseCause = ngapCause(printAndGetCause(ran, cause))
	}

	var anReleases []*localAnRelease
	switch choice := resetType.Choice.(type) {
	case *ngapType.ResetAll:
		ran.Log.Trace("ResetType Present: NG Interface")
		ran.RanUeList.Range(func(_, value interface{}) bool {
			if anRelease := newLocalAnRelease(ran, value.(*context.RanUe), releaseCause); anRelease != nil {
				anReleases = append(anReleases, anRelease)
			}
			return true
		})
		completeUeContextReleases(ran)
		ran.RemoveAllRanUe(false)
		ngap_message.SendNGResetAcknowledge(ran, nil, nil)
	case *ngapType.UEAssociatedLogicalNGConnectionList:
		ran.Log.Trace("ResetType Present: Part of NG Interface")

		partOfNGInterface := choice

		var ranUe *context.RanUe

		for _, ueAssociatedLogicalNGConnectionItem := range partOfNGInterface.List {
			if ueAssociatedLogicalNGConnectionItem.AMFUENGAPID != nil {
				ran.Log.Tracef("AmfUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.AMFUENGAPID.Value)
				ranUe = ran.FindRanUeByAmfUeNgapID(ueAssociatedLogicalNGConnectionItem.AMFUENGAPID.Value)
			} else if ueAssociatedLogicalNGConnectionItem.RANUENGAPID != nil {
				ran.Log.Tracef("RanUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.RANUENGAPID.Value)
				ranUe = ran.RanUeFindByRanUeNgapID(ueAssociatedLogicalNGConnectionItem.RANUENGAPID.Value)
			}

			if ranUe == nil {
				ran.Log.Warn("Cannot not find UE Context")
				if ueAssociatedLogicalNGConnectionItem.AMFUENGAPID != nil {
					ran.Log.Warnf("AmfUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.AMFUENGAPID.Value)
				}
				if ueAssociatedLogicalNGConnectionItem.RANUENGAPID != nil {
					ran.Log.Warnf("RanUeNgapID[%d]", ueAssociatedLogicalNGConnectionItem.RANUENGAPID.Value)
				}
			}

			if ranUe == nil {
				continue
			}
			if anRelease := newLocalAnRelease(ran, ranUe, releaseCause); anRelease != nil {
				anReleases = append(anReleases, anRelease)
			}
			if !completeUeContextRelease(ran, ranUe) {
				if err := ranUe.Remove(); err != nil {
					ran.Log.Error(err.Error())
				}
			}
		}
		ngap_message.SendNGResetAcknowledge(ran, partOfNGInterface, nil)
	default:
		ran.Log.Warnf("Invalid ResetType[%T]", resetType.Choice)
	}

	// The SMFs are told after the NG RESET ACKNOWLEDGE, each UE on a goroutine of its own: NG RESET is
	// handled with the other non-UE-associated messages, which the SMFs' answers must not hold up.
	for _, anRelease := range anReleases {
		go func() {
			defer func() {
				if p := recover(); p != nil {
					anRelease.log.Errorf("panic: %v\n%s", p, string(debug.Stack()))
				}
			}()
			anRelease.deactivateUpConnections()
		}()
	}
}

func handleNGResetAcknowledgeMain(ran *context.AmfRan,
	uEAssociatedLogicalNGConnectionList *ngapType.UEAssociatedLogicalNGConnectionList,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if uEAssociatedLogicalNGConnectionList != nil {
		ran.Log.Tracef("%d UE association(s) has been reset", len(uEAssociatedLogicalNGConnectionList.List))
		for i, item := range uEAssociatedLogicalNGConnectionList.List {
			if item.AMFUENGAPID != nil && item.RANUENGAPID != nil {
				ran.Log.Tracef("%d: AmfUeNgapID[%d] RanUeNgapID[%d]", i+1, item.AMFUENGAPID.Value, item.RANUENGAPID.Value)
			} else if item.AMFUENGAPID != nil {
				ran.Log.Tracef("%d: AmfUeNgapID[%d] RanUeNgapID[-1]", i+1, item.AMFUENGAPID.Value)
			} else if item.RANUENGAPID != nil {
				ran.Log.Tracef("%d: AmfUeNgapID[-1] RanUeNgapID[%d]", i+1, item.RANUENGAPID.Value)
			}
		}
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func handleUEContextReleaseCompleteMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	userLocationInformation *ngapType.UserLocationInformation,
	infoOnRecommendedCellsAndRANNodesForPaging *ngapType.InfoOnRecommendedCellsAndRANNodesForPaging,
	pDUSessionResourceList *ngapType.PDUSessionResourceListCxtRelCpl,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ranUe == nil {
		ran.Log.Error("ranUe is nil")
		return
	}

	// TS 38.413 8.3.3 / 10.4: the UE Context Release Complete answers a UE
	// Context Release Command. Without an outstanding command the message does
	// not name any release this AMF started, so it must not tear the
	// connection down.
	if !ranUe.ReleasePending {
		ranUe.Log.Warnf("Ignore UE Context Release Complete (no release command was sent)")
		return
	}
	ranUe.ReleasePending = false

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}
	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ran.Log.Infof("Release UE Context : RanUe[AmfUeNgapId: %d]", ranUe.AmfUeNgapId)
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorln(err.Error())
		}
		return
	}
	// TODO: AMF shall, if supported, store it and may use it for subsequent paging
	if infoOnRecommendedCellsAndRANNodesForPaging != nil {
		amfUe.InfoOnRecommendedCellsAndRanNodesForPaging = new(context.InfoOnRecommendedCellsAndRanNodesForPaging)

		recommendedCells := &amfUe.InfoOnRecommendedCellsAndRanNodesForPaging.RecommendedCells
		for _, item := range infoOnRecommendedCellsAndRANNodesForPaging.RecommendedCellsForPaging.RecommendedCellList.List {
			recommendedCell := context.RecommendedCell{}

			switch cgi := item.NGRANCGI.Choice.(type) {
			case *ngapType.NRCGI:
				recommendedCell.NgRanCGI.Present = context.NgRanCgiPresentNRCGI
				recommendedCell.NgRanCGI.NRCGI = new(models.Ncgi)
				plmnID := ngapConvert.PlmnIdToModels(*cgi.PLMNIdentity)
				recommendedCell.NgRanCGI.NRCGI.PlmnId = &plmnID
				recommendedCell.NgRanCGI.NRCGI.NrCellId = ngapConvert.BitStringToHex(&cgi.NRCellIdentity.Value)
			case *ngapType.EUTRACGI:
				recommendedCell.NgRanCGI.Present = context.NgRanCgiPresentEUTRACGI
				recommendedCell.NgRanCGI.EUTRACGI = new(models.Ecgi)
				plmnID := ngapConvert.PlmnIdToModels(*cgi.PLMNIdentity)
				recommendedCell.NgRanCGI.EUTRACGI.PlmnId = &plmnID
				recommendedCell.NgRanCGI.EUTRACGI.EutraCellId = ngapConvert.BitStringToHex(
					&cgi.EUTRACellIdentity.Value)
			}

			if item.TimeStayedInCell != nil {
				recommendedCell.TimeStayedInCell = new(int64)
				*recommendedCell.TimeStayedInCell = *item.TimeStayedInCell
			}

			*recommendedCells = append(*recommendedCells, recommendedCell)
		}

		recommendedRanNodes := &amfUe.InfoOnRecommendedCellsAndRanNodesForPaging.RecommendedRanNodes
		ranNodeList := infoOnRecommendedCellsAndRANNodesForPaging.RecommendRANNodesForPaging.RecommendedRANNodeList.List
		for _, item := range ranNodeList {
			recommendedRanNode := context.RecommendRanNode{}

			switch target := item.AMFPagingTarget.Choice.(type) {
			case *ngapType.GlobalRANNodeID:
				recommendedRanNode.Present = context.RecommendRanNodePresentRanNode
				recommendedRanNode.GlobalRanNodeId = new(models.GlobalRanNodeId)
				*recommendedRanNode.GlobalRanNodeId = ngapConvert.RanIdToModels(*target)
			case *ngapType.TAI:
				recommendedRanNode.Present = context.RecommendRanNodePresentTAI
				tai := ngapConvert.TaiToModels(*target)
				recommendedRanNode.Tai = &tai
			}
			*recommendedRanNodes = append(*recommendedRanNodes, recommendedRanNode)
		}
	}

	// for each pduSessionID invoke Nsmf_PDUSession_UpdateSMContext Request
	var cause context.CauseAll
	if tmp, exist := amfUe.ReleaseCause[ran.AnType]; exist {
		cause = *tmp
	}
	state := amfUe.State[ran.AnType]
	if state == nil {
		ranUe.Log.Warnf("UE state is nil (accessType=%q); skip GMM-Registered branch", ran.AnType)
	} else if state.Is(context.Registered) {
		ranUe.Log.Info("Release Ue Context in GMM-Registered")
		// If this release cause by handover, no needs deactivate CN tunnel
		if cause.NgapCause != nil && pDUSessionResourceList != nil {
			for _, pduSessionReourceItem := range pDUSessionResourceList.List {
				pduSessionID := int32(pduSessionReourceItem.PDUSessionID.Value)
				smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
				if !ok {
					ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
					// TODO: Check if doing error handling here
					continue
				}
				response, _, _, err := consumer.GetConsumer().SendUpdateSmContextDeactivateUpCnxState(
					&amfUe.Location, smContext, cause)
				if err != nil {
					ran.Log.Errorf("Send Update SmContextDeactivate UpCnxState Error[%s]", err.Error())
				} else if response == nil {
					ran.Log.Errorln("Send Update SmContextDeactivate UpCnxState Error")
				}
			}
		}
	}

	// TODO: stop timer and release RanUe context
	// Remove UE N2 Connection
	delete(amfUe.ReleaseCause, ran.AnType)
	switch ranUe.ReleaseAction {
	case context.UeContextN2NormalRelease:
		ran.Log.Infof("Release UE[%s] Context : N2 Connection Release", amfUe.Supi)
		// amfUe.DetachRanUe(ran.AnType, ranUe)
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorln(err.Error())
		}
	case context.UeContextReleaseUeContext:
		ran.Log.Infof("Release UE[%s] Context : Release Ue Context", amfUe.Supi)
		func() {
			// Deferred so that a panic recovered by the worker does not leave the lock held.
			amfUe.Lock.Lock()
			defer amfUe.Lock.Unlock()
			// completeUeContextRelease may have removed the AmfUe for a local
			// release of this connection while this handler waited for the lock.
			if ranUe.GetAmfUe() == amfUe {
				gmm_common.RemoveAmfUe(amfUe, false)
			} else {
				ran.Log.Infof("Release UE[%s] Context : already released", amfUe.Supi)
			}
		}()
	case context.UeContextReleaseHandover:
		ran.Log.Infof("Release UE[%s] Context : Release for Handover", amfUe.Supi)
		if ranUe.TargetUe == nil {
			// Not a handover source, so there is no target to attach: e.g. the
			// former target, released by a HANDOVER CANCEL that crossed its
			// HANDOVER NOTIFY. Release this RanUe only; a RanUe that is not the
			// UE's N2 connection must not detach the one that is.
			ranUe.Log.Warnln("TargetUe is nil, release RanUe without a handover target")
			context.DetachSourceUeTargetUe(ranUe)
			if amfUe.GetRanUe(ran.AnType) != ranUe {
				ranUe.DetachAmfUe()
			}
			if err := ranUe.Remove(); err != nil {
				ran.Log.Errorln(err.Error())
			}
			return
		}
		// TODO: it's a workaround, need to fix it.
		targetRanUe := context.GetSelf().RanUeFindByAmfUeNgapID(ranUe.TargetUe.AmfUeNgapId)

		context.DetachSourceUeTargetUe(ranUe)
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorln(err.Error())
		}
		if targetRanUe == nil {
			ranUe.Log.Errorln("Target RanUe is nil, cannot attach the handover target")
			return
		}
		gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(amfUe, targetRanUe)
		// Todo: remove indirect tunnel
	default:
		ran.Log.Errorf("Invalid Release Action[%d]", ranUe.ReleaseAction)
	}
}

func handlePDUSessionResourceReleaseResponseMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	pDUSessionResourceReleasedList *ngapType.PDUSessionResourceReleasedListRelRes,
	userLocationInformation *ngapType.UserLocationInformation,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ranUe == nil {
		ran.Log.Error("ranUe is nil")
		return
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ranUe.Log.Error("amfUe is nil")
		return
	}
	if pDUSessionResourceReleasedList != nil {
		ranUe.Log.Infof("Send PDUSessionResourceReleaseResponseTransfer to SMF")

		for _, item := range pDUSessionResourceReleasedList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceReleaseResponseTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				// TODO: Check if NAS (PDU Session Release Complete) comes before PDUSesstionResourceRelease
				ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				// TODO: Check if doing error handling here
				continue
			}

			_, responseErr, problemDetail, err := consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PDU_RES_REL_RSP, transfer)
			// TODO: error handling
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceReleaseResponse] Error: %+v", err)
			} else if responseErr != nil && responseErr.JsonData.Error != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceReleaseResponse] Error: %+v",
					responseErr.JsonData.Error.Cause)
			} else if problemDetail != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceReleaseResponse] Failed: %+v", problemDetail)
			}
		}
	}
}

func handleUERadioCapabilityCheckResponseMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	// TODO: handle iMSVoiceSupportIndicator

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func handleLocationReportingFailureIndicationMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	cause *ngapType.Cause,
) {
	if cause != nil {
		printAndGetCause(ran, cause)
	}
}

func handleInitialUEMessageMain(ran *context.AmfRan,
	encodedMessage []byte,
	rANUENGAPID *ngapType.RANUENGAPID,
	nASPDU *ngapType.NASPDU,
	userLocationInformation *ngapType.UserLocationInformation,
	rRCEstablishmentCause *ngapType.RRCEstablishmentCause,
	fiveGSTMSI *ngapType.FiveGSTMSI,
	uEContextRequest *ngapType.UEContextRequest,
) {
	ranUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
	if ranUe != nil {
		// An existing connection has this RAN UE NGAP ID: it is released locally below.
		deactivateUpConnections(ran, ranUe, ngapCause(ngap_message.CauseChoiceMisc, ngapType.CauseMiscPresentUnspecified))
	}
	if ranUe != nil && !completeUeContextRelease(ran, ranUe) {
		amfUe := ranUe.GetAmfUe()
		if amfUe != nil {
			// The fact that an amfUe having N2 connection (ranUE) is receiving
			// an Initial UE Message indicates there is something wrong,
			// so the ranUe with wrong RAN-UE-NGAP-IP should be cleared and detached from the amfUe.
			gmm_common.StopAll5GSMMTimers(amfUe)
			amfUe.DetachRanUe(ran.AnType, ranUe)
			ranUe.DetachAmfUe()
		}
		err := ranUe.Remove()
		if err != nil {
			ran.Log.Errorln(err.Error())
		}
	}

	var err error
	ranUe, err = ran.NewRanUe(rANUENGAPID.Value)
	if err != nil {
		ran.Log.Errorf("NewRanUe Error: %+v", err)
	}
	ran.Log.Debugf("New RanUe [RanUeNgapID: %d]", ranUe.RanUeNgapId)

	// Try to get identity from 5G-S-TMSI IE first; if not available, try to get identity from the plain NAS.
	var id, idType string
	var gmmMessage nas_message.Message
	var nasMsgType, regReqType uint8
	// Get nasMsgType to send corresponding NAS reject to UE when amfUe is not found.
	nasMsg, err := nas_security.DecodePlainNasNoIntegrityCheck(nASPDU.Value)
	if err == nil && nasMsg != nil {
		gmmMessage = nasMsg
		nasMsgType = uint8(gmmMessage.MsgType())
		if registrationRequest, ok := gmmMessage.(*nas_message.RegReq); ok &&
			registrationRequest.RegType5GS != nil {
			regReqType = gmm_common.RegistrationType(registrationRequest.RegType5GS.Value)
		}
	}

	if err != nil && plainMessageType(nASPDU.Value) == nas_message.MsgTypeRegReq {
		// TS 24.501 5.5.1.2.8 b), 5.5.1.3.8 b): a REGISTRATION REQUEST with a protocol error is rejected
		ranUe.Log.Warnf("Registration Request with a protocol error (%v); send Registration Reject "+
			"[Invalid Mandatory Information]", err)
		gmm_message.SendRegistrationReject(ranUe, ie.Cause5GMM_InvalidMandatoryInfo, "")
		ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextN2NormalRelease,
			ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
		return
	}

	if fiveGSTMSI != nil {
		// <5G-S-TMSI> := <AMF Set ID><AMF Pointer><5G-TMSI>
		// GUAMI := <MCC><MNC><AMF Region ID><AMF Set ID><AMF Pointer>
		// 5G-GUTI := <GUAMI><5G-TMSI>
		amfSetPtrID := hex.EncodeToString([]byte{
			fiveGSTMSI.AMFSetID.Value.Bytes[0],
			(fiveGSTMSI.AMFSetID.Value.Bytes[1] & 0xc0) | (fiveGSTMSI.AMFPointer.Value.Bytes[0] >> 2),
		})
		tmsi := hex.EncodeToString(fiveGSTMSI.FiveGTMSI.Value)

		id = amfSetPtrID + tmsi
		idType = nasIDType5GSTMSI
		ranUe.Log.Infof("Find 5G-S-TMSI [%q] in InitialUEMessage", id)
	} else if id, idType, err = amf_nas.GetNas5GSMobileIdentity(gmmMessage); err == nil &&
		(regReqType == ie.RegType_InitialReg || idType == nasIDType5GGUTI || idType == nasIDType5GSTMSI) {
		// TS 38.413 9.2.5.1: the NGAP 5G-S-TMSI IE is optional (0..1). When it is
		// absent, a REGISTRATION REQUEST is identified by its 5G-GUTI (TS 24.501
		// 5.5.1.3.2) and a SERVICE REQUEST by its 5G-S-TMSI; whether the found UE
		// context is attached is decided below by the NAS MAC. A non-initial SUCI,
		// another initial NAS message or a ciphered one still gets ERROR INDICATION.
		ran.Log.Infof("5GSMobileIdentity [%q:%q] from NAS PDU", idType, id)
	} else {
		// Neither the NGAP 5G-S-TMSI IE nor a usable NAS identity is present.
		var iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList
		ranUe.Log.Warnf("Missing 5G-S-TMSI IE in InitialUEMessage; send ErrorIndication")
		item := buildCriticalityDiagnosticsIEItem(ngapType.CriticalityPresentReject,
			ngapType.ProtocolIEIDFiveGSTMSI, ngapType.TypeOfErrorPresentMissing)
		iesCriticalityDiagnostics.List = append(iesCriticalityDiagnostics.List, item)
		sendErrorMessage(ran, nil, rANUENGAPID, iesCriticalityDiagnostics)

		ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextN2NormalRelease,
			ngap_message.CauseChoiceProtocol, ngapType.CauseProtocolPresentUnspecified)
		return
	}

	// A 5G-GUTI from the NAS cannot be authenticated before an AmfUe is
	// selected, so for a non-initial registration look up the context found by
	// the GUTI and let NAS integrity protection prove ownership. An initial
	// registration named by a NAS 5G-GUTI is still never attached to the found
	// context; it is handled below like one that fails the integrity check.
	isInvalidGUTI := (idType == nasIDType5GGUTI && regReqType == ie.RegType_InitialReg)
	amfUe, ok := findAmfUe(ran, id, idType)
	if ok && amfUe.SecurityContextAvailable && (isInvalidGUTI ||
		!initialNasMacVerified(ranUe, amfUe, ran.AnType, nASPDU.Value)) {
		// The security-header bit is not proof of ownership. A plain message, or one
		// whose MAC fails against the found 5G NAS security context, is never attached
		// to that context: that would let it restart authentication/T3560 for, cancel
		// the paging of, or deregister the established context. TS 24.501 4.4.4.3
		// still requires the message to be processed.
		switch nasMsgType {
		case uint8(nas_message.MsgTypeRegReq):
			// Authenticated on a new UE context. The registration continues on the found
			// context only once the UE has authenticated as its subscriber (see
			// gmm.continueOnStoredContext), so a sender that cannot leaves it unchanged.
			ranUe.Log.Infof("Authenticate registration for AmfUe found by %q on a new UE context", idType)
			newAmfUe := context.GetSelf().NewAmfUe("")
			newAmfUe.AuthenticatingFor = amfUe
			// A periodic REGISTRATION REQUEST may omit the UE security capability (TS 24.501 8.2.6.4).
			newAmfUe.UESecurityCapability = amfUe.UESecurityCapability
			gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(newAmfUe, ranUe)
		case uint8(nas_message.MsgTypeSvcReq):
			// SERVICE REJECT #9; the 5GMM and 5G NAS security contexts stay unchanged.
			ranUe.Log.Warnf("Service Request failed the integrity check for AmfUe found by %q", idType)
			gmm_message.SendServiceReject(ranUe, nil, ie.Cause5GMM_UEIdCannotBeDerivedByTheNw)
			ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextN2NormalRelease,
				ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
			return
		default:
			// A DEREGISTRATION REQUEST is ignored and the UE stays registered; no other
			// initial NAS message is processed without integrity protection.
			ranUe.Log.Warnf("Ignore initial NAS message [type %d] that failed the integrity check for AmfUe found by %q",
				nasMsgType, idType)
			ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextN2NormalRelease,
				ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
			return
		}
	} else if ok && !isInvalidGUTI {
		// TODO: invoke Namf_Communication_UEContextTransfer if serving AMF has changed since
		// last Registration Request procedure
		// Described in TS 23.502 4.2.2.2.2 step 4 (without UDSF deployment)
		ranUe.Log.Infof("find AmfUe [%q:%q]", idType, id)
		// TODO: Redesign overlapping ongoing procedures before narrowing this to SMC-vs-N2 handover.
		if procedure := amfUe.OnGoing(ran.AnType).Procedure; procedure == context.OnGoingProcedureN2Handover {
			ranUe.Log.Warn("Reject InitialUEMessage because N2 handover is ongoing")
			gmm_message.SendRegistrationReject(ranUe, ie.Cause5GMM_Congestion, "")
			ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextN2NormalRelease,
				ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
			return
		}
		ranUe.Log.Debugf("AmfUe Attach RanUe [RanUeNgapID: %d]", ranUe.RanUeNgapId)
		ranUe.SetHoldingAmfUe(amfUe)
	} else if regReqType != ie.RegType_InitialReg {
		if regReqType == ie.RegType_PeriodicRegUpdating ||
			regReqType == ie.RegType_MobilityRegUpdating {
			gmm_message.SendRegistrationReject(
				ranUe, ie.Cause5GMM_ImplicitlyDeregistered, "")
			ranUe.Log.Warn("Send RegistrationReject [Cause5GMMImplicitlyDeregistered]")
		} else if nasMsgType == uint8(nas_message.MsgTypeSvcReq) {
			gmm_message.SendServiceReject(
				ranUe, nil, ie.Cause5GMM_ImplicitlyDeregistered)
			ranUe.Log.Warn("Send ServiceReject [Cause5GMMImplicitlyDeregistered]")
		}

		ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextN2NormalRelease,
			ngap_message.CauseChoiceNas, ngapType.CauseNasPresentNormalRelease)
		return
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	if rRCEstablishmentCause != nil {
		ranUe.Log.Tracef("[Initial UE Message] RRC Establishment Cause[%d]", rRCEstablishmentCause.Value)
		ranUe.RRCEstablishmentCause = strconv.Itoa(int(rRCEstablishmentCause.Value))
	}

	if uEContextRequest != nil {
		ran.Log.Debug("Trigger initial Context Setup procedure")
		ranUe.UeContextRequest = true
		// TODO: Trigger Initial Context Setup procedure
	} else {
		ranUe.UeContextRequest = factory.AmfConfig.Configuration.DefaultUECtxReq
	}

	// TS 23.502 4.2.2.2.3 step 6a Nnrf_NFDiscovery_Request (NF type, AMF Set)
	// if aMFSetID != nil {
	// TODO: This is a rerouted message
	// TS 38.413: AMF shall, if supported, use the IE as described in TS 23.502
	// }

	// ng-ran propagate allowedNssai in the rerouted initial ue message (TS 38.413 8.6.5)
	// TS 23.502 4.2.2.2.3 step 4a Nnssf_NSSelection_Get
	// if allowedNSSAI != nil {
	// TODO: AMF should use it as defined in TS 23.502
	// }

	ranUe.InitialUEMessage = append([]byte(nil), encodedMessage...)
	amf_nas.HandleNAS(ranUe, ngapProcedure.ProcedureCodeInitialUEMessage, nASPDU.Value, true)
}

// initialNasMacVerified reports whether an initial NAS message is integrity protected and its MAC
// verifies against the 5G NAS security context of amfUe. The check runs on a copy of the uplink
// NAS COUNT: HandleNAS decodes the message again and accepts its COUNT, once (TS 24.501 4.4.3.2).
func initialNasMacVerified(ranUe *context.RanUe, amfUe *context.AmfUe, anType models.AccessType, nasPdu []byte) bool {
	macVerified, err := nas_security.VerifyIntegrity(amfUe, anType, nasPdu, true)
	if err != nil {
		ranUe.Log.Infof("Initial NAS message not verified against the found UE context: %v", err)
		return false
	}
	return macVerified
}

func findAmfUe(ran *context.AmfRan, id, idType string) (*context.AmfUe, bool) {
	var amfUe *context.AmfUe
	var ok bool

	amfSelf := context.GetSelf()
	servedGuami := amfSelf.ServedGuamiList[0]
	tmpRegionID, _, _ := ngapConvert.AmfIdToNgap(servedGuami.AmfId)

	switch idType {
	case "SUPI":
		ran.Log.Debugf("SUPI %s", id)
		amfUe, ok = amfSelf.AmfUeFindBySupi(id)
	case "SUCI":
		ran.Log.Debugf("SUCI %s", id)
		amfUe, ok = amfSelf.AmfUeFindBySuci(id)
	case nasIDType5GGUTI:
		ran.Log.Debugf("5G-GUTI %s", id)
		amfUe, ok = amfSelf.AmfUeFindByGuti(id)
	case nasIDType5GSTMSI:
		id = servedGuami.PlmnId.Mcc + servedGuami.PlmnId.Mnc + ngapConvert.BitStringToHex(&tmpRegionID) + id
		ran.Log.Debugf("5G-S-TMSI %s", id)
		amfUe, ok = amfSelf.AmfUeFindByGuti(id)
	}
	return amfUe, ok
}

func sendErrorMessage(ran *context.AmfRan, amfUeNgapId *ngapType.AMFUENGAPID, ranUeNgapId *ngapType.RANUENGAPID,
	iesCriticalityDiagnostics ngapType.CriticalityDiagnosticsIEList,
) {
	ran.Log.Trace("Has missing reject IE(s)")

	procedureCode := ngapProcedure.ProcedureCodeInitialUEMessage
	triggeringMessage := ngapType.TriggeringMessagePresentInitiatingMessage
	procedureCriticality := ngapType.CriticalityPresentIgnore
	criticalityDiagnostics := buildCriticalityDiagnostics(&procedureCode, &triggeringMessage, &procedureCriticality,
		&iesCriticalityDiagnostics)
	ngap_message.SendErrorIndication(ran, amfUeNgapId, ranUeNgapId, nil, &criticalityDiagnostics)
}

func handlePDUSessionResourceSetupResponseMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	pDUSessionResourceSetupResponseList *ngapType.PDUSessionResourceSetupListSURes,
	pDUSessionResourceFailedToSetupList *ngapType.PDUSessionResourceFailedToSetupListSURes,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ranUe == nil {
		ran.Log.Error("ranUe is nil")
		return
	}

	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ranUe.Log.Error("amfUe is nil")
		return
	}

	if pDUSessionResourceSetupResponseList != nil {
		ranUe.Log.Trace("Send PDUSessionResourceSetupResponseTransfer to SMF")

		for _, item := range pDUSessionResourceSetupResponseList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceSetupResponseTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Errorf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				continue
			}
			var err error
			smContext.ActivateUpCnx(ran, ranUe, func() bool {
				var errResponse *models.UpdateSmContextResponse400
				var problemDetail *models.ProblemDetails
				_, errResponse, problemDetail, err = consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
					models.Smf_PDUSess_N2SmInfoType_PDU_RES_SETUP_RSP, transfer)
				return err == nil && errResponse == nil && problemDetail == nil
			})
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceSetupResponseTransfer] Error: %+v", err)
			}
			// RAN initiated QoS Flow Mobility in subclause 5.2.2.3.7
			// if response != nil && response.BinaryDataN2SmInformation != nil {
			// TODO: n2SmInfo send to RAN
			// } else if response == nil {
			// TODO: error handling
			// }
		}
	}

	if pDUSessionResourceFailedToSetupList != nil {
		ranUe.Log.Trace("Send PDUSessionResourceSetupUnsuccessfulTransfer to SMF")

		for _, item := range pDUSessionResourceFailedToSetupList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceSetupUnsuccessfulTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Errorf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				continue
			}
			_, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PDU_RES_SETUP_FAIL, transfer)
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceSetupUnsuccessfulTransfer] Error: %+v", err)
			}

			// if response != nil && response.BinaryDataN2SmInformation != nil {
			// TODO: n2SmInfo send to RAN
			// } else if response == nil {
			// TODO: error handling
			// }
		}
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func handlePDUSessionResourceModifyResponseMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	pduSessionResourceModifyResponseList *ngapType.PDUSessionResourceModifyListModRes,
	pduSessionResourceFailedToModifyList *ngapType.PDUSessionResourceFailedToModifyListModRes,
	userLocationInformation *ngapType.UserLocationInformation,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ranUe == nil {
		ran.Log.Error("ranUe is nil")
		return
	}

	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ranUe.Log.Error("amfUe is nil")
		return
	}

	if pduSessionResourceModifyResponseList != nil {
		ranUe.Log.Trace("Send PDUSessionResourceModifyResponseTransfer to SMF")

		for _, item := range pduSessionResourceModifyResponseList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceModifyResponseTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Errorf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				continue
			}
			_, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PDU_RES_MOD_RSP, transfer)
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceModifyResponseTransfer] Error: %+v", err)
			}
			// if response != nil && response.BinaryDataN2SmInformation != nil {
			// TODO: n2SmInfo send to RAN
			// } else if response == nil {
			// TODO: error handling
			// }
		}
	}

	if pduSessionResourceFailedToModifyList != nil {
		ranUe.Log.Trace("Send PDUSessionResourceModifyUnsuccessfulTransfer to SMF")

		for _, item := range pduSessionResourceFailedToModifyList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceModifyUnsuccessfulTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Errorf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				continue
			}
			_, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PDU_RES_MOD_FAIL, transfer)
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceModifyUnsuccessfulTransfer] Error: %+v", err)
			}
			// if response != nil && response.BinaryDataN2SmInformation != nil {
			// TODO: n2SmInfo send to RAN
			// } else if response == nil {
			// TODO: error handling
			// }
		}
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func handlePDUSessionResourceNotifyMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	pDUSessionResourceNotifyList *ngapType.PDUSessionResourceNotifyList,
	pDUSessionResourceReleasedListNot *ngapType.PDUSessionResourceReleasedListNot,
	userLocationInformation *ngapType.UserLocationInformation,
) {
	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ranUe.Log.Error("amfUe is nil")
		return
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	if pDUSessionResourceNotifyList != nil {
		ranUe.Log.Infof("Send PDUSessionResourceNotifyTransfer to SMF")
		for _, item := range pDUSessionResourceNotifyList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceNotifyTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Errorf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				continue
			}
			response, errResponse, problemDetail, err := consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PDU_RES_NTY, transfer)
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceNotifyTransfer] Error: %+v", err)
			}

			if response != nil {
				responseData := response.JsonData
				n2Info := relatedContentBytes(response.BinaryDataN1SmMessage)
				n1Msg := relatedContentBytes(response.BinaryDataN2SmInformation)
				if n2Info != nil {
					switch responseData.N2SmInfoType {
					case models.Smf_PDUSess_N2SmInfoType_PDU_RES_MOD_REQ:
						ranUe.Log.Debugln("AMF Transfer NGAP PDU Resource Modify Req from SMF")
						var nasPdu []byte
						if n1Msg != nil {
							pduSessionId := uint8(pduSessionID)
							nasPdu, err = gmm_message.BuildDLNASTransport(amfUe, ran.AnType, ie.PayloadCntrType_N1SMInfo,
								n1Msg, pduSessionId, nil, nil, 0)
							if err != nil {
								ranUe.Log.Warnf("GMM Message build DL NAS Transport filaed: %v", err)
							}
						}
						list := ngapType.PDUSessionResourceModifyListModReq{}
						ngap_message.AppendPDUSessionResourceModifyListModReq(&list, pduSessionID, nasPdu, n2Info)
						ngap_message.SendPDUSessionResourceModifyRequest(ranUe, list)
					default:
					}
				}
			} else if errResponse != nil {
				errJSON := errResponse.JsonData
				n1Msg := relatedContentBytes(errResponse.BinaryDataN1SmMessage)
				ranUe.Log.Warnf("PDU Session Modification is rejected by SMF[pduSessionId:%d], Error[%s]\n",
					pduSessionID, errJSON.Error.Cause)
				if n1Msg != nil {
					gmm_message.SendDLNASTransport(
						ranUe, ie.PayloadCntrType_N1SMInfo,
						relatedContentBytes(errResponse.BinaryDataN1SmMessage),
						pduSessionID, 0, nil, 0)
				}
				// TODO: handle n2 info transfer
			} else if err != nil {
				return
			} else {
				// TODO: error handling
				ranUe.Log.Errorf("Failed to Update smContext[pduSessionID: %d], Error[%v]", pduSessionID, problemDetail)
				return
			}
		}
	}

	if pDUSessionResourceReleasedListNot != nil {
		ranUe.Log.Infof("Send PDUSessionResourceNotifyReleasedTransfer to SMF")
		for _, item := range pDUSessionResourceReleasedListNot.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceNotifyReleasedTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				// TODO: Check if doing error handling here
				continue
			}
			response, errResponse, problemDetail, err := consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PDU_RES_NTY_REL, transfer)
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceNotifyReleasedTransfer] Error: %+v", err)
			}
			if response != nil {
				responseData := response.JsonData
				n2Info := relatedContentBytes(response.BinaryDataN1SmMessage)
				n1Msg := relatedContentBytes(response.BinaryDataN2SmInformation)
				if n2Info != nil {
					if responseData.N2SmInfoType == models.Smf_PDUSess_N2SmInfoType_PDU_RES_REL_CMD {
						ranUe.Log.Debugln("AMF Transfer NGAP PDU Session Resource Rel Co from SMF")
						var nasPdu []byte
						if n1Msg != nil {
							nasPdu, err = gmm_message.BuildDLNASTransport(
								amfUe, ran.AnType, ie.PayloadCntrType_N1SMInfo, n1Msg,
								uint8(pduSessionID), nil, nil, 0)
							if err != nil {
								ranUe.Log.Warnf("GMM Message build DL NAS Transport filaed: %v", err)
							}
						}
						list := ngapType.PDUSessionResourceToReleaseListRelCmd{}
						ngap_message.AppendPDUSessionResourceToReleaseListRelCmd(&list, pduSessionID, n2Info)
						ngap_message.SendPDUSessionResourceReleaseCommand(ranUe, nasPdu, list)
					}
				}
			} else if errResponse != nil {
				errJSON := errResponse.JsonData
				n1Msg := relatedContentBytes(errResponse.BinaryDataN1SmMessage)
				ranUe.Log.Warnf("PDU Session Release is rejected by SMF[pduSessionID:%d], Error[%s]\n",
					pduSessionID, errJSON.Error.Cause)
				if n1Msg != nil {
					gmm_message.SendDLNASTransport(
						ranUe, ie.PayloadCntrType_N1SMInfo,
						relatedContentBytes(errResponse.BinaryDataN1SmMessage),
						pduSessionID, 0, nil, 0)
				}
			} else if err != nil {
				return
			} else {
				// TODO: error handling
				ranUe.Log.Errorf("Failed to Update smContext[pduSessionID: %d], Error[%v]", pduSessionID, problemDetail)
				return
			}
		}
	}
}

func handlePDUSessionResourceModifyIndicationMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	pduSessionResourceModifyIndicationList *ngapType.PDUSessionResourceModifyListModInd,
) {
	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ran.Log.Error("AmfUe is nil")
		return
	}

	pduSessionResourceModifyListModCfm := ngapType.PDUSessionResourceModifyListModCfm{}
	pduSessionResourceFailedToModifyListModCfm := ngapType.PDUSessionResourceFailedToModifyListModCfm{}

	// TS 38.413 §8.2.5.2: the confirm reports the result for each indicated PDU
	// session. When the SMF provides no transfer, the AMF reports the failure.
	reportFailedToModify := func(pduSessionID int32, cause *ngapType.Cause) {
		transfer, err := ngap_message.BuildPDUSessionResourceModifyIndicationUnsuccessfulTransfer(cause)
		if err != nil {
			ranUe.Log.Errorf("Build PDUSessionResourceModifyIndicationUnsuccessfulTransfer error: %+v", err)
			return
		}
		ngap_message.AppendPDUSessionResourceFailedToModifyListModCfm(
			&pduSessionResourceFailedToModifyListModCfm, int64(pduSessionID), transfer)
	}

	if pduSessionResourceModifyIndicationList != nil {
		ran.Log.Infof("Send PDUSessionResourceModifyIndicationTransfer to SMF")
		for _, item := range pduSessionResourceModifyIndicationList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceModifyIndicationTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				reportFailedToModify(pduSessionID, &ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
					Value: ngapType.CauseRadioNetworkPresentUnknownPDUSessionID,
				}})
				continue
			}
			response, errResponse, _, err := consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PDU_RES_MOD_IND, transfer)
			if err != nil {
				ran.Log.Errorf("SendUpdateSmContextN2Info Error:\n%s", err.Error())
			}

			if response != nil && response.BinaryDataN2SmInformation != nil {
				ngap_message.AppendPDUSessionResourceModifyListModCfm(
					&pduSessionResourceModifyListModCfm,
					int64(pduSessionID), relatedContentBytes(response.BinaryDataN2SmInformation))
			} else if errResponse != nil && errResponse.BinaryDataN2SmInformation != nil {
				ngap_message.AppendPDUSessionResourceFailedToModifyListModCfm(
					&pduSessionResourceFailedToModifyListModCfm,
					int64(pduSessionID), relatedContentBytes(errResponse.BinaryDataN2SmInformation))
			} else {
				ranUe.Log.Warnf("SMF returned no N2 SM information for PDU Session ID %d", pduSessionID)
				reportFailedToModify(pduSessionID, &ngapType.Cause{Choice: &ngapType.CauseMisc{
					Value: ngapType.CauseMiscPresentUnspecified,
				}})
			}
		}
	}

	ngap_message.SendPDUSessionResourceModifyConfirm(ranUe, pduSessionResourceModifyListModCfm,
		pduSessionResourceFailedToModifyListModCfm, nil)
}

func handleInitialContextSetupResponseMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	pDUSessionResourceSetupResponseList *ngapType.PDUSessionResourceSetupListCxtRes,
	pDUSessionResourceFailedToSetupList *ngapType.PDUSessionResourceFailedToSetupListCxtRes,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ranUe == nil {
		ran.Log.Error("ranUe is nil")
		return
	}

	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ran.Log.Error("amfUe is nil")
		return
	}

	ran.Log.Tracef("RanUeNgapID[%d] AmfUeNgapID[%d]", ranUe.RanUeNgapId, ranUe.AmfUeNgapId)

	// TS 38.413 8.3.1 / 10.4: the Initial Context Setup Response answers an
	// Initial Context Setup Request. A response without an outstanding
	// request (e.g. one injected before the AMF sends the request) must not
	// mark the context as set up, or the AMF stops sending the request.
	if !ranUe.TakeInitialContextSetupPending() {
		ranUe.Log.Warnf("Ignore unexpected Initial Context Setup Response (no request is pending)")
		return
	}
	ranUe.InitialContextSetup = true

	if pDUSessionResourceSetupResponseList != nil {
		ranUe.Log.Infof("Send PDUSessionResourceSetupResponseTransfer to SMF")

		for _, item := range pDUSessionResourceSetupResponseList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceSetupResponseTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				// TODO: Check if doing error handling here
				continue
			}
			var err error
			smContext.ActivateUpCnx(ran, ranUe, func() bool {
				var errResponse *models.UpdateSmContextResponse400
				var problemDetail *models.ProblemDetails
				_, errResponse, problemDetail, err = consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
					models.Smf_PDUSess_N2SmInfoType_PDU_RES_SETUP_RSP, transfer)
				return err == nil && errResponse == nil && problemDetail == nil
			})
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceSetupResponseTransfer] Error: %+v", err)
			}
			// RAN initiated QoS Flow Mobility in subclause 5.2.2.3.7
			// if response != nil && response.BinaryDataN2SmInformation != nil {
			// TODO: n2SmInfo send to RAN
			// } else if response == nil {
			// TODO: error handling
			// }
		}
	}

	if pDUSessionResourceFailedToSetupList != nil {
		ranUe.Log.Infof("Send PDUSessionResourceSetupUnsuccessfulTransfer to SMF")

		for _, item := range pDUSessionResourceFailedToSetupList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceSetupUnsuccessfulTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				// TODO: Check if doing error handling here
				continue
			}
			_, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PDU_RES_SETUP_FAIL, transfer)
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceSetupUnsuccessfulTransfer] Error: %+v", err)
			}

			// if response != nil && response.BinaryDataN2SmInformation != nil {
			// TODO: n2SmInfo send to RAN
			// } else if response == nil {
			// TODO: error handling
			// }
		}
	}

	if ranUe.Ran.AnType == models.AccessType_NON_3_GPP_ACCESS {
		ngap_message.SendDownlinkNasTransport(ranUe, amfUe.RegistrationAcceptForNon3GPPAccess, nil)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func handleInitialContextSetupFailureMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	pDUSessionResourceFailedToSetupList *ngapType.PDUSessionResourceFailedToSetupListCxtFail,
	cause *ngapType.Cause,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if cause != nil {
		printAndGetCause(ran, cause)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	if ranUe == nil {
		ran.Log.Error("ranUe is nil")
		return
	}

	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ran.Log.Error("amfUe is nil")
		return
	}

	// TS 38.413 8.3.1 / 10.4: a failure without an outstanding request is a
	// local error and must not be applied to the context.
	if !ranUe.TakeInitialContextSetupPending() {
		ranUe.Log.Warnf("Ignore unexpected Initial Context Setup Failure (no request is pending)")
		return
	}

	if pDUSessionResourceFailedToSetupList != nil {
		ranUe.Log.Infof("Send PDUSessionResourceSetupUnsuccessfulTransfer to SMF")

		for _, item := range pDUSessionResourceFailedToSetupList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PDUSessionResourceSetupUnsuccessfulTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				// TODO: Check if doing error handling here
				continue
			}
			_, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2Info(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PDU_RES_SETUP_FAIL, transfer)
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextN2Info[PDUSessionResourceSetupUnsuccessfulTransfer] Error: %+v", err)
			}

			// if response != nil && response.BinaryDataN2SmInformation != nil {
			// TODO: n2SmInfo send to RAN
			// } else if response == nil {
			// TODO: error handling
			// }
		}
	}
}

func handleUEContextReleaseRequestMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	pDUSessionResourceList *ngapType.PDUSessionResourceListCxtRelReq,
	cause *ngapType.Cause,
) {
	causeGroup := ngap_message.CauseChoiceRadioNetwork
	causeValue := ngapType.CauseRadioNetworkPresentUnspecified
	if cause != nil {
		causeGroup, causeValue = printAndGetCause(ran, cause)
	}

	amfUe := ranUe.GetAmfUe()
	if amfUe != nil {
		if !isLatestAmfUe(amfUe) {
			amfUe.DetachRanUe(ran.AnType, ranUe)
			ranUe.DetachAmfUe()
			gmm_common.StopAll5GSMMTimers(amfUe)
			causeValue = ngapType.CauseRadioNetworkPresentReleaseDueToNgranGeneratedReason
			ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextReleaseUeContext, causeGroup, causeValue)
			return
		}
		// The source releases the UE before the target has answered the
		// HANDOVER REQUEST, so the handover cannot be executed: cancel it to
		// release the resources reserved in the target. Once the HANDOVER
		// COMMAND is sent, the UE may already be on its way to the target and a
		// HANDOVER NOTIFY can still complete the handover.
		if targetUe := ranUe.TargetUe; targetUe != nil && !targetUe.RanUeNgapIdAssigned &&
			amfUe.OnGoing(ran.AnType).Procedure == context.OnGoingProcedureN2Handover {
			ranUe.Log.Warn("UE context release requested during handover preparation: cancel the handover")
			cancelHandoverPreparation(amfUe, targetUe, ran.AnType)
		}
		gmm_common.StopAll5GSMMTimers(amfUe)
		causeAll := context.CauseAll{
			NgapCause: &models.NgApCause{
				Group: int32(causeGroup),
				Value: int32(causeValue),
			},
		}
		state := amfUe.State[ran.AnType]
		if state == nil {
			ranUe.Log.Warnf("UE state is nil (accessType=%q); treat as Non GMM-Registered", ran.AnType)
		} else if state.Is(context.Registered) {
			ranUe.Log.Info("Ue Context in GMM-Registered")
			if pDUSessionResourceList != nil {
				for _, pduSessionReourceItem := range pDUSessionResourceList.List {
					pduSessionID := int32(pduSessionReourceItem.PDUSessionID.Value)
					smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
					if !ok {
						ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
						// TODO: Check if doing error handling here
						continue
					}
					rsp, _, _, err := consumer.GetConsumer().SendUpdateSmContextDeactivateUpCnxState(
						&amfUe.Location, smContext, causeAll)
					if err != nil {
						ranUe.Log.Errorf("Send Update SmContextDeactivate UpCnxState Error[%s]", err.Error())
					} else if rsp == nil {
						ranUe.Log.Errorln("Send Update SmContextDeactivate UpCnxState Error")
					}
				}
			}
		} else {
			ranUe.Log.Info("Ue Context in Non GMM-Registered")
			amfUe.SmContextList.Range(func(key, value interface{}) bool {
				smContext := value.(*context.SmContext)
				detail, err := consumer.GetConsumer().SendReleaseSmContextRequest(amfUe, smContext, &causeAll, "", nil)
				if err != nil {
					ranUe.Log.Errorf("Send ReleaseSmContextRequest Error[%s]", err.Error())
				} else if detail != nil {
					ranUe.Log.Errorf("Send ReleaseSmContextRequeste Error[%s]", detail.Cause)
				}
				return true
			})
			ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextReleaseUeContext, causeGroup, causeValue)
			// TODO: start timer to release RanUe context
			return
		}
	}
	ngap_message.SendUEContextReleaseCommand(ranUe, context.UeContextN2NormalRelease, causeGroup, causeValue)
	// TODO: start timer to release RanUe context
}

func handleUEContextModificationResponseMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	rRCState *ngapType.RRCState,
	userLocationInformation *ngapType.UserLocationInformation,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if ranUe == nil {
		ran.Log.Error("ranUe is nil")
		return
	}

	if rRCState != nil {
		switch rRCState.Value {
		case ngapType.RRCStatePresentInactive:
			ranUe.Log.Trace("UE RRC State: Inactive")
		case ngapType.RRCStatePresentConnected:
			ranUe.Log.Trace("UE RRC State: Connected")
		}
	}

	if userLocationInformation != nil {
		ranUe.UpdateLocation(userLocationInformation)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func handleUEContextModificationFailureMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	cause *ngapType.Cause,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if cause != nil {
		printAndGetCause(ran, cause)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func handleRRCInactiveTransitionReportMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	rRCState *ngapType.RRCState,
	userLocationInformation *ngapType.UserLocationInformation,
) {
	if rRCState != nil {
		switch rRCState.Value {
		case ngapType.RRCStatePresentInactive:
			ran.Log.Trace("UE RRC State: Inactive")
		case ngapType.RRCStatePresentConnected:
			ran.Log.Trace("UE RRC State: Connected")
		}
	}
	ranUe.UpdateLocation(userLocationInformation)
}

func handleHandoverNotifyMain(ran *context.AmfRan,
	targetUe *context.RanUe,
	userLocationInformation *ngapType.UserLocationInformation,
) {
	targetUe.Log.Info("Handle Handover notification")

	// TS 38.413 8.4.3.2: HANDOVER NOTIFY completes one handover. If the target
	// already is the UE's N2 connection, the handover has been completed and a
	// repeated notify must not run the source release and the SMF completion
	// again.
	if amfUe := targetUe.GetAmfUe(); amfUe != nil && amfUe.GetRanUe(ran.AnType) == targetUe {
		targetUe.Log.Warn("Ignore HANDOVER NOTIFY: the handover is already completed")
		sendHandoverNotifyNotCompatible(ran, targetUe)
		return
	}

	if userLocationInformation != nil {
		targetUe.UpdateLocation(userLocationInformation)
	}
	amfUe := targetUe.GetAmfUe()
	if amfUe == nil {
		business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_NGAP_VALUE, utils.FailureMetric,
			business_metrics.HANDOVER_AMF_UE_MISSING_ERR, targetUe.HandOverStartTime)
		ran.Log.Error("AmfUe is nil")
		return
	}
	// TS 23.502 4.9.1.3.3 steps 1-5: the target sends HANDOVER NOTIFY once the
	// UE, moved by the HANDOVER COMMAND, has arrived. Without a HANDOVER COMMAND
	// for this target (no acknowledge yet, or the AMF answered the source with
	// HANDOVER PREPARATION FAILURE) the notify must not move the UE or release
	// the source.
	if !targetUe.HandoverCommandSent {
		targetUe.Log.Warn("Ignore HANDOVER NOTIFY: no HANDOVER COMMAND was sent for this target")
		sendHandoverNotifyNotCompatible(ran, targetUe)
		return
	}
	sourceUe := targetUe.SourceUe
	if sourceUe == nil && amfUe.GetRanUe(ran.AnType) != nil {
		// TODO: Send to S-AMF
		// Desciibed in (23.502 4.9.1.3.3) [conditional] 6a.Namf_Communication_N2InfoNotify.
		ran.Log.Error("N2 Handover between AMF has not been implemented yet")
		business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_NGAP_VALUE, utils.FailureMetric,
			business_metrics.HANDOVER_NOT_YET_IMPLEMENT_N2_HANDOVER_BETWEEN_AMF, targetUe.HandOverStartTime)
	} else {
		ran.Log.Info("Handle Handover notification Finshed")
		for _, pduSessionID := range targetUe.SuccessPduSessionId {
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				targetUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				// TODO: Check if doing error handling here
				continue
			}
			var err error
			smContext.ActivateUpCnx(ran, targetUe, func() bool {
				var errResponse *models.UpdateSmContextResponse400
				var problemDetail *models.ProblemDetails
				_, errResponse, problemDetail, err = consumer.GetConsumer().SendUpdateSmContextN2HandoverComplete(
					amfUe, smContext, "", nil)
				return err == nil && errResponse == nil && problemDetail == nil
			})
			if err != nil {
				ran.Log.Errorf("Send UpdateSmContextN2HandoverComplete Error[%s]", err.Error())
			}
		}

		business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_NGAP_VALUE,
			utils.SuccessMetric,
			business_metrics.HANDOVER_EMPTY_CAUSE, targetUe.HandOverStartTime)
		if sourceUe != nil {
			gmm_common.AttachRanUeToAmfUeAndReleaseOldHandover(amfUe, sourceUe, targetUe)
		} else {
			// TS 38.413 8.4.3.2 and TS 23.502 4.9.1.3.3 step 5: the UE has arrived
			// at the target. The source N2 connection was already released (e.g.
			// on TNGRELOCoverall expiry or loss of the source NG association) and
			// the UE has no other N2 connection: make the target the UE's N2
			// connection without releasing the source again.
			targetUe.Log.Info("Source NG-RAN connection already released: complete the handover at the target")
			gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(amfUe, targetUe)
			if amfUe.OnGoing(ran.AnType).Procedure == context.OnGoingProcedureN2Handover {
				amfUe.SetOnGoing(ran.AnType, &context.OnGoing{Procedure: context.OnGoingProcedureNothing})
			}
		}
	}

	// TODO: The UE initiates Mobility Registration Update procedure as described in clause 4.2.2.2.2.
}

// TS 23.502 4.9.1
func handlePathSwitchRequestMain(ran *context.AmfRan,
	rANUENGAPID *ngapType.RANUENGAPID,
	sourceAMFUENGAPID *ngapType.AMFUENGAPID,
	userLocationInformation *ngapType.UserLocationInformation,
	uESecurityCapabilities *ngapType.UESecurityCapabilities,
	pduSessionResourceToBeSwitchedInDLList *ngapType.PDUSessionResourceToBeSwitchedDLList,
	pduSessionResourceFailedToSetupList *ngapType.PDUSessionResourceFailedToSetupListPSReq,
) {
	xnHandoverStartTime := time.Now()
	business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_XN_VALUE,
		business_metrics.HANDOVER_EVENT_ATTEMPT_VALUE, business_metrics.HANDOVER_EMPTY_CAUSE, xnHandoverStartTime)
	business_metrics.IncrHoInProgressGauge(business_metrics.HANDOVER_TYPE_XN_VALUE)
	defer business_metrics.DecrHoInProgressGauge(business_metrics.HANDOVER_TYPE_XN_VALUE)

	// TS 38.413 8.4.4.3, 9.2.3.10: a PATH SWITCH REQUEST FAILURE lists the PDU sessions that it releases, here each
	// PDU session of the request once
	var pduSessionIDs []int64
	if pduSessionResourceToBeSwitchedInDLList != nil {
		for _, item := range pduSessionResourceToBeSwitchedInDLList.List {
			if !slices.Contains(pduSessionIDs, item.PDUSessionID.Value) {
				pduSessionIDs = append(pduSessionIDs, item.PDUSessionID.Value)
			}
		}
		// TS 38.413 8.4.4.4: several PDU Session ID IEs set to the same value
		if len(pduSessionIDs) < len(pduSessionResourceToBeSwitchedInDLList.List) {
			ran.Log.Errorf("PathSwitchRequest names a PDU Session ID more than once")
			cause := &ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentMultiplePDUSessionIDInstances,
			}}
			ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value,
				pathSwitchReleasedList(ran, pduSessionIDs, cause), nil,
				business_metrics.HANDOVER_PDU_SESSION_RES_REL_LIST_ERR, xnHandoverStartTime)
			return
		}
	}

	ranUe := context.GetSelf().RanUeFindByAmfUeNgapID(sourceAMFUENGAPID.Value)
	if ranUe == nil {
		ran.Log.Errorf("Cannot find UE from sourceAMfUeNgapID[%d]", sourceAMFUENGAPID.Value)
		cause := &ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
			Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
		}}
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value,
			pathSwitchReleasedList(ran, pduSessionIDs, cause), nil, business_metrics.HANDOVER_RAN_UE_MISSING_ERR,
			xnHandoverStartTime)
		return
	}

	ran.Log.Tracef("AmfUeNgapID[%d] RanUeNgapID[%d]", ranUe.AmfUeNgapId, ranUe.RanUeNgapId)

	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ranUe.Log.Error("AmfUe is nil")
		cause := &ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
			Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
		}}
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value,
			pathSwitchReleasedList(ran, pduSessionIDs, cause), nil, business_metrics.HANDOVER_AMF_UE_MISSING_ERR,
			xnHandoverStartTime)
		return
	}

	// TS 38.413 10.4: the source AMF UE NGAP ID must name the UE's NGAP association, not the target of an N2
	// handover that was not executed
	if amfUe.GetRanUe(ranUe.Ran.AnType) != ranUe {
		ranUe.Log.Errorf("sourceAMfUeNgapID[%d] is not the UE's NGAP association", sourceAMFUENGAPID.Value)
		cause := &ngapType.Cause{Choice: &ngapType.CauseProtocol{
			Value: ngapType.CauseProtocolPresentMessageNotCompatibleWithReceiverState,
		}}
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value,
			pathSwitchReleasedList(ran, pduSessionIDs, cause), nil, business_metrics.HANDOVER_RAN_UE_MISSING_ERR,
			xnHandoverStartTime)
		return
	}

	if existing, loaded := ran.RanUeList.Load(rANUENGAPID.Value); loaded && existing != ranUe {
		ranUe.Log.Errorf("RAN UE NGAP ID %d already occupied", rANUENGAPID.Value)
		if pduSessionResourceToBeSwitchedInDLList == nil {
			return
		}

		// Reject every requested session before asking the SMF to switch any path.
		transfer, err := ngapType.MarshalBinary(&ngapType.PathSwitchRequestUnsuccessfulTransfer{
			Cause: &ngapType.Cause{Choice: &ngapType.CauseProtocol{
				Value: ngapType.CauseProtocolPresentMessageNotCompatibleWithReceiverState,
			}},
		})
		if err != nil {
			ranUe.Log.Errorf("Marshal PathSwitchRequestUnsuccessfulTransfer failed: %v", err)
			return
		}

		released := &ngapType.PDUSessionResourceReleasedListPSFail{}
		for _, item := range pduSessionResourceToBeSwitchedInDLList.List {
			if item.PDUSessionID == nil {
				continue
			}
			released.List = append(released.List, ngapType.PDUSessionResourceReleasedItemPSFail{
				PDUSessionID:                          item.PDUSessionID,
				PathSwitchRequestUnsuccessfulTransfer: octetStringPointer(transfer),
			})
		}
		if len(released.List) == 0 {
			return
		}
		ngap_message.SendPathSwitchRequestFailure(
			ran,
			sourceAMFUENGAPID.Value,
			rANUENGAPID.Value,
			released,
			nil,
			business_metrics.HANDOVER_SWITCH_RAN_ERR,
			xnHandoverStartTime,
		)
		return
	}

	if amfUe.SecurityContextIsValid() {
		// Update NH
		amfUe.UpdateNH()
	} else {
		ranUe.Log.Errorf("No Security Context : SUPI[%s]", amfUe.Supi)
		cause := &ngapType.Cause{Choice: &ngapType.CauseMisc{Value: ngapType.CauseMiscPresentUnspecified}}
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value,
			pathSwitchReleasedList(ran, pduSessionIDs, cause), nil, business_metrics.HANDOVER_SECURITY_CONTEXT_MISSING_ERR,
			xnHandoverStartTime)
		return
	}

	if uESecurityCapabilities != nil {
		storedEA, storedIA := storedNRUESecurityCapability(amfUe)
		receivedEA, receivedIA := receivedNRUESecurityCapability(uESecurityCapabilities)
		if storedEA != receivedEA || storedIA != receivedIA {
			// TODO: Include E-UTRA capability once AmfUe stores it; current NGAP builders only preserve NR bits.
			ranUe.Log.Warnf("UESecurityCapabilities mismatch in PathSwitchRequest: "+
				"stored NR(EA=0x%02x, IA=0x%02x), received NR(EA=0x%02x, IA=0x%02x); "+
				"keep stored UE security capability",
				storedEA, storedIA, receivedEA, receivedIA)
		}
	}

	// TS 38.413 8.4.4: the target RAN assigns its RAN-UE-NGAP-ID in the
	// PATH SWITCH REQUEST, but the source RanUe keeps its old key until the
	// switch is committed. Overwriting the field here would make
	// SwitchToRan delete the new key from the source RAN list and leave the
	// old source key pointing at the moved UE (removable by a later NG Reset).
	ranUe.UpdateLocation(userLocationInformation)

	var pduSessionResourceSwitchedList ngapType.PDUSessionResourceSwitchedList
	var pduSessionResourceReleasedListPSAck ngapType.PDUSessionResourceReleasedListPSAck
	var pduSessionResourceReleasedListPSFail ngapType.PDUSessionResourceReleasedListPSFail

	var targetTai models.Tai

	if userLocationInformation != nil {
		switch location := userLocationInformation.Choice.(type) {
		case *ngapType.UserLocationInformationNR:
			if location.TAI != nil {
				targetTai = ngapConvert.TaiToModels(*location.TAI)
			}
		case *ngapType.UserLocationInformationEUTRA:
			if location.TAI != nil {
				targetTai = ngapConvert.TaiToModels(*location.TAI)
			}
		default:
			ran.Log.Warnf("UserLocationInformation choice is unsupported: %T", userLocationInformation.Choice)
		}
	}

	if pduSessionResourceToBeSwitchedInDLList != nil {
		ranUe.Log.Infof("Send PathSwitchRequestTransfer to SMF")
		for _, item := range pduSessionResourceToBeSwitchedInDLList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PathSwitchRequestTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				cause := &ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
					Value: ngapType.CauseRadioNetworkPresentUnknownPDUSessionID,
				}}
				pduSessionResourceReleasedListPSFail.List = append(pduSessionResourceReleasedListPSFail.List,
					pathSwitchReleasedItem(ran, int64(pduSessionID), cause))
				continue
			}
			// TS 23.502 4.9.1.2.2 step 7 filter un-supported S-NSSAI in Target TAI
			if isValidTai(targetTai) {
				if !amfUe.CheckSliceAvailabilityInTargetRan(smContext.Snssai(), ran, targetTai) {
					ranUe.Log.Warnf("Xn Handover Filter: PDU Session %d (S-NSSAI: %+v) "+
						"not supported in Target TAI %v. Rejecting Path Switch.",
						pduSessionID, smContext.Snssai(), targetTai.Tac)
					unsuccessfulTransfer := &ngapType.PathSwitchRequestUnsuccessfulTransfer{
						Cause: &ngapType.Cause{
							Choice: &ngapType.CauseTransport{
								Value: ngapType.CauseTransportPresentTransportResourceUnavailable,
							},
						},
					}
					transferBytes, err := ngapType.MarshalBinary(unsuccessfulTransfer)
					if err != nil {
						ranUe.Log.Errorf("Marshal PathSwitchRequestUnsuccessfulTransfer failed: %s", err.Error())
						continue
					}
					pduSessionResourceReleasedItem := ngapType.PDUSessionResourceReleasedItemPSFail{
						PDUSessionID:                          &ngapType.PDUSessionID{Value: int64(pduSessionID)},
						PathSwitchRequestUnsuccessfulTransfer: octetStringPointer(transferBytes),
					}
					pduSessionResourceReleasedListPSFail.List = append(pduSessionResourceReleasedListPSFail.List,
						pduSessionResourceReleasedItem)
					continue
				}
			} else {
				ranUe.Log.Warn("Target TAI is missing; skip proactive S-NSSAI filtering and rely on RAN/SMF failure handling")
			}
			// The path is switched to the target: ranUe is then at ran.
			var response *models.UpdateSmContextResponse200
			var errResponse *models.UpdateSmContextResponse400
			var problemDetail *models.ProblemDetails
			var err error
			smContext.ActivateUpCnx(ran, ranUe, func() bool {
				response, errResponse, problemDetail, err = consumer.GetConsumer().SendUpdateSmContextXnHandover(
					amfUe, smContext, models.Smf_PDUSess_N2SmInfoType_PATH_SWITCH_REQ, transfer)
				return err == nil && errResponse == nil && problemDetail == nil
			})
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextXnHandover[PathSwitchRequestTransfer] Error:\n%s", err.Error())
			}
			switched := response != nil && response.BinaryDataN2SmInformation != nil
			if switched {
				pduSessionResourceSwitchedItem := ngapType.PDUSessionResourceSwitchedItem{
					PDUSessionID: &ngapType.PDUSessionID{Value: int64(pduSessionID)},
					PathSwitchRequestAcknowledgeTransfer: octetStringPointer(
						relatedContentBytes(response.BinaryDataN2SmInformation),
					),
				}
				pduSessionResourceSwitchedList.List = append(pduSessionResourceSwitchedList.List, pduSessionResourceSwitchedItem)
			}
			if errResponse != nil && errResponse.BinaryDataN2SmInformation != nil {
				pduSessionResourceReleasedItem := ngapType.PDUSessionResourceReleasedItemPSFail{
					PDUSessionID: &ngapType.PDUSessionID{Value: int64(pduSessionID)},
					PathSwitchRequestUnsuccessfulTransfer: octetStringPointer(
						relatedContentBytes(errResponse.BinaryDataN2SmInformation),
					),
				}
				pduSessionResourceReleasedListPSFail.List = append(pduSessionResourceReleasedListPSFail.List,
					pduSessionResourceReleasedItem)
			} else if !switched {
				// The SMF answered without N2 SM information: the acknowledge lists it as released
				cause := &ngapType.Cause{Choice: &ngapType.CauseMisc{Value: ngapType.CauseMiscPresentUnspecified}}
				pduSessionResourceReleasedListPSFail.List = append(pduSessionResourceReleasedListPSFail.List,
					pathSwitchReleasedItem(ran, int64(pduSessionID), cause))
			}
		}
	}

	if pduSessionResourceFailedToSetupList != nil {
		ranUe.Log.Infof("Send PathSwitchRequestSetupFailedTransfer to SMF")
		for _, item := range pduSessionResourceFailedToSetupList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.PathSwitchRequestSetupFailedTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				ranUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				// TODO: Check if doing error handling here
				continue
			}
			response, errResponse, _, err := consumer.GetConsumer().SendUpdateSmContextXnHandoverFailed(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_PATH_SWITCH_SETUP_FAIL, transfer)
			if err != nil {
				ranUe.Log.Errorf("SendUpdateSmContextXnHandoverFailed[PathSwitchRequestSetupFailedTransfer] Error: %+v", err)
			}
			if response != nil && response.BinaryDataN2SmInformation != nil {
				pduSessionResourceReleasedItem := ngapType.PDUSessionResourceReleasedItemPSAck{
					PDUSessionID: &ngapType.PDUSessionID{Value: int64(pduSessionID)},
					PathSwitchRequestUnsuccessfulTransfer: octetStringPointer(
						relatedContentBytes(response.BinaryDataN2SmInformation),
					),
				}
				pduSessionResourceReleasedListPSAck.List = append(pduSessionResourceReleasedListPSAck.List,
					pduSessionResourceReleasedItem)
			}
			if errResponse != nil && errResponse.BinaryDataN2SmInformation != nil {
				pduSessionResourceReleasedItem := ngapType.PDUSessionResourceReleasedItemPSFail{
					PDUSessionID: &ngapType.PDUSessionID{Value: int64(pduSessionID)},
					PathSwitchRequestUnsuccessfulTransfer: octetStringPointer(
						relatedContentBytes(errResponse.BinaryDataN2SmInformation),
					),
				}
				pduSessionResourceReleasedListPSFail.List = append(pduSessionResourceReleasedListPSFail.List,
					pduSessionResourceReleasedItem)
			}
		}
	}

	// TS 23.502 4.9.1.2.2 step 7: send ack to Target NG-RAN. If none of the requested PDU Sessions have been switched
	// successfully, the AMF shall send an N2 Path Switch Request Failure message to the Target NG-RAN
	if len(pduSessionResourceSwitchedList.List) > 0 {
		// TS 23.502 4.9.1.2.2 step 7, TS 38.413 8.4.4.2: the acknowledge has the Failed PDU Sessions, the sessions of
		// the request that were not switched, in its PDU Session Resource Released List
		for _, item := range pduSessionResourceReleasedListPSFail.List {
			pduSessionResourceReleasedListPSAck.List = append(pduSessionResourceReleasedListPSAck.List,
				ngapType.PDUSessionResourceReleasedItemPSAck{
					PDUSessionID:                          item.PDUSessionID,
					PathSwitchRequestUnsuccessfulTransfer: item.PathSwitchRequestUnsuccessfulTransfer,
				})
		}
		// TODO: set newSecurityContextIndicator to true if there is a new security context
		err := ranUe.SwitchToRan(ran, rANUENGAPID.Value)
		if err != nil {
			ranUe.Log.Error(err.Error())
			business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_XN_VALUE, utils.FailureMetric,
				business_metrics.HANDOVER_SWITCH_RAN_ERR, xnHandoverStartTime)
			return
		}
		ngap_message.SendPathSwitchRequestAcknowledge(ranUe, pduSessionResourceSwitchedList,
			pduSessionResourceReleasedListPSAck, false, nil, nil, nil, xnHandoverStartTime)
	} else if len(pduSessionResourceReleasedListPSFail.List) > 0 {
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value,
			&pduSessionResourceReleasedListPSFail, nil, business_metrics.HANDOVER_PDU_SESSION_RES_REL_LIST_ERR,
			xnHandoverStartTime)
		// Can iterate through the list of pduSession and increment
	} else {
		cause := &ngapType.Cause{Choice: &ngapType.CauseMisc{Value: ngapType.CauseMiscPresentUnspecified}}
		ngap_message.SendPathSwitchRequestFailure(ran, sourceAMFUENGAPID.Value, rANUENGAPID.Value,
			pathSwitchReleasedList(ran, pduSessionIDs, cause), nil, business_metrics.HANDOVER_EMPTY_CAUSE,
			xnHandoverStartTime)
	}
}

// pathSwitchReleasedList releases each given PDU session with the same cause.
func pathSwitchReleasedList(
	ran *context.AmfRan, pduSessionIDs []int64, cause *ngapType.Cause,
) *ngapType.PDUSessionResourceReleasedListPSFail {
	releasedList := new(ngapType.PDUSessionResourceReleasedListPSFail)
	for _, pduSessionID := range pduSessionIDs {
		releasedList.List = append(releasedList.List, pathSwitchReleasedItem(ran, pduSessionID, cause))
	}
	return releasedList
}

// pathSwitchReleasedItem releases a PDU session in a PATH SWITCH REQUEST FAILURE, with a Path Switch Request
// Unsuccessful Transfer that the AMF generates (TS 38.413 8.4.4.4 NOTE).
func pathSwitchReleasedItem(
	ran *context.AmfRan, pduSessionID int64, cause *ngapType.Cause,
) ngapType.PDUSessionResourceReleasedItemPSFail {
	transfer, err := ngapType.MarshalBinary(&ngapType.PathSwitchRequestUnsuccessfulTransfer{Cause: cause})
	if err != nil {
		ran.Log.Errorf("Marshal PathSwitchRequestUnsuccessfulTransfer failed: %s", err.Error())
	}
	return ngapType.PDUSessionResourceReleasedItemPSFail{
		PDUSessionID:                          &ngapType.PDUSessionID{Value: pduSessionID},
		PathSwitchRequestUnsuccessfulTransfer: octetStringPointer(transfer),
	}
}

func storedNRUESecurityCapability(amfUe *context.AmfUe) (nrEncryptionAlgorithm, nrIntegrityAlgorithm byte) {
	if amfUe.UESecurityCapability.EA1_128_5G {
		nrEncryptionAlgorithm |= 0x80
	}
	if amfUe.UESecurityCapability.EA2_128_5G {
		nrEncryptionAlgorithm |= 0x40
	}
	if amfUe.UESecurityCapability.EA3_128_5G {
		nrEncryptionAlgorithm |= 0x20
	}
	if amfUe.UESecurityCapability.IA1_128_5G {
		nrIntegrityAlgorithm |= 0x80
	}
	if amfUe.UESecurityCapability.IA2_128_5G {
		nrIntegrityAlgorithm |= 0x40
	}
	if amfUe.UESecurityCapability.IA3_128_5G {
		nrIntegrityAlgorithm |= 0x20
	}
	return
}

func receivedNRUESecurityCapability(
	uESecurityCapabilities *ngapType.UESecurityCapabilities,
) (nrEncryptionAlgorithm, nrIntegrityAlgorithm byte) {
	if len(uESecurityCapabilities.NRencryptionAlgorithms.Value.Bytes) > 0 {
		nrEncryptionAlgorithm = uESecurityCapabilities.NRencryptionAlgorithms.Value.Bytes[0] & 0xe0
	}
	if len(uESecurityCapabilities.NRintegrityProtectionAlgorithms.Value.Bytes) > 0 {
		nrIntegrityAlgorithm = uESecurityCapabilities.NRintegrityProtectionAlgorithms.Value.Bytes[0] & 0xe0
	}
	return
}

func handleHandoverRequestAcknowledgeMain(ran *context.AmfRan,
	targetUe *context.RanUe,
	rANUENGAPID *ngapType.RANUENGAPID,
	pDUSessionResourceAdmittedList *ngapType.PDUSessionResourceAdmittedList,
	pDUSessionResourceFailedToSetupListHOAck *ngapType.PDUSessionResourceFailedToSetupListHOAck,
	targetToSourceTransparentContainer *ngapType.TargetToSourceTransparentContainer,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	hoFailCause := ""

	defer func(hoFailCause *string) {
		if utils.ReadStringPtr(hoFailCause) == "" {
			return
		}
		// targetUe may be nil when the AMF-UE-NGAP-ID IE is missing.
		var startTime time.Time
		if targetUe != nil {
			startTime = targetUe.HandOverStartTime
		}
		business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_NGAP_VALUE,
			utils.FailureMetric, utils.ReadStringPtr(hoFailCause),
			startTime)
	}(&hoFailCause)

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	if targetUe == nil {
		hoFailCause = business_metrics.HANDOVER_TARGET_UE_MISSING_ERR
		ran.Log.Errorf("Target Ue is missing")
		return
	}

	if rANUENGAPID != nil {
		// Bind the RAN-UE-NGAP-ID that the target allocated. The target was
		// not stored under the placeholder, so this is its first entry in the
		// per-RAN list.
		targetUe.RanUeNgapId = rANUENGAPID.Value
		targetUe.RanUeNgapIdAssigned = true
		ran.RanUeList.Store(targetUe.RanUeNgapId, targetUe)
	}
	ran.Log.Debugf("Target Ue RanUeNgapID[%d] AmfUeNgapID[%d]", targetUe.RanUeNgapId, targetUe.AmfUeNgapId)

	amfUe := targetUe.GetAmfUe()
	if amfUe == nil {
		hoFailCause = business_metrics.HANDOVER_TARGET_UE_MISSING_ERR
		targetUe.Log.Error("amfUe is nil")
		return
	}

	// The source N2 connection was released while the target prepared the
	// handover, so there is no source to send the HANDOVER COMMAND to and the
	// handover cannot be executed.
	if sourceUe := targetUe.SourceUe; sourceUe == nil || sourceUe.GetAmfUe() == nil {
		targetUe.Log.Warn("Source NG-RAN connection released during handover preparation: cancel the handover")
		cause := ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
			Value: ngapType.CauseRadioNetworkPresentHandoverCancelled,
		}}
		hoFailCause = ngap.GetCauseErrorStr(&cause)
		cancelHandoverPreparation(amfUe, targetUe, ran.AnType)
		return
	}

	var pduSessionResourceHandoverList ngapType.PDUSessionResourceHandoverList
	var pduSessionResourceToReleaseList ngapType.PDUSessionResourceToReleaseListHOCmd

	targetTai := targetUe.Tai

	// describe in 23.502 4.9.1.3.2 step11
	if pDUSessionResourceAdmittedList != nil {
		targetUe.Log.Infof("Send HandoverRequestAcknowledgeTransfer to SMF")
		for _, item := range pDUSessionResourceAdmittedList.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.HandoverRequestAcknowledgeTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				targetUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				// TODO: Check if doing error handling here
				continue
			}
			// check snssai allowed in target TAI
			if !amfUe.CheckSliceAvailabilityInTargetRan(smContext.Snssai(), ran, targetTai) {
				targetUe.Log.Warnf("Final Slice Check Failed: PDU Session %d (S-NSSAI: %+v) "+
					"not supported in Target TAI %v. Moving to Release List.",
					pduSessionID, smContext.Snssai(), targetTai.Tac)
				releaseItem := ngapType.PDUSessionResourceToReleaseItemHOCmd{}
				releaseItem.PDUSessionID = item.PDUSessionID
				pduSessionResourceToReleaseList.List = append(pduSessionResourceToReleaseList.List, releaseItem)
				continue
			}
			resp, errResponse, problemDetails, err := consumer.GetConsumer().SendUpdateSmContextN2HandoverPrepared(amfUe,
				smContext, models.Smf_PDUSess_N2SmInfoType_HANDOVER_REQ_ACK, transfer)
			if err != nil {
				targetUe.Log.Errorf("Send HandoverRequestAcknowledgeTransfer error: %v", err)
			}
			if problemDetails != nil {
				targetUe.Log.Warnf("ProblemDetails[status: %d, Cause: %s]", problemDetails.Status, problemDetails.Cause)
			}
			if resp != nil && resp.BinaryDataN2SmInformation != nil {
				handoverItem := ngapType.PDUSessionResourceHandoverItem{
					PDUSessionID: item.PDUSessionID,
					HandoverCommandTransfer: octetStringPointer(
						relatedContentBytes(resp.BinaryDataN2SmInformation),
					),
				}
				pduSessionResourceHandoverList.List = append(pduSessionResourceHandoverList.List, handoverItem)
				targetUe.SuccessPduSessionId = append(targetUe.SuccessPduSessionId, pduSessionID)
			}
			if errResponse != nil && errResponse.BinaryDataN2SmInformation != nil {
				releaseItem := ngapType.PDUSessionResourceToReleaseItemHOCmd{
					PDUSessionID: item.PDUSessionID,
					HandoverPreparationUnsuccessfulTransfer: octetStringPointer(
						relatedContentBytes(errResponse.BinaryDataN2SmInformation),
					),
				}
				pduSessionResourceToReleaseList.List = append(pduSessionResourceToReleaseList.List, releaseItem)
			}
		}
	}

	if pDUSessionResourceFailedToSetupListHOAck != nil {
		targetUe.Log.Infof("Send HandoverResourceAllocationUnsuccessfulTransfer to SMF")
		for _, item := range pDUSessionResourceFailedToSetupListHOAck.List {
			pduSessionID := int32(item.PDUSessionID.Value)
			transfer := octetStringValue(item.HandoverResourceAllocationUnsuccessfulTransfer)
			smContext, ok := amfUe.SmContextFindByPDUSessionID(pduSessionID)
			if !ok {
				targetUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
				// TODO: Check if doing error handling here
				continue
			}
			_, _, problemDetails, err := consumer.GetConsumer().SendUpdateSmContextN2HandoverPrepared(amfUe, smContext,
				models.Smf_PDUSess_N2SmInfoType_HANDOVER_RES_ALLOC_FAIL, transfer)
			if err != nil {
				targetUe.Log.Errorf("Send HandoverResourceAllocationUnsuccessfulTransfer error: %v", err)
			}
			if problemDetails != nil {
				targetUe.Log.Warnf("ProblemDetails[status: %d, Cause: %s]", problemDetails.Status, problemDetails.Cause)
			}
		}
	}

	sourceUe := targetUe.SourceUe
	if sourceUe == nil {
		// TODO: Send Namf_Communication_CreateUEContext Response to S-AMF
		ran.Log.Error("handover between different Ue has not been implement yet")
	} else {
		ran.Log.Tracef("Source: RanUeNgapID[%d] AmfUeNgapID[%d]", sourceUe.RanUeNgapId, sourceUe.AmfUeNgapId)
		ran.Log.Tracef("Target: RanUeNgapID[%d] AmfUeNgapID[%d]", targetUe.RanUeNgapId, targetUe.AmfUeNgapId)
		if len(pduSessionResourceHandoverList.List) == 0 {
			targetUe.Log.Info("Handle Handover Preparation Failure [HoFailure In Target5GC NgranNode Or TargetSystem]")
			cause := &ngapType.Cause{
				Choice: &ngapType.CauseRadioNetwork{
					Value: ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem,
				},
			}
			ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil, nil)
			hoFailCause = ngap.GetCauseErrorStr(cause)
			return
		}
		ngap_message.SendHandoverCommand(sourceUe, pduSessionResourceHandoverList, pduSessionResourceToReleaseList,
			*targetToSourceTransparentContainer, nil)
		targetUe.HandoverCommandSent = true
	}
}

// cancelHandoverPreparation cancels an N2 handover whose source connection is
// gone or being released before the HANDOVER COMMAND, as for a HANDOVER CANCEL
// (TS 23.502 4.9.1.4 and 4.11.1.2.3): it ends the handover preparation at the
// SMFs and releases the resources reserved in the target NG-RAN node. The
// target is detached first, so its UE CONTEXT RELEASE COMPLETE only removes it.
func cancelHandoverPreparation(amfUe *context.AmfUe, targetUe *context.RanUe, anType models.AccessType) {
	causeAll := context.CauseAll{NgapCause: &models.NgApCause{
		Group: int32(ngap_message.CauseChoiceRadioNetwork),
		Value: int32(ngapType.CauseRadioNetworkPresentHandoverCancelled),
	}}
	amfUe.SmContextList.Range(func(key, value interface{}) bool {
		smContext := value.(*context.SmContext)
		_, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2HandoverCanceled(amfUe, smContext, causeAll)
		if err != nil {
			targetUe.Log.Errorf("Send UpdateSmContextN2HandoverCanceled Error for pduSessionID[%d]", key.(int32))
		}
		return true
	})
	if amfUe.OnGoing(anType).Procedure == context.OnGoingProcedureN2Handover {
		amfUe.SetOnGoing(anType, &context.OnGoing{Procedure: context.OnGoingProcedureNothing})
	}
	context.DetachSourceUeTargetUe(targetUe)
	targetUe.DetachAmfUe()
	ngap_message.SendUEContextReleaseCommand(targetUe, context.UeContextReleaseHandover,
		ngap_message.CauseChoiceRadioNetwork, ngapType.CauseRadioNetworkPresentHandoverCancelled)
}

// failHandoverPreparation answers a HANDOVER REQUIRED whose HANDOVER REQUEST could not be sent with a HANDOVER
// PREPARATION FAILURE (TS 38.413 8.4.1.3), as for a HANDOVER FAILURE from the target: the SMFs cancel the handover
// they prepared, and the N2 handover ends. The target NG-RAN node never got the request, so its RanUe, if the AMF
// created one, is only removed.
func failHandoverPreparation(amfUe *context.AmfUe, sourceUe *context.RanUe) {
	causeValue := ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem
	causeAll := context.CauseAll{NgapCause: &models.NgApCause{
		Group: int32(ngap_message.CauseChoiceRadioNetwork),
		Value: int32(causeValue),
	}}
	amfUe.SmContextList.Range(func(key, value interface{}) bool {
		smContext := value.(*context.SmContext)
		_, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2HandoverCanceled(amfUe, smContext, causeAll)
		if err != nil {
			sourceUe.Log.Errorf("Send UpdateSmContextN2HandoverCanceled Error for pduSessionID[%d]", key.(int32))
		}
		return true
	})
	if targetUe := sourceUe.TargetUe; targetUe != nil {
		if err := targetUe.Remove(); err != nil {
			sourceUe.Log.Errorf("Remove target RanUe error: %v", err)
		}
	}
	ngap_message.SendHandoverPreparationFailure(sourceUe,
		ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{Value: causeValue}}, nil, nil)
}

func handleHandoverFailureMain(ran *context.AmfRan,
	targetUe *context.RanUe,
	cause *ngapType.Cause,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
	targetToSourceFailureContainer *ngapType.TargettoSourceFailureTransparentContainer,
) {
	causePresent := ngap_message.CauseChoiceRadioNetwork
	causeValue := ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem
	if cause != nil {
		causePresent, causeValue = printAndGetCause(ran, cause)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	if targetUe == nil {
		ran.Log.Errorf("Target Ue is missing")
		business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_NGAP_VALUE,
			utils.FailureMetric, ngap.GetCauseErrorStr(cause), time.Time{})
		return
	}

	business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_NGAP_VALUE,
		utils.FailureMetric, ngap.GetCauseErrorStr(cause), targetUe.HandOverStartTime)

	targetUe.Log.Info("Handle Handover Failure")

	sourceUe := targetUe.SourceUe
	amfUe := targetUe.GetAmfUe()
	if amfUe == nil && sourceUe == nil {
		// The handover was already canceled and the target released when the
		// source connection went away, so this failure answers no outstanding
		// preparation (TS 38.413 10.4: local error handling).
		targetUe.Log.Warn("Ignore HANDOVER FAILURE: the handover is already canceled")
		return
	}
	n2Handover := amfUe != nil && amfUe.OnGoing(ran.AnType).Procedure == context.OnGoingProcedureN2Handover
	if sourceUe == nil && !n2Handover {
		// TODO: handle N2 Handover between AMF
		ran.Log.Error("N2 Handover between AMF has not been implemented yet")
	} else {
		if amfUe != nil {
			amfUe.SmContextList.Range(func(key, value interface{}) bool {
				pduSessionID := key.(int32)
				smContext := value.(*context.SmContext)
				causeAll := context.CauseAll{
					NgapCause: &models.NgApCause{
						Group: int32(causePresent),
						Value: int32(causeValue),
					},
				}
				_, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2HandoverCanceled(amfUe, smContext, causeAll)
				if err != nil {
					ran.Log.Errorf("Send UpdateSmContextN2HandoverCanceled Error for pduSessionID[%d]", pduSessionID)
				}
				return true
			})
		}
		if sourceUe == nil {
			// The source N2 connection was released during the preparation and
			// its RanUe removed, so there is no source to send the HANDOVER
			// PREPARATION FAILURE to. The SMF preparation is canceled above
			// (TS 29.502 5.2.2.3.4.2); end the ongoing N2 handover here.
			targetUe.Log.Info("Source NG-RAN connection already released: end the handover preparation")
			amfUe.SetOnGoing(ran.AnType, &context.OnGoing{Procedure: context.OnGoingProcedureNothing})
		} else {
			sendCause := cause
			if sendCause == nil {
				sendCause = &ngapType.Cause{
					Choice: &ngapType.CauseRadioNetwork{
						Value: ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem,
					},
				}
			}
			ngap_message.SendHandoverPreparationFailure(sourceUe, *sendCause, criticalityDiagnostics,
				targetToSourceFailureContainer)
		}
	}

	releaseHandoverTarget(targetUe, causePresent, causeValue)
}

func handleHandoverRequiredMain(ran *context.AmfRan,
	sourceUe *context.RanUe,
	handoverType *ngapType.HandoverType,
	cause *ngapType.Cause,
	targetID *ngapType.TargetID,
	pDUSessionResourceListHORqd *ngapType.PDUSessionResourceListHORqd,
	sourceToTargetTransparentContainer *ngapType.SourceToTargetTransparentContainer,
) {
	sourceUe.HandOverStartTime = time.Now()
	hoFailCause := ""

	business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_NGAP_VALUE,
		business_metrics.HANDOVER_EVENT_ATTEMPT_VALUE, business_metrics.HANDOVER_EMPTY_CAUSE, sourceUe.HandOverStartTime)

	defer func(hoFailCause *string) {
		if utils.ReadStringPtr(hoFailCause) != "" {
			business_metrics.IncrHoEventCounter(business_metrics.HANDOVER_TYPE_NGAP_VALUE, utils.FailureMetric,
				utils.ReadStringPtr(hoFailCause), sourceUe.HandOverStartTime)
		}
	}(&hoFailCause)

	amfUe := sourceUe.GetAmfUe()

	if amfUe == nil {
		hoFailCause = business_metrics.HANDOVER_AMF_UE_MISSING_ERR
		ran.Log.Error("Cannot find amfUE from sourceUE")
		return
	}

	targetRANNodeID, targetRANNodeIDOK := targetID.Choice.(*ngapType.TargetRANNodeID)
	if !targetRANNodeIDOK {
		hoFailCause = business_metrics.HANDOVER_TARGET_ID_NOT_SUPPORTED_ERR
		ran.Log.Errorf("targetID type[%T] is not supported", targetID.Choice)
		return
	}

	// TODO: Redesign overlapping ongoing procedures before narrowing this to SMC-vs-N2 handover.
	if procedure := amfUe.OnGoing(sourceUe.Ran.AnType).Procedure; procedure == context.OnGoingProcedureRegistration {
		sourceUe.Log.Warn("Reject Handover Required while registration is ongoing")
		cause = &ngapType.Cause{
			Choice: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentInteractionWithOtherProcedure,
			},
		}
		hoFailCause = ngap.GetCauseErrorStr(cause)
		ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil, nil)
		return
	}

	amfUe.SetOnGoing(sourceUe.Ran.AnType, &context.OnGoing{
		Procedure: context.OnGoingProcedureN2Handover,
	})
	if !amfUe.SecurityContextIsValid() {
		sourceUe.Log.Info("Handle Handover Preparation Failure [Authentication Failure]")
		cause = &ngapType.Cause{
			Choice: &ngapType.CauseNas{
				Value: ngapType.CauseNasPresentAuthenticationFailure,
			},
		}
		hoFailCause = ngap.GetCauseErrorStr(cause)
		ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil, nil)
		return
	}
	aMFSelf := context.GetSelf()
	targetRanNodeId := ngapConvert.RanIdToModels(*targetRANNodeID.GlobalRANNodeID)
	targetRan, ok := aMFSelf.AmfRanFindByRanID(targetRanNodeId)
	if !ok {
		// [todo] add metric for different amf
		// handover between different AMF
		sourceUe.Log.Warnf("Handover required : cannot find target Ran Node Id[%+v] in this AMF", targetRanNodeId)
		sourceUe.Log.Error("Handover between different AMF has not been implemented yet")
		hoFailCause = business_metrics.HANDOVER_BETWEEN_DIFFERENT_AMF_NOT_SUPPORTED
		cause = &ngapType.Cause{
			Choice: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownTargetID,
			},
		}
		ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil, nil)
		return
		// TODO: Send to T-AMF
		// Described in (23.502 4.9.1.3.2) step 3.Namf_Communication_CreateUEContext Request
	} else {
		// Handover in same AMF
		sourceUe.HandOverType.Value = handoverType.Value
		tai := ngapConvert.TaiToModels(*targetRANNodeID.SelectedTAI)
		targetId := models.Amf_Comm_NgRanTargetId{
			RanNodeId: &targetRanNodeId,
			Tai:       &tai,
		}

		var pduSessionReqList ngapType.PDUSessionResourceSetupListHOReq

		if pDUSessionResourceListHORqd != nil {
			sourceUe.Log.Infof("Send HandoverRequiredTransfer to SMF")
			for _, pDUSessionResourceHoItem := range pDUSessionResourceListHORqd.List {
				pduSessionID := int32(pDUSessionResourceHoItem.PDUSessionID.Value)
				smContext, okSmContextFindByPDUSessionID := amfUe.SmContextFindByPDUSessionID(pduSessionID)
				if !okSmContextFindByPDUSessionID {
					sourceUe.Log.Warnf("SmContext[PDU Session ID:%d] not found", pduSessionID)
					// TODO: Check if doing error handling here
					continue
				}
				// filter snssai allowed in target Ran
				if !amfUe.CheckSliceAvailabilityInTargetRan(smContext.Snssai(), targetRan, tai) {
					sourceUe.Log.Warnf("N2 Handover Filter (Source Side): PDU Session %d (S-NSSAI: %+v) "+
						"not supported in Target Ran. Skipping resource allocation.",
						pduSessionID, smContext.Snssai())
					continue
				}
				response, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2HandoverPreparing(amfUe, smContext,
					models.Smf_PDUSess_N2SmInfoType_HANDOVER_REQUIRED,
					octetStringValue(pDUSessionResourceHoItem.HandoverRequiredTransfer), "", &targetId)
				if err != nil {
					sourceUe.Log.Errorf("consumer.GetConsumer().SendUpdateSmContextN2HandoverPreparing Error: %+v", err)
				}
				if response == nil {
					sourceUe.Log.Errorf("SendUpdateSmContextN2HandoverPreparing Error for pduSessionID[%d]", pduSessionID)
					continue
				} else if response.BinaryDataN2SmInformation != nil {
					ngap_message.AppendPDUSessionResourceSetupListHOReq(&pduSessionReqList, pduSessionID,
						smContext.Snssai(), relatedContentBytes(response.BinaryDataN2SmInformation))
				}
			}
		}
		if len(pduSessionReqList.List) == 0 {
			sourceUe.Log.Info("Handle Handover Preparation Failure [HoFailure In Target5GC NgranNode Or TargetSystem]")
			cause = &ngapType.Cause{
				Choice: &ngapType.CauseRadioNetwork{
					Value: ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem,
				},
			}
			hoFailCause = ngap.GetCauseErrorStr(cause)
			ngap_message.SendHandoverPreparationFailure(sourceUe, *cause, nil, nil)
			return
		}
		// Update NH
		amfUe.UpdateNH()
		if cause == nil {
			sourceUe.Log.Warnf("Cause is nil")
			cause = &ngapType.Cause{
				Choice: &ngapType.CauseMisc{
					Value: ngapType.CauseMiscPresentUnspecified,
				},
			}
		}
		// A target is linked once a HANDOVER REQUEST was sent for the UE. No HANDOVER REQUEST is sent for a duplicate
		// HANDOVER REQUIRED, and the AMF does not fail the preparation: the source's HANDOVER CANCEL ends it, at the
		// latest on TNGRELOCprep expiry.
		duplicate := sourceUe.TargetUe != nil
		if !ngap_message.SendHandoverRequest(sourceUe, targetRan, tai, *cause, pduSessionReqList,
			*sourceToTargetTransparentContainer, false) && !duplicate {
			failHandoverPreparation(amfUe, sourceUe)
		}
	}
}

func handleHandoverCancelMain(ran *context.AmfRan,
	sourceUe *context.RanUe,
	cause *ngapType.Cause,
) {
	causePresent := ngap_message.CauseChoiceRadioNetwork
	causeValue := ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem
	if cause != nil {
		causePresent, causeValue = printAndGetCause(ran, cause)
	}
	amfUe := sourceUe.GetAmfUe()
	n2Handover := amfUe != nil && amfUe.OnGoing(sourceUe.Ran.AnType).Procedure == context.OnGoingProcedureN2Handover
	if n2Handover {
		amfUe.SetOnGoing(sourceUe.Ran.AnType, &context.OnGoing{
			Procedure: context.OnGoingProcedureNothing,
		})
	}
	targetUe := sourceUe.TargetUe
	if targetUe == nil && !n2Handover {
		// Described in (23.502 4.11.1.2.3) step 2
		// Todo : send to T-AMF invoke Namf_UeContextReleaseRequest(targetUe)
		ran.Log.Error("N2 Handover between AMF has not been implemented yet")
	} else {
		if amfUe != nil {
			amfUe.SmContextList.Range(func(key, value interface{}) bool {
				pduSessionID := key.(int32)
				smContext := value.(*context.SmContext)
				causeAll := context.CauseAll{
					NgapCause: &models.NgApCause{
						Group: int32(causePresent),
						Value: int32(causeValue),
					},
				}
				_, _, _, err := consumer.GetConsumer().SendUpdateSmContextN2HandoverCanceled(amfUe, smContext, causeAll)
				if err != nil {
					sourceUe.Log.Errorf("Send UpdateSmContextN2HandoverCanceled Error for pduSessionID[%d]", pduSessionID)
				}
				return true
			})
		}
		// A target RanUe removed after its HANDOVER REQUEST ACKNOWLEDGE (NG
		// RESET, loss of the target NG association) has nothing left to
		// release; the SMF and the source are still answered (TS 23.502
		// 4.11.1.2.3 steps 4b and 6).
		if targetUe != nil {
			ran.Log.Tracef("Target : RAN_UE_NGAP_ID[%d] AMF_UE_NGAP_ID[%d]", targetUe.RanUeNgapId, targetUe.AmfUeNgapId)
			releaseHandoverTarget(targetUe, causePresent, causeValue)
		}
		ngap_message.SendHandoverCancelAcknowledge(sourceUe, nil)
	}
}

// releaseHandoverTarget releases the target RanUe of a canceled or failed N2
// handover (TS 23.502 4.11.1.2.3 step 3, TS 38.413 8.4.2.3). The target never
// carried the UE's N2 connection, so it is first unlinked from the source and
// detached from the AmfUe, as AttachRanUeToAmfUeAndReleaseOldHandover does for
// the source of a completed handover. Its UE CONTEXT RELEASE COMPLETE then
// removes only the target RanUe and leaves the serving RanUe, the PDU sessions
// and the release cause of the UE untouched.
func releaseHandoverTarget(targetUe *context.RanUe, causePresent int, causeValue aper.Enumerated) {
	if amfUe := targetUe.GetAmfUe(); amfUe == nil || amfUe.GetRanUe(targetUe.Ran.AnType) != targetUe {
		context.DetachSourceUeTargetUe(targetUe)
		targetUe.DetachAmfUe()
	}
	ngap_message.SendUEContextReleaseCommand(targetUe, context.UeContextReleaseHandover, causePresent, causeValue)
}

func handleUplinkRANStatusTransferMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	rANStatusTransferTransparentContainer *ngapType.RANStatusTransferTransparentContainer,
) {
	amfUe := ranUe.GetAmfUe()
	if amfUe == nil {
		ranUe.Log.Error("AmfUe is nil")
		return
	}
	// send to T-AMF using N1N2MessageTransfer (R16)

	targetRanUe := ranUe.TargetUe
	if targetRanUe == nil {
		ranUe.Log.Warn("TargetRanUe is nil, cannot transfer RAN status")
		return
	}
	ranUe.Log.Info("Sending Downlink RAN Status Transfer to Target gNB")
	ngap_message.SendDownlinkRanStatusTransfer(targetRanUe, *rANStatusTransferTransparentContainer)
}

func handleNASNonDeliveryIndicationMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	nASPDU *ngapType.NASPDU,
	cause *ngapType.Cause,
) {
	if cause != nil {
		printAndGetCause(ran, cause)
	}

	if nASPDU != nil {
		amf_nas.HandleNAS(ranUe, ngapProcedure.ProcedureCodeNASNonDeliveryIndication, nASPDU.Value, false)
	}
}

func handleRANConfigurationUpdateMain(ran *context.AmfRan,
	supportedTAList *ngapType.SupportedTAList,
	iesCriticalityDiagnostics *ngapType.CriticalityDiagnosticsIEList,
) {
	var cause ngapType.Cause

	supportedTAIs := ran.SupportedTAList
	if supportedTAList != nil {
		// TS 38.413 8.7.2.2: the AMF overwrites the whole list of supported TAs
		supportedTAIs = context.NewSupportedTAIList()
		for i := 0; i < len(supportedTAList.List); i++ {
			supportedTAItem := supportedTAList.List[i]
			if supportedTAItem.TAC == nil || supportedTAItem.BroadcastPLMNList == nil {
				continue
			}
			tac := hex.EncodeToString(supportedTAItem.TAC.Value)
			capOfSupportTai := cap(supportedTAIs)
			for j := 0; j < len(supportedTAItem.BroadcastPLMNList.List); j++ {
				supportedTAI := context.NewSupportedTAI()
				supportedTAI.Tai.Tac = tac
				broadcastPLMNItem := supportedTAItem.BroadcastPLMNList.List[j]
				if broadcastPLMNItem.PLMNIdentity == nil || broadcastPLMNItem.TAISliceSupportList == nil {
					continue
				}
				plmnId := ngapConvert.PlmnIdToModels(*broadcastPLMNItem.PLMNIdentity)
				supportedTAI.Tai.PlmnId = &plmnId
				capOfSNssaiList := cap(supportedTAI.SNssaiList)
				for k := 0; k < len(broadcastPLMNItem.TAISliceSupportList.List); k++ {
					tAISliceSupportItem := broadcastPLMNItem.TAISliceSupportList.List[k]
					if len(supportedTAI.SNssaiList) < capOfSNssaiList {
						if tAISliceSupportItem.SNSSAI != nil {
							supportedTAI.SNssaiList = append(
								supportedTAI.SNssaiList,
								ngapConvert.SNssaiToModels(*tAISliceSupportItem.SNSSAI),
							)
						}
					} else {
						break
					}
				}
				ran.Log.Tracef("PLMN_ID[MCC:%s MNC:%s] TAC[%s]", plmnId.Mcc, plmnId.Mnc, tac)
				if len(supportedTAIs) < capOfSupportTai {
					supportedTAIs = append(supportedTAIs, supportedTAI)
				} else {
					break
				}
			}
		}
	}

	if len(supportedTAIs) == 0 {
		ran.Log.Warn("RanConfigurationUpdate failure: No supported TA exist in RanConfigurationUpdate")
		cause.Choice = &ngapType.CauseMisc{
			Value: ngapType.CauseMiscPresentUnspecified,
		}
	} else {
		var found bool
		for i, tai := range supportedTAIs {
			if context.InTaiList(tai.Tai, context.GetSelf().SupportTaiLists) {
				ran.Log.Tracef("SERVED_TAI_INDEX[%d]", i)
				found = true
				break
			}
		}
		if !found {
			ran.Log.Warn("RanConfigurationUpdate failure: Cannot find Served TAI in AMF")
			cause.Choice = &ngapType.CauseMisc{
				Value: ngapType.CauseMiscPresentUnknownPLMNOrSNPN,
			}
		}
	}
	var criticalityDiagnostics ngapType.CriticalityDiagnostics
	if iesCriticalityDiagnostics != nil && len(iesCriticalityDiagnostics.List) > 0 {
		procedureCode := ngapProcedure.ProcedureCodeRANConfigurationUpdate
		triggeringMessage := ngapType.TriggeringMessagePresentInitiatingMessage
		procedureCriticality := ngapType.CriticalityPresentNotify
		criticalityDiagnostics = buildCriticalityDiagnostics(
			&procedureCode,
			&triggeringMessage,
			&procedureCriticality,
			iesCriticalityDiagnostics,
		)
	}
	if cause.Choice == nil {
		ran.SupportedTAList = supportedTAIs
		ran.Log.Info("Handle RanConfigurationUpdateAcknowledge")
		ngap_message.SendRanConfigurationUpdateAcknowledge(ran, &criticalityDiagnostics)
	} else {
		ran.Log.Info("Handle RanConfigurationUpdateAcknowledgeFailure")
		ngap_message.SendRanConfigurationUpdateFailure(ran, cause, &criticalityDiagnostics)
	}
}

func handleUplinkRANConfigurationTransferMain(ran *context.AmfRan,
	sONConfigurationTransferUL *ngapType.SONConfigurationTransfer,
) {
	if sONConfigurationTransferUL != nil {
		targetRanNodeID := ngapConvert.RanIdToModels(
			*sONConfigurationTransferUL.TargetRANNodeIDSON.GlobalRANNodeID,
		)

		if targetRanNodeID.GNbId != nil && targetRanNodeID.GNbId.GNBValue != "" {
			ran.Log.Tracef("targerRanID [%s]", targetRanNodeID.GNbId.GNBValue)
		}

		aMFSelf := context.GetSelf()

		targetRan, ok := aMFSelf.AmfRanFindByRanID(targetRanNodeID)
		if !ok {
			ran.Log.Warn("targetRan not found, dropping SONConfigurationTransfer")
			return
		}

		ngap_message.SendDownlinkRanConfigurationTransfer(targetRan, sONConfigurationTransferUL)
	}
}

func handleUplinkUEAssociatedNRPPaTransportMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	routingID *ngapType.RoutingID,
) {
	ranUe.RoutingID = hex.EncodeToString(routingID.Value)

	// TODO: Forward NRPPaPDU to LMF
}

func handleUplinkNonUEAssociatedNRPPaTransportMain(ran *context.AmfRan,
	routingID *ngapType.RoutingID,
	nRPPaPDU *ngapType.NRPPaPDU,
) {
	// Forward routingID to LMF
	// Described in (23.502 4.13.5.6)

	// TODO: Forward NRPPaPDU to LMF
}

func handleLocationReportMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	userLocationInformation *ngapType.UserLocationInformation,
	uEPresenceInAreaOfInterestList *ngapType.UEPresenceInAreaOfInterestList,
	locationReportingRequestType *ngapType.LocationReportingRequestType,
) {
	ranUe.UpdateLocation(userLocationInformation)

	if locationReportingRequestType != nil {
		ranUe.Log.Tracef("Report Area[%d]", locationReportingRequestType.ReportArea.Value)

		switch locationReportingRequestType.EventType.Value {
		case ngapType.EventTypePresentDirect:
			ranUe.Log.Trace("To report directly")

		case ngapType.EventTypePresentChangeOfServeCell:
			ranUe.Log.Trace("To report upon change of serving cell")

		case ngapType.EventTypePresentUePresenceInAreaOfInterest:
			ranUe.Log.Trace("To report UE presence in the area of interest")
			// The Area of Interest List is optional (TS 38.413 §9.3.1.65).
			var areaOfInterestItems []ngapType.AreaOfInterestItem
			if locationReportingRequestType.AreaOfInterestList != nil {
				areaOfInterestItems = locationReportingRequestType.AreaOfInterestList.List
			} else {
				ranUe.Log.Debug("Location Reporting Request Type has no Area of Interest List")
			}
			if uEPresenceInAreaOfInterestList != nil {
				for _, uEPresenceInAreaOfInterestItem := range uEPresenceInAreaOfInterestList.List {
					uEPresence := uEPresenceInAreaOfInterestItem.UEPresence.Value
					referenceID := uEPresenceInAreaOfInterestItem.LocationReportingReferenceID.Value

					for _, AOIitem := range areaOfInterestItems {
						if referenceID == AOIitem.LocationReportingReferenceID.Value {
							ran.Log.Tracef("uEPresence[%d], presence AOI ReferenceID[%d]", uEPresence, referenceID)
						}
					}
				}
			}

		case ngapType.EventTypePresentStopChangeOfServeCell:
			ranUe.Log.Trace("To stop reporting at change of serving cell")
			ngap_message.SendLocationReportingControl(ranUe, nil, 0, *locationReportingRequestType.EventType)
			// TODO: Clear location report

		case ngapType.EventTypePresentStopUePresenceInAreaOfInterest:
			ranUe.Log.Trace("To stop reporting UE presence in the area of interest")
			if locationReportingRequestType.LocationReportingReferenceIDToBeCancelled == nil {
				ranUe.Log.Error("LocationReportingReferenceIDToBeCancelled is missing for stop-ue-presence-in-area-of-interest")
				return
			}
			ranUe.Log.Tracef("ReferenceID To Be Canceled[%d]",
				locationReportingRequestType.LocationReportingReferenceIDToBeCancelled.Value)
			// TODO: Clear location report

		case ngapType.EventTypePresentCancelLocationReportingForTheUe:
			ranUe.Log.Trace("To cancel location reporting for the UE")
			// TODO: Clear location report
		}
	}
}

func handleUERadioCapabilityInfoIndicationMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	uERadioCapability *ngapType.UERadioCapability,
	uERadioCapabilityForPaging *ngapType.UERadioCapabilityForPaging,
) {
	amfUe := ranUe.GetAmfUe()

	if amfUe == nil {
		ranUe.Log.Errorln("amfUe is nil")
		return
	}
	if uERadioCapability != nil {
		amfUe.UeRadioCapability = hex.EncodeToString(uERadioCapability.Value)
	}
	if uERadioCapabilityForPaging != nil {
		amfUe.UeRadioCapabilityForPaging = &context.UERadioCapabilityForPaging{}
		if uERadioCapabilityForPaging.UERadioCapabilityForPagingOfNR != nil {
			amfUe.UeRadioCapabilityForPaging.NR = hex.EncodeToString(
				uERadioCapabilityForPaging.UERadioCapabilityForPagingOfNR.Value)
		}
		if uERadioCapabilityForPaging.UERadioCapabilityForPagingOfEUTRA != nil {
			amfUe.UeRadioCapabilityForPaging.EUTRA = hex.EncodeToString(
				uERadioCapabilityForPaging.UERadioCapabilityForPagingOfEUTRA.Value)
		}
	}

	// TS 38.413 8.14.1.2/TS 23.502 4.2.8a step5/TS 23.501, clause 5.4.4.1.
	// send its most up to date UE Radio Capability information to the RAN in the N2 REQUEST message.
}

func handleAMFConfigurationUpdateFailureMain(ran *context.AmfRan,
	cause *ngapType.Cause,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if cause != nil {
		printAndGetCause(ran, cause)
	}

	//	TODO: Time To Wait

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func handleAMFConfigurationUpdateAcknowledgeMain(ran *context.AmfRan,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}
}

func handleErrorIndicationMain(ran *context.AmfRan,
	aMFUENGAPID *ngapType.AMFUENGAPID,
	rANUENGAPID *ngapType.RANUENGAPID,
	cause *ngapType.Cause,
	criticalityDiagnostics *ngapType.CriticalityDiagnostics,
) {
	ran.Log.Infof("Handle Error Indication: RAN_UE_NGAP_ID:%v AMF_UE_NGAP_ID:%v", rANUENGAPID, aMFUENGAPID)

	if cause == nil && criticalityDiagnostics == nil {
		ran.Log.Error("[ErrorIndication] both Cause IE and CriticalityDiagnostics IE are nil, should have at least one")
		return
	}

	if cause != nil {
		printAndGetCause(ran, cause)
	}

	if criticalityDiagnostics != nil {
		printCriticalityDiagnostics(ran, criticalityDiagnostics)
	}

	// TODO: handle error based on cause/criticalityDiagnostics

	radioNetworkCause, isRadioNetworkCause := causeChoiceRadioNetwork(cause)
	if isRadioNetworkCause &&
		(radioNetworkCause.Value == ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID ||
			radioNetworkCause.Value == ngapType.CauseRadioNetworkPresentInconsistentRemoteUENGAPID) {
		// Implement invalid AP ID behavior in TS 38.413
		// These is in "10.6 Handling of AP ID" in TS 38.413
		//  > if this message is not the last message for this UE-associated logical connection, the node
		//  > shall initiate an Error Indication procedure with inclusion of the received AP ID(s) from the
		//  > peer node and an appropriate cause value. Both nodes shall initiate a local release of any
		//  > established UE-associated logical connection (for the same NG interface) having the erroneous
		//  > AP ID as either the local or remote identifier.
		// So we think that these Cause codes that represent incorrect AP ID(s) need to trigger local release.
		if aMFUENGAPID != nil {
			ranUe := context.GetSelf().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
			if ranUe != nil && ranUe.Ran == ran {
				removeRanUeByInvalidId(ran, ranUe, fmt.Sprintf("ErrorIndication (AmfUeNgapID: %d)", aMFUENGAPID.Value))
			}
		}
		if rANUENGAPID != nil {
			ranUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
			removeRanUeByInvalidId(ran, ranUe, fmt.Sprintf("ErrorIndication (RanUeNgapID: %d)", rANUENGAPID.Value))
		}
	}
}

func handleCellTrafficTraceMain(ran *context.AmfRan,
	ranUe *context.RanUe,
	nGRANTraceID *ngapType.NGRANTraceID,
	nGRANCGI *ngapType.NGRANCGI,
	traceCollectionEntityIPAddress *ngapType.TransportLayerAddress,
) {
	if nGRANTraceID != nil {
		ranUe.Trsr = hex.EncodeToString(nGRANTraceID.Value[6:])

		ranUe.Log.Tracef("TRSR[%s]", ranUe.Trsr)
	}

	if nGRANCGI != nil {
		switch cgi := nGRANCGI.Choice.(type) {
		case *ngapType.NRCGI:
			plmnID := ngapConvert.PlmnIdToModels(*cgi.PLMNIdentity)
			cellID := ngapConvert.BitStringToHex(&cgi.NRCellIdentity.Value)
			ranUe.Log.Debugf("NRCGI[plmn: %s, cellID: %s]", plmnID, cellID)
		case *ngapType.EUTRACGI:
			plmnID := ngapConvert.PlmnIdToModels(*cgi.PLMNIdentity)
			cellID := ngapConvert.BitStringToHex(&cgi.EUTRACellIdentity.Value)
			ranUe.Log.Debugf("EUTRACGI[plmn: %s, cellID: %s]", plmnID, cellID)
		}
	}

	if traceCollectionEntityIPAddress != nil {
		tceIpv4, tceIpv6 := ngapConvert.IPAddressToString(*traceCollectionEntityIPAddress)
		if tceIpv4 != "" {
			ranUe.Log.Debugf("TCE IP Address[v4: %s]", tceIpv4)
		}
		if tceIpv6 != "" {
			ranUe.Log.Debugf("TCE IP Address[v6: %s]", tceIpv6)
		}
	}

	// TODO: TS 32.422 4.2.2.10
	// When AMF receives this new NG signaling message containing the Trace Recording Session Reference (TRSR)
	// and Trace Reference (TR), the AMF shall look up the SUPI/IMEI(SV) of the given call from its database and
	// shall send the SUPI/IMEI(SV) numbers together with the Trace Recording Session Reference and Trace Reference
	// to the Trace Collection Entity.
}

func printAndGetCause(ran *context.AmfRan, cause *ngapType.Cause) (present int, value aper.Enumerated) {
	switch choice := cause.Choice.(type) {
	case *ngapType.CauseRadioNetwork:
		present = ngap_message.CauseChoiceRadioNetwork
		value = choice.Value
		ran.Log.Warnf("Cause RadioNetwork[%d]", value)
	case *ngapType.CauseTransport:
		present = ngap_message.CauseChoiceTransport
		value = choice.Value
		ran.Log.Warnf("Cause Transport[%d]", value)
	case *ngapType.CauseProtocol:
		present = ngap_message.CauseChoiceProtocol
		value = choice.Value
		ran.Log.Warnf("Cause Protocol[%d]", value)
	case *ngapType.CauseNas:
		present = ngap_message.CauseChoiceNas
		value = choice.Value
		ran.Log.Warnf("Cause Nas[%d]", value)
	case *ngapType.CauseMisc:
		present = ngap_message.CauseChoiceMisc
		value = choice.Value
		ran.Log.Warnf("Cause Misc[%d]", value)
	default:
		ran.Log.Errorf("Invalid Cause group[%T]", cause.Choice)
	}
	return
}

func printCriticalityDiagnostics(ran *context.AmfRan, criticalityDiagnostics *ngapType.CriticalityDiagnostics) {
	ran.Log.Trace("Criticality Diagnostics")

	if criticalityDiagnostics.ProcedureCriticality != nil {
		switch criticalityDiagnostics.ProcedureCriticality.Value {
		case ngapType.CriticalityPresentReject:
			ran.Log.Trace("Procedure Criticality: Reject")
		case ngapType.CriticalityPresentIgnore:
			ran.Log.Trace("Procedure Criticality: Ignore")
		case ngapType.CriticalityPresentNotify:
			ran.Log.Trace("Procedure Criticality: Notify")
		}
	}

	if criticalityDiagnostics.IEsCriticalityDiagnostics != nil {
		for _, ieCriticalityDiagnostics := range criticalityDiagnostics.IEsCriticalityDiagnostics.List {
			ran.Log.Tracef("IE ID: %d", ieCriticalityDiagnostics.IEID.Value)

			switch ieCriticalityDiagnostics.IECriticality.Value {
			case ngapType.CriticalityPresentReject:
				ran.Log.Trace("Criticality Reject")
			case ngapType.CriticalityPresentNotify:
				ran.Log.Trace("Criticality Notify")
			}

			switch ieCriticalityDiagnostics.TypeOfError.Value {
			case ngapType.TypeOfErrorPresentNotUnderstood:
				ran.Log.Trace("Type of error: Not understood")
			case ngapType.TypeOfErrorPresentMissing:
				ran.Log.Trace("Type of error: Missing")
			}
		}
	}
}

func buildCriticalityDiagnostics(
	procedureCode *int64,
	triggeringMessage *aper.Enumerated,
	procedureCriticality *aper.Enumerated,
	iesCriticalityDiagnostics *ngapType.CriticalityDiagnosticsIEList) (
	criticalityDiagnostics ngapType.CriticalityDiagnostics,
) {
	if procedureCode != nil {
		criticalityDiagnostics.ProcedureCode = new(ngapType.ProcedureCode)
		criticalityDiagnostics.ProcedureCode.Value = *procedureCode
	}

	if triggeringMessage != nil {
		criticalityDiagnostics.TriggeringMessage = new(ngapType.TriggeringMessage)
		criticalityDiagnostics.TriggeringMessage.Value = *triggeringMessage
	}

	if procedureCriticality != nil {
		criticalityDiagnostics.ProcedureCriticality = new(ngapType.Criticality)
		criticalityDiagnostics.ProcedureCriticality.Value = *procedureCriticality
	}

	if iesCriticalityDiagnostics != nil {
		criticalityDiagnostics.IEsCriticalityDiagnostics = iesCriticalityDiagnostics
	}

	return criticalityDiagnostics
}

func buildCriticalityDiagnosticsIEItem(ieCriticality aper.Enumerated, ieID int64, typeOfErr aper.Enumerated) (
	item ngapType.CriticalityDiagnosticsIEItem,
) {
	item = ngapType.CriticalityDiagnosticsIEItem{
		IECriticality: &ngapType.Criticality{
			Value: ieCriticality,
		},
		IEID: &ngapType.ProtocolIEID{
			Value: ieID,
		},
		TypeOfError: &ngapType.TypeOfError{
			Value: typeOfErr,
		},
	}

	return item
}

// sendHandoverNotifyNotCompatible answers a HANDOVER NOTIFY that does not fit
// the handover state of the target. Handover Notification is a class 2
// procedure, so TS 38.413 10.4 terminates the procedure and initiates Error
// Indication with the cause "Message not compatible with receiver state" and
// the Procedure Code and Triggering Message in the Criticality Diagnostics.
func sendHandoverNotifyNotCompatible(ran *context.AmfRan, targetUe *context.RanUe) {
	procedureCode := ngapProcedure.ProcedureCodeHandoverNotification
	triggeringMessage := ngapType.TriggeringMessagePresentInitiatingMessage
	procedureCriticality := ngapType.CriticalityPresentIgnore
	criticalityDiagnostics := buildCriticalityDiagnostics(&procedureCode, &triggeringMessage,
		&procedureCriticality, nil)
	ngap_message.SendErrorIndication(ran,
		&ngapType.AMFUENGAPID{Value: targetUe.AmfUeNgapId},
		&ngapType.RANUENGAPID{Value: targetUe.RanUeNgapId},
		&ngapType.Cause{Choice: &ngapType.CauseProtocol{
			Value: ngapType.CauseProtocolPresentMessageNotCompatibleWithReceiverState,
		}},
		&criticalityDiagnostics)
}

func isLatestAmfUe(amfUe *context.AmfUe) bool {
	if latestAmfUe, ok := context.GetSelf().AmfUeFindByUeContextID(amfUe.Supi); ok {
		if amfUe == latestAmfUe {
			return true
		}
	}
	return false
}

// completeUeContextRelease handles a UE-associated logical NG-connection that
// ends without a UE CONTEXT RELEASE COMPLETE for it: a local release for an
// erroneous AP ID (TS 38.413 10.6), an NG Reset (8.7.4.2.2), an INITIAL UE
// MESSAGE that reuses its RAN UE NGAP ID (8.6.1.2) or the loss of the SCTP
// association. If the AMF had already ordered the release of this
// connection together with the UE context (UE CONTEXT RELEASE COMMAND with
// UeContextReleaseUeContext), it removes the AmfUe now, as it would have done
// on the UE CONTEXT RELEASE COMPLETE; otherwise the AmfUe is left in its GMM
// state with no N2 connection and no timer to leave it. It reports whether the
// RanUe is gone; if not, the caller removes the RanUe as before.
func completeUeContextRelease(ran *context.AmfRan, ranUe *context.RanUe) bool {
	amfUe := ranUe.GetAmfUe()
	if !ueContextReleaseOrdered(ran, ranUe, amfUe) {
		return false
	}
	ranUe.Log.Infof("Release UE[%s] Context : Release Ue Context (N2 connection released locally)", amfUe.Supi)
	amfUe.Lock.Lock()
	defer amfUe.Lock.Unlock()
	// Check again under the lock: while this call waited, the UE CONTEXT
	// RELEASE COMPLETE (handled on another NGAP worker) or another local
	// release may have removed the AmfUe, which must not be removed twice, or
	// the UE may have moved to a new connection. Tell the caller whether the
	// RanUe is gone too.
	if !ueContextReleaseOrdered(ran, ranUe, amfUe) {
		ranUe.Log.Infof("Release UE[%s] Context : no longer pending", amfUe.Supi)
		return context.GetSelf().RanUeFindByAmfUeNgapID(ranUe.AmfUeNgapId) != ranUe
	}
	gmm_common.RemoveAmfUe(amfUe, false)
	return true
}

// ueContextReleaseOrdered reports whether ranUe is still amfUe's connection and
// the AMF has ordered its release together with the UE context.
func ueContextReleaseOrdered(ran *context.AmfRan, ranUe *context.RanUe, amfUe *context.AmfUe) bool {
	return amfUe != nil && ranUe.GetAmfUe() == amfUe && amfUe.GetRanUe(ran.AnType) == ranUe &&
		ranUe.ReleaseAction == context.UeContextReleaseUeContext
}

// completeUeContextReleases applies completeUeContextRelease to every
// UE-associated logical NG-connection of ran before they are all removed.
func completeUeContextReleases(ran *context.AmfRan) {
	ran.RanUeList.Range(func(_, value interface{}) bool {
		completeUeContextRelease(ran, value.(*context.RanUe))
		return true
	})
}

// localAnRelease is the AN release that the AMF performs locally when it releases the N2 connection
// of a UE without the N2 messages of the procedure (the SCTP association of its gNB is lost, an NG
// RESET, or an AP ID error): the user plane of each PDU session of the UE on this access is
// deactivated at its SMF (TS 23.502 4.2.6).
type localAnRelease struct {
	ran        *context.AmfRan
	ranUe      *context.RanUe
	smContexts []*context.SmContext
	// location is the UE's location when the AMF released the connection.
	location models.UserLocation
	cause    context.CauseAll
	log      *logrus.Entry
}

// newLocalAnRelease returns the AN release of the UE whose N2 connection ranUe is, or nil when the UE
// has no PDU session on this access, when ranUe is not its connection (the other side of a
// handover), or when the AMF has ordered the release of the UE context with the connection.
func newLocalAnRelease(ran *context.AmfRan, ranUe *context.RanUe, cause context.CauseAll) *localAnRelease {
	amfUe := ranUe.GetAmfUe()
	if amfUe == nil || amfUe.GetRanUe(ran.AnType) != ranUe {
		return nil
	}
	if ueContextReleaseOrdered(ran, ranUe, amfUe) {
		// completeUeContextRelease removes the UE context.
		return nil
	}
	anRelease := &localAnRelease{ran: ran, ranUe: ranUe, cause: cause, log: ranUe.Log}
	amfUe.SmContextList.Range(func(_, value interface{}) bool {
		if smContext := value.(*context.SmContext); smContext.AccessType() == ran.AnType {
			anRelease.smContexts = append(anRelease.smContexts, smContext)
		}
		return true
	})
	if len(anRelease.smContexts) == 0 {
		return nil
	}
	anRelease.location = ranUe.LocationCopy()
	return anRelease
}

// deactivateUpConnections asks the SMF of each PDU session to deactivate its user plane, unless the
// SMF has since accepted an activation at another connection of the UE.
func (r *localAnRelease) deactivateUpConnections() {
	for _, smContext := range r.smContexts {
		sent := smContext.DeactivateUpCnx(r.ran, r.ranUe, func() {
			response, _, _, err := consumer.GetConsumer().SendUpdateSmContextDeactivateUpCnxState(
				&r.location, smContext, r.cause)
			if err != nil {
				r.log.Errorf("Send Update SmContextDeactivate UpCnxState Error[%s]", err.Error())
			} else if response == nil {
				r.log.Errorln("Send Update SmContextDeactivate UpCnxState Error")
			}
		})
		if !sent {
			r.log.Infof("PDU session %d activated at another connection: not deactivated", smContext.PduSessionID())
		}
	}
}

// deactivateUpConnections performs the local AN release of the UE whose N2 connection ranUe is.
func deactivateUpConnections(ran *context.AmfRan, ranUe *context.RanUe, cause context.CauseAll) {
	if anRelease := newLocalAnRelease(ran, ranUe, cause); anRelease != nil {
		anRelease.deactivateUpConnections()
	}
}

// ngapCause is the NGAP cause of a release, as the SMF receives it.
func ngapCause(group int, value aper.Enumerated) context.CauseAll {
	return context.CauseAll{NgapCause: &models.NgApCause{Group: int32(group), Value: int32(value)}}
}

// removeRan removes the RAN context once its SCTP association is gone.
func removeRan(ran *context.AmfRan) {
	cause := ngapCause(ngap_message.CauseChoiceTransport, ngapType.CauseTransportPresentTransportResourceUnavailable)
	var anReleases []*localAnRelease
	ran.RanUeList.Range(func(_, value interface{}) bool {
		if anRelease := newLocalAnRelease(ran, value.(*context.RanUe), cause); anRelease != nil {
			anReleases = append(anReleases, anRelease)
		}
		return true
	})
	completeUeContextReleases(ran)
	ran.Remove()
	// The SMFs are told once the RAN is removed, so that their answers do not keep it in the AMF.
	for _, anRelease := range anReleases {
		anRelease.deactivateUpConnections()
	}
}

func removeRanUeByInvalidId(ran *context.AmfRan, ranUe *context.RanUe, reason string) {
	if ranUe == nil {
		return
	}

	ranUe.Log.Errorf("Remove RanUe by %s", reason)
	deactivateUpConnections(ran, ranUe, ngapCause(ngap_message.CauseChoiceMisc, ngapType.CauseMiscPresentUnspecified))
	if completeUeContextRelease(ran, ranUe) {
		return
	}
	amfUe := ranUe.GetAmfUe()
	if amfUe != nil && amfUe.GetRanUe(ran.AnType) == ranUe {
		if amfUe.HasT3550() {
			amfUe.SetGmmState(ranUe.Ran.AnType, context.Registered)
		}
		gmm_common.StopAll5GSMMTimers(amfUe)
		amfUe.DetachRanUe(ran.AnType, ranUe)
	}
	ranUe.DetachAmfUe()
	if err := ranUe.Remove(); err != nil {
		ran.Log.Errorf("Remove ranUe error: %s", err)
	}
}

// Implementation "10.6 Handling of AP ID" in TS 38.413
// This function is implementation of these sentences.
//
//	> a local release of any established UE-associated logical connection (for the same NG interface)
//	> having the erroneous AP ID as either the local or remote identifier.
func removeRanUeByInvalidUE(ran *context.AmfRan, aMFUENGAPID *ngapType.AMFUENGAPID, rANUENGAPID *ngapType.RANUENGAPID) {
	if aMFUENGAPID != nil {
		ranUe := context.GetSelf().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
		if ranUe != nil && ranUe.Ran == ran {
			removeRanUeByInvalidId(ran, ranUe, fmt.Sprintf("Invalid UE ID (AmfUeNgapID: %d)", aMFUENGAPID.Value))
		}
	}
	if rANUENGAPID != nil {
		ranUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value)
		removeRanUeByInvalidId(ran, ranUe, fmt.Sprintf("Invalid UE ID (RanUeNgapID: %d)", rANUENGAPID.Value))
	}
}

// removeRanUeByUnknownAmfUeNgapID implements "10.6 Handling of AP ID" in TS
// 38.413 for a received AMF-UE-NGAP-ID that is unknown on this NG interface.
// For a first returned message, both nodes release the connections having the
// received AP IDs as local or remote identifier. For any other message only the
// unknown local AP ID is erroneous and the release is limited to connections
// "having the erroneous AP ID as either the local or remote identifier": no
// connection of this NG interface has it, and the connection that uses the
// received RAN-UE-NGAP-ID does not carry it, so that connection is kept.
func removeRanUeByUnknownAmfUeNgapID(ran *context.AmfRan,
	aMFUENGAPID *ngapType.AMFUENGAPID, rANUENGAPID *ngapType.RANUENGAPID, firstReturnedMessage bool,
) {
	if firstReturnedMessage {
		removeRanUeByInvalidUE(ran, aMFUENGAPID, rANUENGAPID)
		return
	}
	if rANUENGAPID == nil {
		return
	}
	if ranUe := ran.RanUeFindByRanUeNgapID(rANUENGAPID.Value); ranUe != nil {
		ranUe.Log.Warnf("Keep RanUe: the erroneous AP ID is the unknown AmfUeNgapID[%d], not RanUeNgapID[%d]",
			aMFUENGAPID.Value, rANUENGAPID.Value)
	}
}

// Implementation "10.6 Handling of AP ID" in TS 38.413
//
// firstReturnedMessage: This argument is true in case of the search for “first returned message”.
// sendErrorIndication: If this is true, this function sends the ErrorIndication message for
// invalid AP ID. In case of “last message”, this argument muse be set false.
func ranUeFind(ran *context.AmfRan,
	aMFUENGAPID *ngapType.AMFUENGAPID, rANUENGAPID *ngapType.RANUENGAPID,
	firstReturnedMessage bool, sendErrorIndication bool,
) (ranUe *context.RanUe, err error) {
	if ran == nil {
		return nil, fmt.Errorf("ran is nil")
	}
	if aMFUENGAPID == nil {
		return nil, fmt.Errorf("AmfUeNgapID is nil")
	}
	var rANUENGAPID_string string
	if rANUENGAPID == nil {
		rANUENGAPID_string = "none"
	} else {
		rANUENGAPID_string = fmt.Sprintf("%d", rANUENGAPID.Value)
	}

	ranUe = context.GetSelf().RanUeFindByAmfUeNgapID(aMFUENGAPID.Value)
	if ranUe == nil {
		cause := &ngapType.Cause{
			Choice: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
			},
		}
		if sendErrorIndication {
			ngap_message.SendErrorIndication(ran, aMFUENGAPID, rANUENGAPID, cause, nil)
		}
		removeRanUeByUnknownAmfUeNgapID(ran, aMFUENGAPID, rANUENGAPID, firstReturnedMessage)
		return nil, fmt.Errorf("no RanUe Context[AmfUeNgapID: %d, RanUeNgapID: %s]",
			aMFUENGAPID.Value, rANUENGAPID_string)
	}
	if ranUe.Ran != ran {
		cause := &ngapType.Cause{
			Choice: &ngapType.CauseRadioNetwork{
				Value: ngapType.CauseRadioNetworkPresentUnknownLocalUENGAPID,
			},
		}
		if sendErrorIndication {
			ngap_message.SendErrorIndication(ran, aMFUENGAPID, rANUENGAPID, cause, nil)
		}
		removeRanUeByUnknownAmfUeNgapID(ran, aMFUENGAPID, rANUENGAPID, firstReturnedMessage)
		return nil, fmt.Errorf("RanUe Context is not in Ran[AmfUeNgapID: %d, RanUeNgapID: %s]",
			aMFUENGAPID.Value, rANUENGAPID_string)
	}

	if rANUENGAPID == nil || firstReturnedMessage {
		if ranUe.RanUeNgapIdAssigned {
			cause := &ngapType.Cause{
				Choice: &ngapType.CauseRadioNetwork{
					Value: ngapType.CauseRadioNetworkPresentInconsistentRemoteUENGAPID,
				},
			}
			if sendErrorIndication {
				ngap_message.SendErrorIndication(ran, aMFUENGAPID, rANUENGAPID, cause, nil)
			}
			removeRanUeByInvalidUE(ran, aMFUENGAPID, rANUENGAPID)
			return nil, fmt.Errorf("first returned message, but local RanUeNgapID is exist"+
				"[AmfUeNgapID: %d, remote RanUeNgapID: %s, local RanUeNgapID: %d]",
				aMFUENGAPID.Value, rANUENGAPID_string, ranUe.RanUeNgapId)
		}
	} else {
		if ranUe.RanUeNgapId != rANUENGAPID.Value {
			cause := &ngapType.Cause{
				Choice: &ngapType.CauseRadioNetwork{
					Value: ngapType.CauseRadioNetworkPresentInconsistentRemoteUENGAPID,
				},
			}
			if sendErrorIndication {
				ngap_message.SendErrorIndication(ran, aMFUENGAPID, rANUENGAPID, cause, nil)
			}
			removeRanUeByInvalidUE(ran, aMFUENGAPID, rANUENGAPID)
			return nil, fmt.Errorf("inconsistent RanUe ID[AmfUeNgapID: %d, remote RanUeNgapID: %s, local RanUeNgapID: %d]",
				aMFUENGAPID.Value, rANUENGAPID_string, ranUe.RanUeNgapId)
		}
	}
	return ranUe, err
}

func octetStringValue(value *aper.OctetString) []byte {
	if value == nil {
		return nil
	}
	return []byte(*value)
}

func octetStringPointer(value []byte) *aper.OctetString {
	octets := aper.OctetString(value)
	return &octets
}

func causeChoiceRadioNetwork(cause *ngapType.Cause) (*ngapType.CauseRadioNetwork, bool) {
	if cause == nil {
		return nil, false
	}
	value, ok := cause.Choice.(*ngapType.CauseRadioNetwork)
	return value, ok
}

// plainMessageType returns the message type of a plain 5GMM message, or of the plain 5GMM message in an
// integrity protected one (TS 24.501 4.4.6), whether its IEs decode or not; 0 for any other message.
func plainMessageType(pdu []byte) nas_message.MsgType {
	if len(pdu) > int(nas_message.SecHdrLen) && nas_message.Epd(pdu[0]) == nas_message.Epd5GSMobilityMgmtMsg {
		switch nas_message.GetSecHdrType(pdu) {
		case nas_message.SecHdrTypeIntegrityProtected, nas_message.SecHdrTypeIntegrityProtectedWithNew5gNasSecCtx:
			pdu = pdu[nas_message.SecHdrLen:]
		}
	}
	if len(pdu) < int(nas_message.GmmHdrLen) || nas_message.Epd(pdu[0]) != nas_message.Epd5GSMobilityMgmtMsg ||
		nas_message.GetSecHdrType(pdu) != nas_message.SecHdrTypePlainNas {
		return 0
	}
	return nas_message.MsgType(pdu[2])
}
