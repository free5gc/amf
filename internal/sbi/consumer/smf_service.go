package consumer

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/util"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	Nnrf_NFDiscovery "github.com/free5gc/openapi/nrf/NFDisc"
	Nsmf_PDUSession "github.com/free5gc/openapi/smf/PDUSess"
	sbi_metrics "github.com/free5gc/util/metrics/sbi"
)

var n2sminfocon = "N2SmInfo"

func relatedContent(contentID string, content []byte) *multipart.RelatedContent {
	if content == nil {
		return nil
	}
	return &multipart.RelatedContent{
		ContentID: contentID,
		Content:   content,
	}
}

type nsmfService struct {
	consumer *Consumer

	PDUSessionMu sync.RWMutex

	PDUSessionClients map[string]*Nsmf_PDUSession.APIClient
}

func (s *nsmfService) getPDUSessionClient(uri string) *Nsmf_PDUSession.APIClient {
	if uri == "" {
		return nil
	}
	s.PDUSessionMu.RLock()
	client, ok := s.PDUSessionClients[uri]
	if ok {
		s.PDUSessionMu.RUnlock()
		return client
	}

	configuration := Nsmf_PDUSession.NewConfiguration()
	configuration.SetBasePath(uri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client = Nsmf_PDUSession.NewAPIClient(configuration)

	s.PDUSessionMu.RUnlock()
	s.PDUSessionMu.Lock()
	defer s.PDUSessionMu.Unlock()
	s.PDUSessionClients[uri] = client
	return client
}

func (s *nsmfService) SelectSmf(
	ue *amf_context.AmfUe,
	anType models.AccessType,
	pduSessionID int32,
	snssai models.Snssai,
	dnn string,
) (*amf_context.SmContext, uint8, error) {
	ue.GmmLog.Infof("Select SMF [snssai: %+v, dnn: %+v]", snssai, dnn)

	nrfUri := ue.ServingAMF().NrfUri // default NRF URI is pre-configured by AMF

	nsiInformation := ue.GetNsiInformationFromSnssai(anType, snssai)
	if nsiInformation == nil {
		if ue.NssfUri == "" {
			if err := s.consumer.SelectNssfWithTimeout(ue, nrfUri); err != nil {
				return nil, ie.Cause5GMM_PayloadWasNotForwarded, err
			}
		}

		response, problemDetails, err := s.consumer.NSSelectionGetForPduSession(ue, snssai)
		if err != nil {
			err = fmt.Errorf("NSSelection Get Error[%+v]", err)
			return nil, ie.Cause5GMM_PayloadWasNotForwarded, err
		} else if problemDetails != nil {
			err = fmt.Errorf("NSSelection Get Failed Problem[%+v]", problemDetails)
			return nil, ie.Cause5GMM_PayloadWasNotForwarded, err
		}
		nsiInformation = response.NsiInformation
	}

	smContext := amf_context.NewSmContext(pduSessionID)
	smContext.SetSnssai(snssai)
	smContext.SetDnn(dnn)
	smContext.SetAccessType(anType)

	if nsiInformation == nil {
		ue.GmmLog.Warnf("nsiInformation is still nil, use default NRF[%s]", nrfUri)
	} else {
		smContext.SetNsInstance(nsiInformation.NsiId)
		nrfApiUri, err := url.Parse(nsiInformation.NrfId)
		if err != nil {
			ue.GmmLog.Errorf("Parse NRF URI error, use default NRF[%s]", nrfUri)
		} else {
			nrfUri = fmt.Sprintf("%s://%s", nrfApiUri.Scheme, nrfApiUri.Host)
		}
	}

	param := Nnrf_NFDiscovery.SearchNFInstancesRequest{
		ServiceNames: []models.Nrf_NFMgmt_ServiceName{models.Nrf_NFMgmt_ServiceName_NSMF_PDUSESSION},
		Dnn:          &dnn,
		Snssais:      []models.Snssai{snssai},
	}
	if ue.PlmnId.Mcc != "" {
		param.TargetPlmnList = append(param.TargetPlmnList, ue.PlmnId)
	}
	if amf_context.GetSelf().Locality != "" {
		param.PreferredLocality = &amf_context.GetSelf().Locality
	}

	ue.GmmLog.Debugf("Search SMF from NRF[%s]", nrfUri)

	result, err := s.consumer.SendSearchNFInstances(nrfUri, models.Nrf_NFMgmt_NFType_SMF,
		models.Nrf_NFMgmt_NFType_AMF, &param)
	if err != nil {
		return nil, ie.Cause5GMM_PayloadWasNotForwarded, err
	}

	if len(result.NfInstances) == 0 {
		err = fmt.Errorf("DNN[%s] is not supported or not subscribed in the slice[Snssai: %+v]", dnn, snssai)
		return nil, ie.Cause5GMM_DNNNotSupportedOrNotSubscribedInTheSlice, err
	}

	smf, smfUri := util.SelectNFService(
		result.NfInstances,
		models.Nrf_NFMgmt_ServiceName_NSMF_PDUSESSION,
	)

	// Per 3GPP TS 24.501 V18.11.1, clause 5.4.5.3.2,
	// use 5GMM cause #90 when the N1 SM payload cannot be
	// forwarded for reasons other than the specified DNN conditions.
	if smf == nil || smfUri == "" || smf.NfInstanceId == "" {
		return nil, ie.Cause5GMM_PayloadWasNotForwarded,
			fmt.Errorf("no usable SMF nsmf-pdusession service found")
	}
	smContext.SetSmfID(smf.NfInstanceId)
	smContext.SetSmfUri(smfUri)
	return smContext, 0, nil
}

func (s *nsmfService) SendCreateSmContextRequest(ue *amf_context.AmfUe, smContext *amf_context.SmContext,
	requestType *models.Smf_PDUSess_RequestType, nasPdu []byte) (
	smContextRef string, errorResponse *models.PostSmContextsResponse400,
	problemDetail *models.ProblemDetails, err1 error,
) {
	smContextCreateData := s.buildCreateSmContextRequest(ue, smContext, nil)

	postSmContextsRequest := Nsmf_PDUSession.PostSmContextsRequest{
		RequestBody: &models.PostSmContextsRequestBody{
			JsonData:              &smContextCreateData,
			BinaryDataN1SmMessage: relatedContent("n1SmMsg", nasPdu),
		},
	}

	client := s.getPDUSessionClient(smContext.SmfUri())
	if client == nil {
		return "", nil, nil, openapi.ReportError("smf not found")
	}

	ctx, _, err := amf_context.GetSelf().GetTokenCtxForNFInstance(
		models.Nrf_NFMgmt_ServiceName_NSMF_PDUSESSION, models.Nrf_NFMgmt_NFType_SMF, smContext.SmfID())
	if err != nil {
		return "", nil, nil, err
	}
	postSmContextReponse, localErr := client.SMContextsCollectionApi.
		PostSmContexts(ctx, &postSmContextsRequest)
	if localErr == nil {
		location := postSmContextReponse.Location

		if location == "" {
			return "", nil, nil, fmt.Errorf("SMF returned empty Location header")
		}

		parsed, parseErr := url.Parse(location)
		if parseErr != nil {
			return "", nil, nil, fmt.Errorf("SMF returned invalid Location URI: %w", parseErr)
		}

		_, contextID, found := strings.Cut(
			parsed.Path,
			"/nsmf-pdusession/v1/sm-contexts/",
		)
		if !found || contextID == "" || strings.Contains(contextID, "/") {
			return "", nil, nil, fmt.Errorf(
				"SMF Location must identify an individual SM context with a non-empty reference",
			)
		}

		smContextRef = "urn:uuid:" + contextID
	} else {
		errorResponse, problemDetail, err1 = createSmContextErrorAnswer(localErr)
	}
	return smContextRef, errorResponse, problemDetail, err1
}

// createSmContextErrorAnswer reads the error of an SM context create. An error answer of the SMF with an
// SmContextCreateError (TS 29.502 6.1.3.2.3.1), whatever its status code, or with ProblemDetails is the SMF's
// answer to the request and not an error of sending it. The SmContextCreateError, which then has its mandatory
// error, carries the N1 SM message for the UE, such as a PDU SESSION ESTABLISHMENT REJECT.
func createSmContextErrorAnswer(localErr error) (
	errorResponse *models.PostSmContextsResponse400, problemDetail *models.ProblemDetails, err error,
) {
	err = localErr
	switch errType := localErr.(type) {
	// API error
	case openapi.GenericOpenAPIError:
		switch errModel := errType.Model().(type) {
		case Nsmf_PDUSession.PostSmContextsError:
			problemDetail = errModel.ProblemDetails
			for _, answer := range []*models.PostSmContextsResponse400{
				errModel.PostSmContextsResponse400,
				(*models.PostSmContextsResponse400)(errModel.PostSmContextsResponse403),
				(*models.PostSmContextsResponse400)(errModel.PostSmContextsResponse404),
				(*models.PostSmContextsResponse400)(errModel.PostSmContextsResponse500),
				(*models.PostSmContextsResponse400)(errModel.PostSmContextsResponse503),
				(*models.PostSmContextsResponse400)(errModel.PostSmContextsResponse504),
			} {
				// Another body, such as the ProblemDetails of an SCP, decodes without the mandatory error.
				if answer != nil && answer.JsonData != nil && answer.JsonData.Error != nil {
					errorResponse = answer
				}
			}
			if errorResponse != nil || problemDetail != nil {
				err = nil
			}
		case error:
			err = errModel
		default:
			err = openapi.ReportError("openapi error")
		}
	case error:
		problemDetail = openapi.ProblemDetailsSystemFailure(err.Error())
	default:
		err = openapi.ReportError("server no response")
	}
	return errorResponse, problemDetail, err
}

func (s *nsmfService) buildCreateSmContextRequest(ue *amf_context.AmfUe, smContext *amf_context.SmContext,
	requestType *models.Smf_PDUSess_RequestType,
) (smContextCreateData models.Smf_PDUSess_SmContextCreateData) {
	context := amf_context.GetSelf()
	smContextCreateData.Supi = ue.Supi
	smContextCreateData.UnauthenticatedSupi = ue.UnauthenticatedSupi
	smContextCreateData.Pei = ue.Pei
	smContextCreateData.Gpsi = ue.Gpsi
	smContextCreateData.PduSessionId = smContext.PduSessionID()
	snssai := smContext.Snssai()
	smContextCreateData.SNssai = &snssai
	smContextCreateData.Dnn = smContext.Dnn()
	smContextCreateData.ServingNfId = context.NfId
	smContextCreateData.Guami = &context.ServedGuamiList[0]
	smContextCreateData.ServingNetwork = context.ServedGuamiList[0].PlmnId
	if requestType != nil {
		smContextCreateData.RequestType = *requestType
	}
	smContextCreateData.N1SmMsg = new(models.RefToBinaryData)
	smContextCreateData.N1SmMsg.ContentId = "n1SmMsg"
	smContextCreateData.AnType = smContext.AccessType()
	if ue.RatType != "" {
		smContextCreateData.RatType = ue.RatType
	}
	smContextCreateData.UeLocation = &ue.Location
	smContextCreateData.UeTimeZone = ue.TimeZone
	smContextCreateData.SmContextStatusUri = context.GetIPv4Uri() + factory.AmfCallbackResUriPrefix + "/smContextStatus/" +
		ue.Supi + "/" + strconv.Itoa(int(smContext.PduSessionID()))

	return smContextCreateData
}

// Upadate SmContext Request
// servingNfId, smContextStatusUri, guami, servingNetwork -> amf change
// anType -> anType change
// ratType -> ratType change
// presenceInLadn -> Service Request , Xn handover, N2 handover and dnn is a ladn
// ueLocation -> the user location has changed or the user plane of the PDU session is deactivated
// upCnxState -> request the activation or the deactivation of the user plane connection of the PDU session
// hoState -> the preparation, execution or cancellation of a handover of the PDU session
// toBeSwitch -> Xn Handover to request to switch the PDU session to a new downlink N3 tunnel endpoint
// failedToBeSwitch -> indicate that the PDU session failed to be setup in the target RAN
// targetId, targetServingNfId(preparation with AMF change) -> N2 handover
// release -> duplicated PDU Session Id in subclause 5.2.2.3.11, slice not available in subclause 5.2.2.3.12
// ngApCause -> e.g. the NGAP cause for requesting to deactivate the user plane connection of the PDU session.
// 5gMmCauseValue -> AMF received a 5GMM cause code from the UE e.g 5GMM Status message in response to
// a Downlink NAS Transport message carrying 5GSM payload
// anTypeCanBeChanged

func (s *nsmfService) SendUpdateSmContextActivateUpCnxState(
	ue *amf_context.AmfUe, smContext *amf_context.SmContext, accessType models.AccessType) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	updateData.UpCnxState = models.Smf_PDUSess_UpCnxState_ACTIVATING
	if !amf_context.CompareUserLocation(ue.Location, smContext.UserLocation()) {
		updateData.UeLocation = &ue.Location
	}
	if smContext.AccessType() != accessType {
		updateData.AnType = smContext.AccessType()
	}
	if ladn, ok := ue.ServingAMF().LadnPool[smContext.Dnn()]; ok {
		if amf_context.InTaiList(ue.Tai, ladn.TaiList) {
			updateData.PresenceInLadn = models.PresenceState_IN_AREA
		}
	}
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, nil)
}

func (s *nsmfService) SendUpdateSmContextDeactivateUpCnxState(ueLocation *models.UserLocation,
	smContext *amf_context.SmContext, cause amf_context.CauseAll) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	updateData.UpCnxState = models.Smf_PDUSess_UpCnxState_DEACTIVATED
	updateData.UeLocation = ueLocation
	if cause.Cause != nil {
		updateData.Cause = *cause.Cause
	}
	if cause.NgapCause != nil {
		updateData.NgApCause = cause.NgapCause
	}
	if cause.Var5GmmCause != nil {
		updateData.Var5gMmCauseValue = *cause.Var5GmmCause
	}
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, nil)
}

func (s *nsmfService) SendUpdateSmContextChangeAccessType(ue *amf_context.AmfUe,
	smContext *amf_context.SmContext, anTypeCanBeChanged bool) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	updateData.AnTypeCanBeChanged = anTypeCanBeChanged
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, nil)
}

func (s *nsmfService) SendUpdateSmContextN2Info(
	ue *amf_context.AmfUe, smContext *amf_context.SmContext, n2SmType models.Smf_PDUSess_N2SmInfoType, n2SmInfo []byte) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	updateData.N2SmInfoType = n2SmType
	updateData.N2SmInfo = new(models.RefToBinaryData)
	updateData.N2SmInfo.ContentId = n2sminfocon
	updateData.UeLocation = &ue.Location
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, n2SmInfo)
}

func (s *nsmfService) SendUpdateSmContextXnHandover(
	ue *amf_context.AmfUe, smContext *amf_context.SmContext, n2SmType models.Smf_PDUSess_N2SmInfoType, n2SmInfo []byte) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	if n2SmType != "" {
		updateData.N2SmInfoType = n2SmType
		updateData.N2SmInfo = new(models.RefToBinaryData)
		updateData.N2SmInfo.ContentId = n2sminfocon
	}
	updateData.ToBeSwitched = true
	updateData.UeLocation = &ue.Location
	if ladn, ok := ue.ServingAMF().LadnPool[smContext.Dnn()]; ok {
		if amf_context.InTaiList(ue.Tai, ladn.TaiList) {
			updateData.PresenceInLadn = models.PresenceState_IN_AREA
		} else {
			updateData.PresenceInLadn = models.PresenceState_OUT_OF_AREA
		}
	}
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, n2SmInfo)
}

func (s *nsmfService) SendUpdateSmContextXnHandoverFailed(
	ue *amf_context.AmfUe, smContext *amf_context.SmContext, n2SmType models.Smf_PDUSess_N2SmInfoType, n2SmInfo []byte) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	if n2SmType != "" {
		updateData.N2SmInfoType = n2SmType
		updateData.N2SmInfo = new(models.RefToBinaryData)
		updateData.N2SmInfo.ContentId = n2sminfocon
	}
	updateData.FailedToBeSwitched = true
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, n2SmInfo)
}

func (s *nsmfService) SendUpdateSmContextN2HandoverPreparing(
	ue *amf_context.AmfUe,
	smContext *amf_context.SmContext,
	n2SmType models.Smf_PDUSess_N2SmInfoType,
	n2SmInfo []byte, amfid string, targetId *models.Amf_Comm_NgRanTargetId) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	if n2SmType != "" {
		updateData.N2SmInfoType = n2SmType
		updateData.N2SmInfo = new(models.RefToBinaryData)
		updateData.N2SmInfo.ContentId = n2sminfocon
	}
	updateData.HoState = models.Smf_PDUSess_HoState_PREPARING
	updateData.TargetId = targetId
	// amf changed in same plmn
	if amfid != "" {
		updateData.TargetServingNfId = amfid
	}
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, n2SmInfo)
}

func (s *nsmfService) SendUpdateSmContextN2HandoverPrepared(
	ue *amf_context.AmfUe, smContext *amf_context.SmContext, n2SmType models.Smf_PDUSess_N2SmInfoType, n2SmInfo []byte) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	if n2SmType != "" {
		updateData.N2SmInfoType = n2SmType
		updateData.N2SmInfo = new(models.RefToBinaryData)
		updateData.N2SmInfo.ContentId = n2sminfocon
	}
	updateData.HoState = models.Smf_PDUSess_HoState_PREPARED
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, n2SmInfo)
}

func (s *nsmfService) SendUpdateSmContextN2HandoverComplete(
	ue *amf_context.AmfUe, smContext *amf_context.SmContext, amfid string, guami *models.Guami) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	updateData.HoState = models.Smf_PDUSess_HoState_COMPLETED
	updateData.UeLocation = &ue.Location
	if amfid != "" {
		updateData.ServingNfId = amfid
		updateData.ServingNetwork = guami.PlmnId
		updateData.Guami = guami
	}
	if ladn, ok := ue.ServingAMF().LadnPool[smContext.Dnn()]; ok {
		if amf_context.InTaiList(ue.Tai, ladn.TaiList) {
			updateData.PresenceInLadn = models.PresenceState_IN_AREA
		} else {
			updateData.PresenceInLadn = models.PresenceState_OUT_OF_AREA
		}
	}
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, nil)
}

func (s *nsmfService) SendUpdateSmContextN2HandoverCanceled(ue *amf_context.AmfUe,
	smContext *amf_context.SmContext, cause amf_context.CauseAll) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	// nolint openapi/model misspelling
	updateData.HoState = models.Smf_PDUSess_HoState_CANCELLED
	if cause.Cause != nil {
		updateData.Cause = *cause.Cause
	}
	if cause.NgapCause != nil {
		updateData.NgApCause = cause.NgapCause
	}
	if cause.Var5GmmCause != nil {
		updateData.Var5gMmCauseValue = *cause.Var5GmmCause
	}
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, nil)
}

func (s *nsmfService) SendUpdateSmContextHandoverBetweenAccessType(
	ue *amf_context.AmfUe, smContext *amf_context.SmContext, targetAccessType models.AccessType, n1SmMsg []byte) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	updateData.AnType = targetAccessType
	if n1SmMsg != nil {
		updateData.N1SmMsg = new(models.RefToBinaryData)
		updateData.N1SmMsg.ContentId = "N1Msg"
	}
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, n1SmMsg, nil)
}

func (s *nsmfService) SendUpdateSmContextHandoverBetweenAMF(
	ue *amf_context.AmfUe, smContext *amf_context.SmContext, amfid string, guami *models.Guami, activate bool) (
	*models.UpdateSmContextResponse200, *models.UpdateSmContextResponse400, *models.ProblemDetails, error,
) {
	updateData := models.Smf_PDUSess_SmContextUpdateData{}
	updateData.ServingNfId = amfid
	updateData.ServingNetwork = guami.PlmnId
	updateData.Guami = guami
	if activate {
		updateData.UpCnxState = models.Smf_PDUSess_UpCnxState_ACTIVATING
		if !amf_context.CompareUserLocation(ue.Location, smContext.UserLocation()) {
			updateData.UeLocation = &ue.Location
		}
		if ladn, ok := ue.ServingAMF().LadnPool[smContext.Dnn()]; ok {
			if amf_context.InTaiList(ue.Tai, ladn.TaiList) {
				updateData.PresenceInLadn = models.PresenceState_IN_AREA
			}
		}
	}
	return s.consumer.SendUpdateSmContextRequest(smContext, &updateData, nil, nil)
}

func (s *nsmfService) SendUpdateSmContextRequest(smContext *amf_context.SmContext,
	updateData *models.Smf_PDUSess_SmContextUpdateData, n1Msg []byte, n2Info []byte) (
	response *models.UpdateSmContextResponse200, errorResponse *models.UpdateSmContextResponse400,
	problemDetail *models.ProblemDetails, err1 error,
) {
	client := s.getPDUSessionClient(smContext.SmfUri())
	if client == nil {
		return nil, nil, nil, openapi.ReportError("smf not found")
	}

	smCtxRef := smContext.SmContextRef()
	updateSmContextRequest := Nsmf_PDUSession.UpdateSmContextRequest{
		SmContextRef: &smCtxRef,
		RequestBody: &models.UpdateSmContextRequestBody{
			JsonData:                  updateData,
			BinaryDataN1SmMessage:     relatedContent("N1Msg", n1Msg),
			BinaryDataN2SmInformation: relatedContent(n2sminfocon, n2Info),
		},
	}

	ctx, _, err := amf_context.GetSelf().GetTokenCtxForNFInstance(
		models.Nrf_NFMgmt_ServiceName_NSMF_PDUSESSION, models.Nrf_NFMgmt_NFType_SMF, smContext.SmfID())
	if err != nil {
		return nil, nil, nil, err
	}
	updateSmContextReponse, localErr := client.IndividualSMContextApi.
		UpdateSmContext(ctx, &updateSmContextRequest)
	if localErr == nil {
		response = updateSmContextReponse.UpdateSmContextResponse200
	} else {
		errorResponse, problemDetail, err1 = updateSmContextErrorAnswer(localErr)
	}
	return response, errorResponse, problemDetail, err1
}

// updateSmContextErrorAnswer reads the error of an SM context update as createSmContextErrorAnswer does for a
// create. The SmContextUpdateError (TS 29.502 6.1.3.3.4.2.2), which then has its mandatory error, carries the N1 SM
// message for the UE, such as a 5GSM STATUS or a PDU SESSION MODIFICATION REJECT.
func updateSmContextErrorAnswer(localErr error) (
	errorResponse *models.UpdateSmContextResponse400, problemDetail *models.ProblemDetails, err error,
) {
	err = localErr
	switch errType := localErr.(type) {
	// API error
	case openapi.GenericOpenAPIError:
		switch errModel := errType.Model().(type) {
		case Nsmf_PDUSession.UpdateSmContextError:
			problemDetail = errModel.ProblemDetails
			for _, answer := range []*models.UpdateSmContextResponse400{
				errModel.UpdateSmContextResponse400,
				(*models.UpdateSmContextResponse400)(errModel.UpdateSmContextResponse403),
				(*models.UpdateSmContextResponse400)(errModel.UpdateSmContextResponse404),
				(*models.UpdateSmContextResponse400)(errModel.UpdateSmContextResponse500),
				(*models.UpdateSmContextResponse400)(errModel.UpdateSmContextResponse503),
				(*models.UpdateSmContextResponse400)(errModel.UpdateSmContextResponse504),
			} {
				// Another body, such as the ProblemDetails of an SCP, decodes without the mandatory error.
				if answer != nil && answer.JsonData != nil && answer.JsonData.Error != nil {
					errorResponse = answer
				}
			}
			if errorResponse != nil || problemDetail != nil {
				err = nil
			}
		case error:
			err = errModel
		default:
			err = openapi.ReportError("openapi error")
		}
	case error:
		problemDetail = openapi.ProblemDetailsSystemFailure(err.Error())
	default:
		err = openapi.ReportError("server no response")
	}
	return errorResponse, problemDetail, err
}

// Release SmContext Request

func (s *nsmfService) SendReleaseSmContextRequest(ue *amf_context.AmfUe, smContext *amf_context.SmContext,
	cause *amf_context.CauseAll, n2SmInfoType models.Smf_PDUSess_N2SmInfoType,
	n2Info []byte,
) (detail *models.ProblemDetails, err error) {
	client := s.getPDUSessionClient(smContext.SmfUri())
	if client == nil {
		return nil, openapi.ReportError("smf not found")
	}

	releaseData := s.buildReleaseSmContextRequest(ue, cause, n2SmInfoType, n2Info)

	smCtxRef := smContext.SmContextRef()
	releaseSmContextRequest := Nsmf_PDUSession.ReleaseSmContextRequest{
		SmContextRef: &smCtxRef,
		RequestBody: &models.ReleaseSmContextRequestBody{
			JsonData:                  &releaseData,
			BinaryDataN2SmInformation: relatedContent(n2sminfocon, n2Info),
		},
	}

	ctx, _, err := amf_context.GetSelf().GetTokenCtxForNFInstance(
		models.Nrf_NFMgmt_ServiceName_NSMF_PDUSESSION, models.Nrf_NFMgmt_NFType_SMF, smContext.SmfID())
	if err != nil {
		return nil, err
	}
	_, localErr := client.IndividualSMContextApi.ReleaseSmContext(
		ctx, &releaseSmContextRequest)

	if localErr == nil {
		ue.DeleteSmContext(smContext.PduSessionID())
	} else {
		err = localErr
		switch apiErr := localErr.(type) {
		// API error
		case openapi.GenericOpenAPIError:
			switch errorModel := apiErr.Model().(type) {
			case Nsmf_PDUSession.ReleaseSmContextError:
				detail = errorModel.ProblemDetails
			case error:
				detail = openapi.ProblemDetailsSystemFailure(errorModel.Error())
			default:
				err = openapi.ReportError("openapi error")
			}
		case error:
			detail = openapi.ProblemDetailsSystemFailure(apiErr.Error())
		default:
			err = openapi.ReportError("openapi error")
		}
	}
	return detail, err
}

// SmContextNotFound reports whether the SMF answered a request on an SM context that it has no such
// context (404 CONTEXT_NOT_FOUND, TS 29.502 6.1.7.3). The HTTP status is taken from err: free5GC's SMF
// answers with an SmContextUpdateError, which decodes into a ProblemDetails without status and cause.
func SmContextNotFound(problemDetails *models.ProblemDetails, err error) bool {
	var apiErr openapi.GenericOpenAPIError
	return errors.As(err, &apiErr) && apiErr.ErrorStatus == http.StatusNotFound && problemDetails != nil &&
		(problemDetails.Cause == "" || problemDetails.Cause == "CONTEXT_NOT_FOUND")
}

func (s *nsmfService) buildReleaseSmContextRequest(
	ue *amf_context.AmfUe, cause *amf_context.CauseAll, n2SmInfoType models.Smf_PDUSess_N2SmInfoType, n2Info []byte) (
	releaseData models.Smf_PDUSess_SmContextReleaseData,
) {
	if cause != nil {
		if cause.Cause != nil {
			releaseData.Cause = *cause.Cause
		}
		if cause.NgapCause != nil {
			releaseData.NgApCause = cause.NgapCause
		}
		if cause.Var5GmmCause != nil {
			releaseData.Var5gMmCauseValue = *cause.Var5GmmCause
		}
	}
	if ue.TimeZone != "" {
		releaseData.UeTimeZone = ue.TimeZone
	}
	if n2Info != nil {
		releaseData.N2SmInfoType = n2SmInfoType
		releaseData.N2SmInfo = &models.RefToBinaryData{
			ContentId: n2sminfocon,
		}
	}
	// TODO: other param(ueLocation...)
	return
}
