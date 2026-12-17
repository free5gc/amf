package consumer

import (
	"encoding/base64"
	"net/http"
	"regexp"
	"sync"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	Npcf_AMPolicy "github.com/free5gc/openapi/pcf/AMPolCtrl"
	Npcf_UEPolicy "github.com/free5gc/openapi/pcf/UEPolCtrl"
	sbi_metrics "github.com/free5gc/util/metrics/sbi"
)

type npcfService struct {
	consumer *Consumer

	AMPolicyMu sync.RWMutex
	UEPolicyMu sync.RWMutex

	AMPolicyClients map[string]*Npcf_AMPolicy.APIClient
	UEPolicyClients map[string]*Npcf_UEPolicy.APIClient
}

func (s *npcfService) getUEPolicyClient(uri string) *Npcf_UEPolicy.APIClient {
	if uri == "" {
		return nil
	}
	s.UEPolicyMu.RLock()
	client, ok := s.UEPolicyClients[uri]
	if ok {
		s.UEPolicyMu.RUnlock()
		return client
	}

	configuration := Npcf_UEPolicy.NewConfiguration()
	configuration.SetBasePath(uri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client = Npcf_UEPolicy.NewAPIClient(configuration)

	s.UEPolicyMu.RUnlock()
	s.UEPolicyMu.Lock()
	defer s.UEPolicyMu.Unlock()
	s.UEPolicyClients[uri] = client
	return client
}

func (s *npcfService) getAMPolicyClient(uri string) *Npcf_AMPolicy.APIClient {
	if uri == "" {
		return nil
	}
	s.AMPolicyMu.RLock()
	client, ok := s.AMPolicyClients[uri]
	if ok {
		s.AMPolicyMu.RUnlock()
		return client
	}

	configuration := Npcf_AMPolicy.NewConfiguration()
	configuration.SetBasePath(uri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client = Npcf_AMPolicy.NewAPIClient(configuration)

	s.AMPolicyMu.RUnlock()
	s.AMPolicyMu.Lock()
	defer s.AMPolicyMu.Unlock()
	s.AMPolicyClients[uri] = client
	return client
}

func (s *npcfService) AMPolicyControlCreate(
	ue *amf_context.AmfUe, anType models.AccessType,
) (*models.ProblemDetails, error) {
	client := s.getAMPolicyClient(ue.PcfUri)
	if client == nil {
		return nil, openapi.ReportError("pcf not found")
	}
	amfSelf := amf_context.GetSelf()
	ctx, _, err := amf_context.GetSelf().GetTokenCtxForNFInstance(
		models.Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL, models.Nrf_NFMgmt_NFType_PCF, ue.PcfId)
	if err != nil {
		return nil, err
	}

	policyAssociationRequest := models.Pcf_AMPolCtrl_PolicyAssociationRequest{
		NotificationUri: amfSelf.GetIPv4Uri() + factory.AmfCallbackResUriPrefix + "/am-policy/",
		Supi:            ue.Supi,
		Pei:             ue.Pei,
		Gpsi:            ue.Gpsi,
		AccessType:      anType,
		ServingPlmn: &models.PlmnIdNid{
			Mcc: ue.PlmnId.Mcc,
			Mnc: ue.PlmnId.Mnc,
		},
		Guami:    &amfSelf.ServedGuamiList[0],
		SuppFeat: "0",
	}
	var policyAssociationreq Npcf_AMPolicy.CreateIndividualAMPolicyAssociationRequest

	if ue.AccessAndMobilitySubscriptionData != nil {
		policyAssociationRequest.Rfsp = ue.AccessAndMobilitySubscriptionData.RfspIndex
	}

	policyAssociationreq.SetRequestBody(policyAssociationRequest)

	res, localErr := client.AMPolicyAssociationsCollectionApi.
		CreateIndividualAMPolicyAssociation(ctx, &policyAssociationreq)
	if localErr == nil {
		locationHeader := res.Location
		logger.ConsumerLog.Debugf("location header: %+v", locationHeader)
		ue.AmPolicyUri = locationHeader

		re := regexp.MustCompile("/policies/.*")
		match := re.FindStringSubmatch(locationHeader)

		ue.PolicyAssociationId = match[0][10:]
		ue.AmPolicyAssociation = res.Pcf_AMPolCtrl_PolicyAssociation

		if res.Pcf_AMPolCtrl_PolicyAssociation.Triggers != nil {
			for _, trigger := range res.Pcf_AMPolCtrl_PolicyAssociation.Triggers {
				if trigger == models.Pcf_AMPolCtrl_RequestTrigger_LOC_CH {
					ue.RequestTriggerLocationChange = true
				}
				// if trigger == models.RequestTrigger_PRA_CH {
				// TODO: Presence Reporting Area handling (TS 23.503 6.1.2.5, TS 23.501 5.6.11)
				// }
			}
		}

		logger.ConsumerLog.Debugf("UE AM Policy Association ID: %s", ue.PolicyAssociationId)
		logger.ConsumerLog.Debugf("AmPolicyAssociation: %+v", ue.AmPolicyAssociation)
	} else {
		switch apiErr := localErr.(type) {
		// API error
		case openapi.GenericOpenAPIError:
			switch errorModel := apiErr.Model().(type) {
			case Npcf_AMPolicy.CreateIndividualAMPolicyAssociationError:
				return errorModel.ProblemDetails, nil
			case error:
				return openapi.ProblemDetailsSystemFailure(errorModel.Error()), nil
			default:
				return nil, openapi.ReportError("openapi error")
			}
		case error:
			return openapi.ProblemDetailsSystemFailure(apiErr.Error()), nil
		default:
			return nil, openapi.ReportError("openapi error")
		}
	}
	return nil, nil
}

func (s *npcfService) AMPolicyControlUpdate(
	ue *amf_context.AmfUe, updateRequest models.Pcf_AMPolCtrl_PolicyAssociationUpdateRequest,
) (problemDetails *models.ProblemDetails, err error) {
	client := s.getAMPolicyClient(ue.PcfUri)
	if client == nil {
		return nil, openapi.ReportError("pcf not found")
	}

	ctx, _, err := amf_context.GetSelf().GetTokenCtxForNFInstance(
		models.Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL, models.Nrf_NFMgmt_NFType_PCF, ue.PcfId)
	if err != nil {
		return nil, err
	}

	var policyUpdateReq Npcf_AMPolicy.ReportObservedEventTriggersForIndividualAMPolicyAssociationRequest

	policyUpdateReq.SetPolAssoId(ue.PolicyAssociationId)
	policyUpdateReq.SetRequestBody(updateRequest)

	res, localErr := client.IndividualAMPolicyAssociationDocumentApi.
		ReportObservedEventTriggersForIndividualAMPolicyAssociation(ctx, &policyUpdateReq)
	if localErr == nil {
		if res.Pcf_AMPolCtrl_PolicyUpdate.ServAreaRes != nil {
			ue.AmPolicyAssociation.ServAreaRes = res.Pcf_AMPolCtrl_PolicyUpdate.ServAreaRes
		}
		if res.Pcf_AMPolCtrl_PolicyUpdate.Rfsp != 0 {
			ue.AmPolicyAssociation.Rfsp = res.Pcf_AMPolCtrl_PolicyUpdate.Rfsp
		}
		ue.AmPolicyAssociation.Triggers = res.Pcf_AMPolCtrl_PolicyUpdate.Triggers
		ue.RequestTriggerLocationChange = false
		for _, trigger := range res.Pcf_AMPolCtrl_PolicyUpdate.Triggers {
			if trigger == models.Pcf_AMPolCtrl_RequestTrigger_LOC_CH {
				ue.RequestTriggerLocationChange = true
			}
			// if trigger == models.RequestTrigger_PRA_CH {
			// TODO: Presence Reporting Area handling (TS 23.503 6.1.2.5, TS 23.501 5.6.11)
			// }
		}
	} else {
		switch apiErr := localErr.(type) {
		// API error
		case openapi.GenericOpenAPIError:
			switch errorModel := apiErr.Model().(type) {
			case Npcf_AMPolicy.ReportObservedEventTriggersForIndividualAMPolicyAssociationError:
				return errorModel.ProblemDetails, nil
			case error:
				return openapi.ProblemDetailsSystemFailure(errorModel.Error()), nil
			default:
				err = openapi.ReportError("openapi error")
			}
		case error:
			return openapi.ProblemDetailsSystemFailure(apiErr.Error()), nil
		default:
			err = openapi.ReportError("server no response")
		}
	}
	return nil, err
}

// AMPolicyControlDelete deletes the AM policy association of ue. First it tries again to delete the
// associations of replaced registrations that ue keeps in ReplacedAmPolicyAssociations.
func (s *npcfService) AMPolicyControlDelete(ue *amf_context.AmfUe) (problemDetails *models.ProblemDetails, err error) {
	s.deleteReplacedAMPolicyAssociations(ue)
	problemDetails, err = s.deleteAMPolicyAssociation(amf_context.AmPolicyAssociationRef{
		PcfId:               ue.PcfId,
		PcfUri:              ue.PcfUri,
		PolicyAssociationId: ue.PolicyAssociationId,
	})
	if problemDetails == nil && err == nil {
		ue.RemoveAmPolicyAssociation()
	}
	return problemDetails, err
}

// deleteReplacedAMPolicyAssociations deletes the associations in ue.ReplacedAmPolicyAssociations and keeps
// those that the PCF may still have.
func (s *npcfService) deleteReplacedAMPolicyAssociations(ue *amf_context.AmfUe) {
	var kept []amf_context.AmPolicyAssociationRef
	for _, association := range ue.ReplacedAmPolicyAssociations {
		problemDetails, err := s.deleteAMPolicyAssociation(association)
		switch {
		case problemDetails == nil && err == nil:
			ue.GmmLog.Infof("Deleted AM Policy Association[%s] of a replaced registration",
				association.PolicyAssociationId)
		case AMPolicyAssociationNotFound(problemDetails):
			ue.GmmLog.Infof("PCF has no AM Policy Association[%s] of a replaced registration",
				association.PolicyAssociationId)
		default:
			ue.GmmLog.Warnf("Delete AM Policy Association[%s] of a replaced registration failed: Problem[%+v] Error[%v]",
				association.PolicyAssociationId, problemDetails, err)
			kept = append(kept, association)
		}
	}
	ue.ReplacedAmPolicyAssociations = kept
}

// AMPolicyAssociationNotFound reports whether the PCF rejected a request on an AM policy association
// because it has no such association (TS 29.507 5.7.3), e.g. after it restarted.
func AMPolicyAssociationNotFound(problemDetails *models.ProblemDetails) bool {
	return problemDetails != nil &&
		(problemDetails.Status == http.StatusNotFound || problemDetails.Cause == "POLICY_ASSOCIATION_NOT_FOUND")
}

func (s *npcfService) deleteAMPolicyAssociation(
	association amf_context.AmPolicyAssociationRef,
) (problemDetails *models.ProblemDetails, err error) {
	client := s.getAMPolicyClient(association.PcfUri)
	if client == nil {
		return nil, openapi.ReportError("pcf not found")
	}

	ctx, _, ctxErr := amf_context.GetSelf().GetTokenCtxForNFInstance(
		models.Nrf_NFMgmt_ServiceName_NPCF_AM_POLICY_CONTROL, models.Nrf_NFMgmt_NFType_PCF, association.PcfId)
	if ctxErr != nil {
		return nil, ctxErr
	}

	var deleteReq Npcf_AMPolicy.DeleteIndividualAMPolicyAssociationRequest
	deleteReq.SetPolAssoId(association.PolicyAssociationId)

	_, err = client.IndividualAMPolicyAssociationDocumentApi.DeleteIndividualAMPolicyAssociation(ctx, &deleteReq)
	if err != nil {
		switch apiErr := err.(type) {
		// API error
		case openapi.GenericOpenAPIError:
			switch errorModel := apiErr.Model().(type) {
			case Npcf_AMPolicy.DeleteIndividualAMPolicyAssociationError:
				return errorModel.ProblemDetails, nil
			case error:
				return openapi.ProblemDetailsSystemFailure(errorModel.Error()), nil
			default:
				err = openapi.ReportError("openapi error")
			}
		case error:
			return openapi.ProblemDetailsSystemFailure(apiErr.Error()), nil
		default:
			err = openapi.ReportError("server no response")
		}
	}
	return nil, err
}

// UEPolicyControlCreate creates a Npcf_UEPolicyControl UE Policy Association for ue and, on
// success, decodes the returned UE Policy container (TS 24.526/24.501 Annex D) into ue.UePolicy
// for the caller to deliver over DL NAS Transport (PayloadCntrType_UEPolicy).
//
// Phase 1 scope: delivery of ue.UePolicy is synchronous, piggybacked on this Create response,
// not via an asynchronous Namf_Communication_N1N2MessageTransfer push from PCF - that requires a
// PCF-side SBI consumer for Namf_Communication this phase does not build.
func (s *npcfService) UEPolicyControlCreate(
	ue *amf_context.AmfUe, anType models.AccessType,
) (*models.ProblemDetails, error) {
	client := s.getUEPolicyClient(ue.PcfUri)
	if client == nil {
		return nil, openapi.ReportError("pcf not found")
	}
	amfSelf := amf_context.GetSelf()
	ctx, _, err := amf_context.GetSelf().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL,
		models.Nrf_NFMgmt_NFType_PCF)
	if err != nil {
		return nil, err
	}

	policyAssociationRequest := models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		NotificationUri: amfSelf.GetIPv4Uri() + factory.AmfCallbackResUriPrefix + "/ue-policy/",
		Supi:            ue.Supi,
		Pei:             ue.Pei,
		Gpsi:            ue.Gpsi,
		AccessType:      anType,
		ServingPlmn: &models.PlmnIdNid{
			Mcc: ue.PlmnId.Mcc,
			Mnc: ue.PlmnId.Mnc,
		},
		Guami:    &amfSelf.ServedGuamiList[0],
		SuppFeat: "0",
	}
	var policyAssociationreq Npcf_UEPolicy.CreateIndividualUEPolicyAssociationRequest
	policyAssociationreq.SetRequestBody(policyAssociationRequest)

	res, localErr := client.UEPolicyAssociationsCollectionApi.
		CreateIndividualUEPolicyAssociation(ctx, &policyAssociationreq)
	if localErr == nil {
		locationHeader := res.Location
		logger.ConsumerLog.Debugf("location header: %+v", locationHeader)

		re := regexp.MustCompile("/policies/.*")
		match := re.FindStringSubmatch(locationHeader)
		if len(match) > 0 {
			ue.UePolicyAssociationId = match[0][10:]
		}

		uePolicy := res.Pcf_UEPolCtrl_PolicyAssociation.UePolicy
		if uePolicy != "" {
			decoded, decodeErr := base64.StdEncoding.DecodeString(uePolicy)
			if decodeErr != nil {
				logger.ConsumerLog.Errorf("Decode UePolicy error[%+v]", decodeErr)
			} else {
				ue.UePolicy = decoded
			}
		}

		logger.ConsumerLog.Debugf("UE Policy Association ID: %s", ue.UePolicyAssociationId)
	} else {
		switch apiErr := localErr.(type) {
		// API error
		case openapi.GenericOpenAPIError:
			switch errorModel := apiErr.Model().(type) {
			case Npcf_UEPolicy.CreateIndividualUEPolicyAssociationError:
				return errorModel.ProblemDetails, nil
			case error:
				return openapi.ProblemDetailsSystemFailure(errorModel.Error()), nil
			default:
				return nil, openapi.ReportError("openapi error")
			}
		case error:
			return openapi.ProblemDetailsSystemFailure(apiErr.Error()), nil
		default:
			return nil, openapi.ReportError("openapi error")
		}
	}
	return nil, nil
}

// UEPolicyControlDelete terminates ue's Npcf_UEPolicyControl UE Policy Association, mirroring
// AMPolicyControlDelete above.
func (s *npcfService) UEPolicyControlDelete(ue *amf_context.AmfUe) (problemDetails *models.ProblemDetails, err error) {
	client := s.getUEPolicyClient(ue.PcfUri)
	if client == nil {
		return nil, openapi.ReportError("pcf not found")
	}

	ctx, _, ctxErr := amf_context.GetSelf().GetTokenCtxForNFInstance(
		models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL, models.Nrf_NFMgmt_NFType_PCF, ue.PcfId)
	if ctxErr != nil {
		return nil, ctxErr
	}

	var deleteReq Npcf_UEPolicy.DeleteIndividualUEPolicyAssociationRequest
	deleteReq.SetPolAssoId(ue.UePolicyAssociationId)

	_, err = client.IndividualUEPolicyAssociationDocumentApi.DeleteIndividualUEPolicyAssociation(ctx, &deleteReq)
	if err == nil {
		ue.RemoveUePolicyAssociation()
	} else {
		switch apiErr := err.(type) {
		// API error
		case openapi.GenericOpenAPIError:
			switch errorModel := apiErr.Model().(type) {
			case Npcf_UEPolicy.DeleteIndividualUEPolicyAssociationError:
				return errorModel.ProblemDetails, nil
			case error:
				return openapi.ProblemDetailsSystemFailure(errorModel.Error()), nil
			default:
				err = openapi.ReportError("openapi error")
			}
		case error:
			return openapi.ProblemDetailsSystemFailure(apiErr.Error()), nil
		default:
			err = openapi.ReportError("server no response")
		}
	}
	return nil, err
}
