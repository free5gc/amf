package sbi

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	business_metrics "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/metrics/sbi"
)

func (s *Server) getNotificationRoutes() []Route {
	return []Route{
		{
			Name:    "AmPolicyControlUpdateNotifyUpdate",
			Method:  http.MethodPost,
			Pattern: "/am-policy/:polAssoId/update",
			APIFunc: s.HTTPAmPolicyControlUpdateNotifyUpdate,
		},
		{
			Name:    "AmPolicyControlUpdateNotifyTerminate",
			Method:  http.MethodPost,
			Pattern: "/am-policy/:polAssoId/terminate",
			APIFunc: s.HTTPAmPolicyControlUpdateNotifyTerminate,
		},
		{
			Name:    "SmContextStatusNotify",
			Method:  http.MethodPost,
			Pattern: "/smContextStatus/:supi/:pduSessionId",
			APIFunc: s.HTTPSmContextStatusNotify,
		},
		{
			Name:    "N1MessageNotify",
			Method:  http.MethodPost,
			Pattern: "/n1-message-notify",
			APIFunc: s.HTTPN1MessageNotify,
		},
		{
			Name:    "HandleDeregistrationNotification",
			Method:  http.MethodPost,
			Pattern: "/deregistration/:ueid",
			APIFunc: s.HTTPHandleDeregistrationNotification,
		},
	}
}

func (s *Server) HTTPAmPolicyControlUpdateNotifyUpdate(c *gin.Context) {
	var policyUpdate models.Pcf_AMPolCtrl_PolicyUpdate

	requestBody, err := c.GetRawData()
	if err != nil {
		logger.CallbackLog.Errorf("Get Request Body error: %+v", err)
		problemDetail := models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(http.StatusInternalServerError, problemDetail)
		return
	}

	err = openapi.Deserialize(&policyUpdate, requestBody, "application/json")
	if err != nil {
		logger.CallbackLog.Errorf("%s%+v", reqbody, err)
		rsp := models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: "The request body is malformed or does not match the expected schema.",
			Cause:  "INVALID_MSG_FORMAT",
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, rsp.Cause)
		c.Header("Content-Type", "application/problem+json")
		c.JSON(http.StatusBadRequest, rsp)
		return
	}
	s.Processor().HandleAmPolicyControlUpdateNotifyUpdate(c, policyUpdate)
}

func (s *Server) HTTPAmPolicyControlUpdateNotifyTerminate(c *gin.Context) {
	var terminationNotification models.Pcf_AMPolCtrl_TerminationNotification

	requestBody, err := c.GetRawData()
	if err != nil {
		logger.CallbackLog.Errorf("Get Request Body error: %+v", err)
		problemDetail := models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(http.StatusInternalServerError, problemDetail)
		return
	}

	err = openapi.Deserialize(&terminationNotification, requestBody, "application/json")
	if err != nil {
		logger.CallbackLog.Errorf("%s%+v", reqbody, err)
		rsp := models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: "The request body is malformed or does not match the expected schema.",
			Cause:  "INVALID_MSG_FORMAT",
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, rsp.Cause)
		c.Header("Content-Type", "application/problem+json")
		c.JSON(http.StatusBadRequest, rsp)
		return
	}
	s.Processor().HandleAmPolicyControlUpdateNotifyTerminate(c, terminationNotification)
}

func (s *Server) HTTPN1MessageNotify(c *gin.Context) {
	var n1MessageNotify models.N1MessageNotifyRequestBody
	n1MessageNotify.JsonData = new(models.Amf_Comm_N1MessageNotification)

	err := c.ShouldBindWith(&n1MessageNotify, openapi.MultipartRelatedBinding{})
	if err != nil {
		logger.CallbackLog.Errorf("%s%+v", reqbody, err)
		rsp := models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: "The request body is malformed or does not match the expected schema.",
			Cause:  "INVALID_MSG_FORMAT",
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, rsp.Cause)
		c.Header("Content-Type", "application/problem+json")
		c.JSON(http.StatusBadRequest, rsp)
		return
	}
	s.Processor().HandleN1MessageNotify(c, n1MessageNotify)
}

func (s *Server) HTTPSmContextStatusNotify(c *gin.Context) {
	var smContextStatusNotification models.Smf_PDUSess_SmContextStatusNotification

	requestBody, err := c.GetRawData()
	if err != nil {
		logger.CallbackLog.Errorf("Get Request Body error: %+v", err)
		problemDetail := models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(http.StatusInternalServerError, problemDetail)
		return
	}

	err = openapi.Deserialize(&smContextStatusNotification, requestBody, "application/json")
	if err != nil {
		logger.CallbackLog.Errorf("%s%+v", reqbody, err)
		rsp := models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: "The request body is malformed or does not match the expected schema.",
			Cause:  "INVALID_MSG_FORMAT",
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, rsp.Cause)
		c.Header("Content-Type", "application/problem+json")
		c.JSON(http.StatusBadRequest, rsp)
		return
	}

	s.Processor().HandleSmContextStatusNotify(c, smContextStatusNotification)
}

func (s *Server) HTTPHandleDeregistrationNotification(c *gin.Context) {
	// TS 23.502 - 4.2.2.2.2 - step 14d
	logger.CallbackLog.Traceln("Handle Deregistration Notification")

	var deregData models.Udm_UECM_DeregistrationData

	requestBody, err := c.GetRawData()
	if err != nil {
		logger.CallbackLog.Errorf("Get Request Body error: %+v", err)
		problemDetails := models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(http.StatusInternalServerError, problemDetails)
		return
	}

	err = openapi.Deserialize(&deregData, requestBody, "application/json")
	if err != nil {
		problemDetails := models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: "The request body is malformed or does not match the expected schema.",
			Cause:  "INVALID_MSG_FORMAT",
		}
		logger.CallbackLog.Errorf("%s%+v", reqbody, err)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.Header("Content-Type", "application/problem+json")
		c.JSON(http.StatusBadRequest, problemDetails)
		return
	}

	ueid := c.Param("ueid")
	ue, ok := amf_context.GetSelf().AmfUeFindByUeContextID(ueid)
	if !ok {
		logger.CallbackLog.Errorf("AmfUe Context[%s] not found", ueid)
		problemDetails := models.ProblemDetails{
			Status: http.StatusNotFound,
			Cause:  "CONTEXT_NOT_FOUND",
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(http.StatusNotFound, problemDetails)
		return
	}

	problemDetails, err := s.DeregistrationNotificationProcedure(ue, deregData)
	if problemDetails != nil {
		ue.GmmLog.Errorf("Deregistration Notification Procedure Failed Problem[%+v]", problemDetails)
	} else if err != nil {
		ue.GmmLog.Errorf("Deregistration Notification Procedure Error[%v]", err.Error())
	}
	// TS 23.503 - 5.3.2.3.2 UDM initiated NF Deregistration
	// The AMF acknowledges the Nudm_UECM_DeRegistrationNotification to the UDM.
	c.Status(http.StatusNoContent)
}

// TS 23.502 - 4.2.2.3.3 Network-initiated Deregistration
// The AMF can initiate this procedure for either explicit (e.g. by O&M intervention) or
// implicit (e.g. expiring of Implicit Deregistration timer)
func (s *Server) DeregistrationNotificationProcedure(
	ue *amf_context.AmfUe,
	deregData models.Udm_UECM_DeregistrationData,
) (
	problemDetails *models.ProblemDetails, err error,
) {
	target := deregData.AccessType
	var other models.AccessType
	switch target {
	case models.AccessType_3_GPP_ACCESS:
		other = models.AccessType_NON_3_GPP_ACCESS
	case models.AccessType_NON_3_GPP_ACCESS:
		other = models.AccessType_3_GPP_ACCESS
	default:
		return nil, fmt.Errorf("invalid access type %q", target)
	}
	if ue.State[target] == nil || ue.State[other] == nil {
		return nil, fmt.Errorf("missing GMM state for access type %q or %q", target, other)
	}

	// The AMF does not send the Deregistration Request message to the UE for Implicit Deregistration.
	if deregData.DeregReason == models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION {
		// TS 23.502 - 4.2.2.2.2 General Registration
		// Invokes the Nsmf_PDUSession_ReleaseSMContext for the corresponding access type
		ue.SmContextList.Range(func(key, value interface{}) bool {
			smContext := value.(*amf_context.SmContext)
			if smContext.AccessType() == deregData.AccessType {
				problemDetails, err = s.Consumer().SendReleaseSmContextRequest(ue, smContext, nil, "", nil)
				if problemDetails != nil {
					ue.GmmLog.Errorf("Release SmContext Failed Problem[%+v]", problemDetails)
				} else if err != nil {
					ue.GmmLog.Errorf("Release SmContext Error[%v]", err.Error())
				}
			}
			return true
		})
	}

	// Preserve the UE context while the other access is not deregistered.
	if !ue.State[other].Is(amf_context.Deregistered) {
		if deregData.DeregReason == models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION &&
			ue.State[target].Is(amf_context.Registered) {
			// Update the target state directly and account for the skipped FSM metrics.
			business_metrics.DecrGmmStateGauge(string(target), string(amf_context.Registered), ue.GmmStateEnterTime)
			if ue.CmConnect(target) {
				business_metrics.DecrUeConnectivityGauge(target)
			}
			business_metrics.IncrGmmTransitionCounter(string(amf_context.Registered), string(amf_context.Deregistered))
			ue.State[target].Set(amf_context.Deregistered)
			if ranUe := ue.GetRanUe(target); ranUe != nil {
				if removeErr := ranUe.Remove(); removeErr != nil {
					ue.GmmLog.Errorf("Remove target RanUe failed: %v", removeErr)
				}
			}
			ue.RegistrationArea[target] = nil
			delete(ue.AllowedNssai, target)
		}
		if target == models.AccessType_3_GPP_ACCESS {
			ue.Stop3GPPReachabilityTimers()
		}
		// UDM has notified this AMF that it no longer serves this access; update the local UECM record.
		ue.UeCmRegistered[target] = false
		// TODO: Clean up resources specific to the target access while preserving the other access.
		return nil, nil
	}

	// TS 23.502 - 4.2.2.2.2 General Registration - 14e
	// TODO: (R16) If old AMF does not have UE context for another access type (i.e. non-3GPP access),
	// the Old AMF unsubscribes with the UDM for subscription data using Nudm_SDM_unsubscribe
	if ue.SdmSubscriptionId != "" {
		problemDetails, err = s.Consumer().SDMUnsubscribe(ue)
		if problemDetails != nil {
			logger.GmmLog.Errorf("SDM Unubscribe Failed Problem[%+v]", problemDetails)
		} else if err != nil {
			logger.GmmLog.Errorf("SDM Unubscribe Error[%+v]", err)
		}
		ue.SdmSubscriptionId = ""
	}

	// TS 23.502 - 4.2.2.2.2 General Registration - 20 AMF-Initiated Policy Association Termination
	// For UE_INITIAL_REGISTRATION and SUBSCRIPTION_WITHDRAW, do AMF-Initiated Policy Association Termination directly.
	if ue.PolicyAssociationId != "" {
		// TODO: For REGISTRATION_AREA_CHANGE, old AMF performs an AMF-initiated Policy Association Termination
		// procedure if the old AMF has established an AM Policy Association and a UE Policy Association with the PCF(s)
		// and the old AMF did not transfer the PCF ID(s) to the new AMF. (Ref: TS 23.502 - 4.2.2.2.2)
		// Currently, old AMF will transfer the PCF ID but new AMF will not utilize the PCF ID
		problemDetailsAMPolicyControlDelete, errAMPolicyControlDelete := s.Consumer().AMPolicyControlDelete(ue)
		if problemDetailsAMPolicyControlDelete != nil {
			logger.GmmLog.Errorf("Delete AM policy Failed Problem[%+v]", problemDetailsAMPolicyControlDelete)
		} else if err != nil {
			logger.GmmLog.Errorf("Delete AM policy Error[%+v]", errAMPolicyControlDelete)
		}
	}

	// The old AMF should clean the UE context
	// TODO: (R16) Only remove the target access UE context
	ue.Remove()

	return nil, nil
}
