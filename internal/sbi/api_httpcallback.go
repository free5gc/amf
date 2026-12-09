package sbi

import (
	"net/http"

	"github.com/gin-gonic/gin"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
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

	if problem := validateDeregistrationData(deregData); problem != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problem.Cause)
		c.Header("Content-Type", "application/problem+json")
		c.JSON(int(problem.Status), problem)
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

	problemDetails, err := s.deregistrationNotification(c.Request.Context(), ue, deregData)
	if problemDetails == nil && err != nil {
		problemDetails = retirementProblem("internal-outcome")
	}
	if problemDetails != nil {
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.Header("Content-Type", "application/problem+json")
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}
	c.Status(http.StatusNoContent)
}
