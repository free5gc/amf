package sbi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	"github.com/free5gc/amf/internal/logger"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/internal/sbi/processor"
	callback "github.com/free5gc/amf/internal/sbi/processor/notifier"
	"github.com/free5gc/openapi/models"
)

func retirementProblem(stage string) *models.ProblemDetails {
	return &models.ProblemDetails{
		Status: http.StatusInternalServerError,
		Cause:  "SYSTEM_FAILURE",
		Detail: "Access retirement failed at " + stage + "; remote completion is not guaranteed.",
	}
}

func validateDeregistrationData(data models.Udm_UECM_DeregistrationData) *models.ProblemDetails {
	if amf_context.AccessMaskFor(data.AccessType) == 0 {
		return &models.ProblemDetails{
			Status:        400,
			Cause:         "INVALID_MSG_FORMAT",
			InvalidParams: []models.InvalidParam{{Param: "accessType", Reason: "unsupported or missing access type"}},
		}
	}
	switch data.DeregReason {
	case models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
		models.Udm_UECM_DeregistrationReason_UE_REGISTRATION_AREA_CHANGE,
		models.Udm_UECM_DeregistrationReason_SUBSCRIPTION_WITHDRAWN,
		models.Udm_UECM_DeregistrationReason_5_GS_TO_EPS_MOBILITY,
		models.Udm_UECM_DeregistrationReason_5_GS_TO_EPS_MOBILITY_UE_INITIAL_REGISTRATION,
		models.Udm_UECM_DeregistrationReason_REREGISTRATION_REQUIRED,
		models.Udm_UECM_DeregistrationReason_SMF_CONTEXT_TRANSFERRED,
		models.Udm_UECM_DeregistrationReason_DUPLICATE_PDU_SESSION,
		models.Udm_UECM_DeregistrationReason_DISASTER_CONDITION_TERMINATED:
		return nil
	}
	return &models.ProblemDetails{
		Status:        400,
		Cause:         "INVALID_MSG_FORMAT",
		InvalidParams: []models.InvalidParam{{Param: "deregReason", Reason: "unsupported or missing reason value"}},
	}
}

// The public compatibility entry owns no G/L/R/T. HTTP passes its own context.
func (s *Server) DeregistrationNotificationProcedure(
	ue *amf_context.AmfUe,
	data models.Udm_UECM_DeregistrationData,
) (*models.ProblemDetails, error) {
	return s.deregistrationNotification(context.Background(), ue, data)
}

func (s *Server) deregistrationNotification(
	parent context.Context,
	ue *amf_context.AmfUe,
	data models.Udm_UECM_DeregistrationData,
) (*models.ProblemDetails, error) {
	if problem := validateDeregistrationData(data); problem != nil {
		return problem, nil
	}
	if ue == nil {
		return &models.ProblemDetails{Status: 404, Cause: "CONTEXT_NOT_FOUND"}, nil
	}
	access := data.AccessType
	ue.RegistrationMu.Lock()
	if previous := ue.UdmRetirements[access]; previous != nil {
		ue.RegistrationMu.Unlock()
		wait, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()
		select {
		case <-previous.Done:
			return previous.Problem, nil
		case <-wait.Done():
			return retirementProblem("duplicate-operation-pending"), nil
		}
	}
	op := &amf_context.UdmRetirementOperation{ID: uuid.NewString(), Done: make(chan struct{})}
	if ue.UdmRetirements == nil {
		ue.UdmRetirements = make(map[models.AccessType]*amf_context.UdmRetirementOperation)
	}
	ue.UdmRetirements[access] = op
	ue.RegistrationMu.Unlock()
	problem := s.runAccessRetirement(parent, ue, access, data.DeregReason, op)
	ue.RegistrationMu.Lock()
	status := http.StatusNoContent
	if problem != nil {
		status = int(problem.Status)
	}
	logger.CallbackLog.WithFields(map[string]interface{}{"operation": op.ID, "access": access, "status": status}).
		Info("UDM retirement operation finished")
	op.Problem = problem
	close(op.Done)
	ue.RegistrationMu.Unlock()
	return problem, nil
}

// No user/NF response content is placed in HTTP diagnostics. Detailed per-NF
// facts are logged separately; successes never overwrite an earlier failure.
func logCleanupItems(operation string, items []processor.CleanupOutcome) bool {
	failed := false
	for _, item := range items {
		r := item.Remote
		logger.CallbackLog.WithFields(map[string]interface{}{
			"operation": operation,
			"kind":      r.Request.Kind,
			"nf_uri":    r.Request.URI,
			"remote_error_type": fmt.Sprintf("%T",
				r.Err),
			"deadline": errors.Is(r.Err,
				context.DeadlineExceeded),

			"access": r.Request.Access, "session": r.Request.SessionID, "nf": r.Request.NFID, "resource": r.Request.Reference,
			"stage": r.Stage, "http_status": r.HTTPStatus, "accepted": r.Accepted, "attempted": r.Attempted,
			"oauth_http_status": r.OAuthHTTPStatus, "local_stage": item.LocalFailureStage,
			"local_cas_attempted": item.LocalCASAttempted,
			"local_deleted":       item.LocalDeleted,
			"local_cas_miss":      item.LocalCASMiss,

			"remote_failed": r.Err != nil, "local_failed": item.LocalErr != nil,
		}).Info("UDM retirement cleanup outcome")
		failed = failed || r.Err != nil || item.LocalErr != nil
	}
	return failed
}

func (s *Server) runAccessRetirement(
	parent context.Context,
	ue *amf_context.AmfUe,
	access models.AccessType,
	reason models.Udm_UECM_DeregistrationReason,
	op *amf_context.UdmRetirementOperation,
) *models.ProblemDetails {
	// Read-only preflight before OAuth, and repeated atomically by the local helper.
	ue.RegistrationMu.Lock()
	err := ue.PreflightAccessTimers(access)
	ue.RegistrationMu.Unlock()
	if err != nil {
		return retirementProblem("timer-preflight: " + err.Error())
	}
	var plan *processor.AccessCleanupPlan
	if reason == models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION {
		var prepared processor.RetirementCleanupOutcome
		plan, prepared, err = processor.PrepareAccessCleanup(parent, s.Consumer(), ue, access, consumer.CleanupLimits{})
		logCleanupItems(op.ID, prepared.Items)
		if err != nil {
			return retirementProblem(prepared.FailureStage)
		}
		ue.RegistrationMu.Lock()
	} else {
		// Legacy compatibility is LOCAL cleanup, not complete reason-specific NAS
		// or SMF signaling. Keep G between capture and retirement, with no OAuth.
		ue.RegistrationMu.Lock()
		plan, err = processor.CaptureLocalAccessCleanupLocked(ue, access)
		if err != nil {
			ue.RegistrationMu.Unlock()
			return retirementProblem("local-snapshot")
		}
	}
	if ue.UdmRetirements[access] != op {
		ue.RegistrationMu.Unlock()
		return retirementProblem("operation-replaced")
	}
	if err = plan.ValidateForRetirementLocked(ue); err != nil {
		ue.RegistrationMu.Unlock()
		return retirementProblem("snapshot-revalidation")
	}
	retired, err := gmm.RetireAccessLocked(ue, access)
	if err != nil {
		ue.RegistrationMu.Unlock()
		return retirementProblem("local-retirement")
	}
	// Bind pending capture/clear to L. HTTP callback writers use L, never G.
	var notices []func(context.Context) error
	seen := make(map[*amf_context.N1N2Message]bool)
	ue.Lock.Lock()
	for _, scope := range retired.StoppedTimers {
		if scope.Pending == nil || seen[scope.Pending] {
			continue
		}
		seen[scope.Pending] = true
		send := callback.PrepareN1N2TransferFailureNotificationResult(
			ue,
			scope.Pending,
			models.Amf_Comm_N1N2MessageTransferCause_FAILURE_CAUSE_UNSPECIFIED,
		)
		ue.ClearStoppedTransferLocked(scope)
		if send != nil {
			notices = append(notices, send)
		}
	}
	ue.Lock.Unlock()
	local := plan.ReleaseRetiredAccessLocked(parent, s.Consumer(), ue, &retired)
	failed := local.HasFailures()
	failed = logCleanupItems(op.ID, local.Items) || failed
	ue.RegistrationMu.Unlock()
	// No UE locks across NGAP transport or failure-notification HTTP I/O.
	if ticket := retired.RetiredRanUe(); ticket != nil {
		out, sendErr := ngap_message.SendRetiredUEContextReleaseCommand(ticket)
		logger.CallbackLog.WithFields(map[string]interface{}{
			"access":            access,
			"operation":         op.ID,
			"ngap_attempted":    out.Attempted,
			"ngap_send_success": out.SendSuccess,
			"ngap_pending":      out.Pending,
			"ngap_complete":     out.Complete,
			"ngap_failed":       sendErr != nil,
		}).
			Info("UDM retired NGAP outcome")
		if sendErr != nil {
			failed = true
		}
	}
	for _, send := range notices {
		noticeCtx, cancel := context.WithTimeout(parent, 5*time.Second)
		e := send(noticeCtx)
		cancel()
		if e != nil {
			failed = true
			logger.CallbackLog.Warn("UDM stopped transfer failure notification failed")
		}
	}
	ue.RegistrationMu.Lock()
	if !local.MayCheckClosure() {
		ue.RegistrationMu.Unlock()
		return retirementProblem("local-cleanup-incomplete")
	}
	if ue.UdmRetirements[access] != op {
		ue.RegistrationMu.Unlock()
		return retirementProblem("operation-replaced")
	}
	current, pooled := amf_context.GetSelf().AmfUeFindBySupi(ue.Supi)
	if !pooled { // Another access operation may have won closure and removed this UE.
		ue.RegistrationMu.Unlock()
		if failed {
			return retirementProblem("remote-cleanup")
		}
		return nil
	}
	if current != ue || ue.ValidateRetiredCleanupLocked(&retired) != nil {
		ue.RegistrationMu.Unlock()
		return retirementProblem("post-send-ownership")
	}
	closeErr := ue.TryCloseRetiredUE(&retired)
	if closeErr != nil {
		// Registered/Idle/transient Other, or another winning closure, is preserved.
		other := models.AccessType_3_GPP_ACCESS
		if other == access {
			other = models.AccessType_NON_3_GPP_ACCESS
		}
		preserved := ue.IsClosing() || ue.State[other] != nil && !ue.State[other].Is(amf_context.Deregistered)
		ue.RegistrationMu.Unlock()
		if !preserved {
			return retirementProblem("last-access-invariant")
		}
		if failed {
			return retirementProblem("remote-cleanup")
		}
		return nil
	}
	// Capture before yielding G. OAuth failure alone does not authorize Remove:
	// the exact winning owner, local invariants and all shared identities must
	// still match this snapshot after preparation returns.
	sharedIdentity, captureErr := ue.CaptureSharedCleanupLocked(&retired)
	ue.RegistrationMu.Unlock()
	if captureErr != nil {
		return retirementProblem("closure-capture")
	}
	shared, items, err := processor.PrepareSharedCleanup(parent, s.Consumer(), ue, &retired, consumer.CleanupLimits{})
	failed = logCleanupItems(op.ID, items) || failed
	if err != nil {
		ue.RegistrationMu.Lock()
		defer ue.RegistrationMu.Unlock()
		if ue.UdmRetirements[access] != op || ue.ValidateSharedCleanupLocked(&retired, sharedIdentity) != nil {
			return retirementProblem("shared-preparation-ownership")
		}
		// Same bounded local-reclaim policy as a failed shared HTTP request.
		// Retain exact remote references in diagnostics; never reopen retired
		// resources or report remote cleanup success. No retry queue is created.
		logger.CallbackLog.WithFields(map[string]interface{}{
			"operation": op.ID, "udm": sharedIdentity.UDMID,
			"sdm_uri": sharedIdentity.SDMURI, "subscription": sharedIdentity.SubscriptionID,
			"pcf": sharedIdentity.PCFID, "pcf_uri": sharedIdentity.PCFURI,
			"policy": sharedIdentity.PolicyID,
		}).Warn("Shared preparation failed; reclaim validated closed UE with remote cleanup unconfirmed")
		ue.Remove()
		return retirementProblem("shared-preparation")
	}
	ue.RegistrationMu.Lock()
	defer ue.RegistrationMu.Unlock()
	items = shared.ExecuteLocked(parent, s.Consumer(), ue, &retired)
	failed = logCleanupItems(op.ID, items) || failed
	if ue.UdmRetirements[access] != op {
		return retirementProblem("operation-replaced")
	}
	if shared.ValidateRemovalLocked(ue, &retired) != nil {
		// Preparation can become unusable before execution (expiry/config).
		// If no shared commit changed the original identity, the same exact
		// closed-owner proof permits local reclaim, with failure still reported.
		if ue.ValidateSharedCleanupLocked(&retired, sharedIdentity) != nil {
			return retirementProblem("closure-revalidation")
		}
	}
	// Exact closure owner, full local invariants and remaining NF references have
	// been revalidated. Remote failure is recorded; it does not authorize Remove.
	ue.Remove()
	if failed {
		return retirementProblem("remote-cleanup")
	}
	return nil
}
