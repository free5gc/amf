package processor

import (
	"context"
	"fmt"
	"sort"
	"time"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/openapi/models"
)

// CleanupOutcome retains remote and local facts independently. It contains no
// token, NAS security data, raw response body or NF response diagnostic secrets.
type CleanupOutcome struct {
	Remote                                        consumer.CleanupRemoteOutcome
	LocalCASAttempted, LocalDeleted, LocalCASMiss bool
	LocalFailureStage                             string
	LocalErr                                      error
}
type RetirementCleanupOutcome struct {
	LocalRetirementObserved                             bool
	FailureStage                                        string
	Err                                                 error
	Access                                              models.AccessType
	LocalComplete                                       bool
	UnexpectedTargetReplacement, TargetRoutingRemaining bool
	Items                                               []CleanupOutcome
}

func (o RetirementCleanupOutcome) HasFailures() bool {
	for _, item := range o.Items {
		if item.Remote.Err != nil || item.LocalErr != nil {
			return true
		}
	}
	return o.Err != nil || (o.LocalRetirementObserved && !o.LocalComplete) || o.UnexpectedTargetReplacement ||
		o.TargetRoutingRemaining
}

// MayCheckClosure is NOT permission to Remove. Other access/state/resources and
// the R-linearized TryCloseRetiredUE contract must still be checked separately.
func (o RetirementCleanupOutcome) MayCheckClosure() bool {
	if !o.LocalComplete || o.Err != nil || o.UnexpectedTargetReplacement || o.TargetRoutingRemaining {
		return false
	}
	for _, item := range o.Items {
		if item.LocalErr != nil {
			return false
		}
	}
	return true
}

type AccessCleanupPlan struct {
	ue        *amf_context.AmfUe
	identity  amf_context.AccessCleanupIdentity
	requests  map[int32]*consumer.PreparedCleanupRequest
	localOnly bool // legacy non-Initial reasons do not invoke SMF Release
	used      bool // caller-owned G protects execution; prepare returns an unpublished plan
}

// CaptureLocalAccessCleanupLocked requires G. Preserve the legacy non-Initial
// behavior: retire local routing without impersonating a reason-specific SMF
// release protocol. The same snapshot, CAS and closure checks still apply.
func CaptureLocalAccessCleanupLocked(ue *amf_context.AmfUe, access models.AccessType) (*AccessCleanupPlan, error) {
	identity, err := ue.CaptureAccessCleanupLocked(access)
	if err != nil {
		return nil, err
	}
	return &AccessCleanupPlan{ue: ue, identity: identity, localOnly: true}, nil
}

func (p *AccessCleanupPlan) requestIdentity(id int32) consumer.CleanupRequest {
	sm := p.identity.Sessions[id]
	return consumer.CleanupRequest{
		Kind: consumer.CleanupSMF, Access: p.identity.Access,
		SessionID: id, NFID: sm.NFID, URI: sm.URI, Reference: sm.Reference,
		SUPI: p.identity.SUPI, TimeZone: p.identity.TimeZone,
	}
}

// PrepareAccessCleanup requires NO G/L/R/T on entry. Capture in short G, release
// all UE locks for OAuth, reacquire G to revalidate. One bounded attempt: changed
// snapshots fail; callers must not silently retry forever. OAuth work has a 30s
// budget; acquiring G uses the existing non-cancellable mutex contract.
// No retirement mutation is performed by this function.
func PrepareAccessCleanup(
	parent context.Context,
	c *consumer.Consumer,
	ue *amf_context.AmfUe,
	access models.AccessType,
	limits consumer.CleanupLimits,
) (*AccessCleanupPlan, RetirementCleanupOutcome, error) {
	out := RetirementCleanupOutcome{Access: access}
	if ue == nil || c == nil {
		out.Err = fmt.Errorf("nil cleanup dependency")
		out.FailureStage = "capture"
		return nil, out, out.Err
	}
	ue.RegistrationMu.Lock()
	identity, err := ue.CaptureAccessCleanupLocked(access)
	ue.RegistrationMu.Unlock()
	if err != nil {
		out.Err = err
		out.FailureStage = "capture"
		return nil, out, err
	}
	plan := &AccessCleanupPlan{ue: ue, identity: identity, requests: make(map[int32]*consumer.PreparedCleanupRequest)}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	ids := sortedCleanupIDs(identity.Sessions)
	for _, id := range ids {
		sm := identity.Sessions[id]
		request := consumer.CleanupRequest{
			Kind:      consumer.CleanupSMF,
			Access:    access,
			SessionID: id,
			NFID:      sm.NFID,
			URI:       sm.URI,
			Reference: sm.Reference,
			SUPI:      identity.SUPI,
			TimeZone:  identity.TimeZone,
		}
		prepared, result := c.PrepareCleanupRequest(ctx, request, limits)
		out.Items = append(out.Items, CleanupOutcome{Remote: result})
		if result.Err != nil {
			out.Err = result.Err
			out.FailureStage = "oauth-preparation"
			return nil, out, result.Err
		}
		plan.requests[id] = prepared
	}
	ue.RegistrationMu.Lock()
	defer ue.RegistrationMu.Unlock()
	if err = ctx.Err(); err != nil {
		out.Err = err
		out.FailureStage = "preparation-deadline"
		return nil, out, err
	}
	if err = plan.ValidateForRetirementLocked(ue); err != nil {
		out.Err = err
		out.FailureStage = "snapshot-revalidation"
		for i := range out.Items {
			out.Items[i].LocalFailureStage = "snapshot-revalidation"
			out.Items[i].LocalErr = err
		}
		return nil, out, err
	}
	return plan, out, nil
}

func sortedCleanupIDs(s map[int32]amf_context.SMCleanupIdentity) []int32 {
	ids := make([]int32, 0, len(s))
	for id := range s {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// ValidateForRetirementLocked MUST be repeated by 4G immediately before local
// retirement (Prepare returns without G). No token fetch occurs here.
func (p *AccessCleanupPlan) ValidateForRetirementLocked(ue *amf_context.AmfUe) error {
	if p == nil || p.ue != ue || p.used {
		return fmt.Errorf("invalid/consumed access cleanup plan")
	}
	if err := ue.ValidateAccessCleanupLocked(p.identity); err != nil {
		return err
	}
	for _, request := range p.requests {
		if err := request.Ready(); err != nil {
			return err
		}
	}
	return nil
}

// ReleaseRetiredAccessLocked requires G, no L/R/T. It performs NO local FSM or
// NGAP work. A genuine Phase4C LocalComplete snapshot and the prepared exact SM
// pointer set must agree. Remote HTTP may hold G because SM/N1N2 callbacks do not
// wait G; OAuth MUST already be prepared. No Consumer API is changed for legacy callers.
func (p *AccessCleanupPlan) ReleaseRetiredAccessLocked(
	parent context.Context,
	c *consumer.Consumer,
	ue *amf_context.AmfUe,
	retired *amf_context.AccessRetirementSnapshot,
) RetirementCleanupOutcome {
	out := RetirementCleanupOutcome{}
	if p == nil {
		out.Err = fmt.Errorf("nil cleanup plan")
		out.FailureStage = "retirement-validation"
		return out
	}
	out.Access = p.identity.Access
	out.LocalRetirementObserved = true
	fail := func(err error) RetirementCleanupOutcome {
		out.Err = err
		out.FailureStage = "retirement-validation"
		for _, id := range sortedCleanupIDs(p.identity.Sessions) {
			out.Items = append(
				out.Items,
				CleanupOutcome{
					Remote:            consumer.CleanupRemoteOutcome{Request: p.requestIdentity(id), Stage: "retirement-validation"},
					LocalFailureStage: "retirement-validation",
					LocalErr:          err,
				},
			)
		}
		if len(out.Items) == 0 {
			out.Items = append(out.Items, CleanupOutcome{LocalFailureStage: "retirement-validation", LocalErr: err})
		}
		out.TargetRoutingRemaining = len(p.identity.Sessions) > 0
		return out
	}
	if c == nil || p.ue != ue || p.used {
		return fail(fmt.Errorf("invalid/consumed cleanup plan"))
	}
	if err := ue.ValidateRetiredCleanupLocked(retired); err != nil {
		return fail(err)
	}
	out.LocalComplete = true
	if err := ue.ValidateRetiredCleanupIdentityLocked(p.identity); err != nil {
		return fail(err)
	}
	if retired.Access != p.identity.Access || len(retired.SmContexts) != len(p.identity.Sessions) {
		return fail(fmt.Errorf("retirement SM snapshot changed"))
	}
	seen := make(map[*amf_context.SmContext]bool)
	for _, sm := range retired.SmContexts {
		if sm == nil {
			return fail(fmt.Errorf("nil retired SM context"))
		}
		id := sm.CleanupIdentity()
		expected, ok := p.identity.Sessions[id.SessionID]
		if !ok || expected != id || seen[sm] {
			out.UnexpectedTargetReplacement = true
			return fail(fmt.Errorf("retired SM identity differs from prepared OAuth binding"))
		}
		seen[sm] = true
	}
	// All tokens must be ready before beginning execution; no mutation on expired
	// or otherwise invalid preparation at this admission boundary.
	for _, r := range p.requests {
		if err := r.Ready(); err != nil {
			return fail(err)
		}
	}
	p.used = true
	out.LocalComplete = true
	for _, id := range sortedCleanupIDs(p.identity.Sessions) {
		expected := p.identity.Sessions[id]
		request := p.requests[id]
		item := CleanupOutcome{
			Remote: consumer.CleanupRemoteOutcome{Request: p.requestIdentity(id), Stage: "ownership-validation"},
		}
		current, present := ue.SmContextFindByPDUSessionID(id)
		if present && (current != expected.Context || current.CleanupIdentity() != expected) {
			// No CAS was attempted: preserve this as an ownership-preflight
			// failure, distinct from a response-time CompareAndDelete miss.
			item.LocalErr = fmt.Errorf("SM ownership changed before request")
			item.LocalFailureStage = "ownership-validation"
			if current.AccessType() == out.Access {
				out.UnexpectedTargetReplacement = true
			}
			out.Items = append(out.Items, item)
			continue
		}
		if !present {
			item.LocalCASAttempted = true
			item.LocalDeleted = ue.CompareAndDeleteSmContext(id, expected.Context, expected)
			item.LocalCASMiss = !item.LocalDeleted
			item.Remote.Stage = "already-locally-absent"
			out.Items = append(out.Items, item)
			continue
		}
		if p.localOnly {
			// No remote request was attempted or accepted. Local CAS is separate.
			item.Remote.Stage = "legacy-local-only"
		} else {
			item.Remote = c.SendPreparedCleanupRequest(parent, request)
		}
		item.LocalCASAttempted = true
		// A+ policy: even remote failure may discard ONLY this retired routing entry.
		// Identity guard and pointer CAS share SM.mu, including metric accounting.
		item.LocalDeleted = ue.CompareAndDeleteSmContext(id, expected.Context, expected)
		item.LocalCASMiss = !item.LocalDeleted
		if now, exists := ue.SmContextFindByPDUSessionID(id); exists && now.AccessType() == out.Access {
			out.UnexpectedTargetReplacement = true
			item.LocalFailureStage = "local-ownership"
			item.LocalErr = fmt.Errorf("unexpected target SM context remains")
		}
		out.Items = append(out.Items, item)
	}
	ue.SmContextList.Range(func(_, v interface{}) bool {
		sm, ok := v.(*amf_context.SmContext)
		if !ok || sm == nil {
			out.TargetRoutingRemaining = true
			out.UnexpectedTargetReplacement = true
			out.Items = append(
				out.Items,
				CleanupOutcome{LocalFailureStage: "local-invariant", LocalErr: fmt.Errorf("invalid SM entry remains")},
			)
			return true
		}
		if sm.AccessType() == out.Access {
			out.TargetRoutingRemaining = true
			out.UnexpectedTargetReplacement = true
		}
		return true
	})
	return out
}

type SharedCleanupPlan struct {
	ue       *amf_context.AmfUe
	identity amf_context.SharedCleanupIdentity
	requests []*consumer.PreparedCleanupRequest
	used     bool
}

// Shared cleanup can ONLY be prepared after upper-level last-access closure.
// This function does not close or Remove the UE. Same one-attempt OAuth protocol.
func PrepareSharedCleanup(
	parent context.Context,
	c *consumer.Consumer,
	ue *amf_context.AmfUe,
	retired *amf_context.AccessRetirementSnapshot,
	limits consumer.CleanupLimits,
) (*SharedCleanupPlan, []CleanupOutcome, error) {
	if c == nil || ue == nil {
		return nil, nil, fmt.Errorf("nil shared cleanup dependency")
	}
	ue.RegistrationMu.Lock()
	identity, err := ue.CaptureSharedCleanupLocked(retired)
	ue.RegistrationMu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	plan := &SharedCleanupPlan{ue: ue, identity: identity}
	var outcomes []CleanupOutcome
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	for _, r := range []consumer.CleanupRequest{
		{
			Kind:      consumer.CleanupSDM,
			Access:    retired.Access,
			NFID:      identity.UDMID,
			URI:       identity.SDMURI,
			Reference: identity.SubscriptionID,
			SUPI:      identity.SUPI,
		},

		{
			Kind:      consumer.CleanupPolicy,
			Access:    retired.Access,
			NFID:      identity.PCFID,
			URI:       identity.PCFURI,
			Reference: identity.PolicyID,
			SUPI:      identity.SUPI,
		},
	} {
		if r.Reference == "" {
			continue
		}
		request, result := c.PrepareCleanupRequest(ctx, r, limits)
		outcomes = append(outcomes, CleanupOutcome{Remote: result})
		if result.Err != nil {
			return nil, outcomes, result.Err
		}
		plan.requests = append(plan.requests, request)
	}
	ue.RegistrationMu.Lock()
	defer ue.RegistrationMu.Unlock()
	if err = ctx.Err(); err != nil {
		return nil, outcomes, err
	}
	if err = ue.ValidateSharedCleanupLocked(retired, identity); err != nil {
		return nil, outcomes, err
	}
	for _, r := range plan.requests {
		if err = r.Ready(); err != nil {
			return nil, outcomes, err
		}
	}
	return plan, outcomes, nil
}

func (p *SharedCleanupPlan) ExecuteLocked(
	parent context.Context,
	c *consumer.Consumer,
	ue *amf_context.AmfUe,
	retired *amf_context.AccessRetirementSnapshot,
) []CleanupOutcome {
	var out []CleanupOutcome
	if p == nil || p.ue != ue || p.used || c == nil {
		return []CleanupOutcome{
			{LocalErr: fmt.Errorf("invalid/consumed shared cleanup plan"), LocalFailureStage: "closure-validation"},
		}
	}
	if err := ue.ValidateSharedCleanupLocked(retired, p.identity); err != nil {
		for _, r := range p.requests {
			out = append(
				out,
				CleanupOutcome{
					Remote:            consumer.CleanupRemoteOutcome{Request: r.Identity(), Stage: "closure-validation"},
					LocalErr:          err,
					LocalFailureStage: "closure-validation",
				},
			)
		}
		if len(out) == 0 {
			out = append(out, CleanupOutcome{LocalErr: err, LocalFailureStage: "closure-validation"})
		}
		return out
	}
	for _, r := range p.requests {
		if err := r.Ready(); err != nil {
			return []CleanupOutcome{
				{Remote: consumer.CleanupRemoteOutcome{Request: r.Identity(), Stage: "oauth-readiness", Err: err}},
			}
		}
	}
	p.used = true
	for _, r := range p.requests {
		// Revalidate separately before each send. Accept our own successful earlier
		// commit, but never an unrelated NF/resource replacement while awaiting HTTP.
		if err := ue.ValidateSharedCleanupLocked(retired, p.identity); err != nil {
			out = append(
				out,
				CleanupOutcome{
					Remote:            consumer.CleanupRemoteOutcome{Request: r.Identity(), Stage: "ownership-validation"},
					LocalErr:          err,
					LocalFailureStage: "ownership-validation",
				},
			)
			continue
		}
		item := CleanupOutcome{Remote: c.SendPreparedCleanupRequest(parent, r)}
		if item.Remote.Accepted && item.Remote.Err == nil {
			policy := r.Identity().Kind == consumer.CleanupPolicy
			item.LocalCASAttempted = true
			item.LocalDeleted = ue.CommitSharedCleanupLocked(p.identity, policy)
			item.LocalCASMiss = !item.LocalDeleted
			if item.LocalDeleted {
				if policy {
					p.identity.PolicyID = ""
					p.identity.Policy = nil
				} else {
					p.identity.SubscriptionID = ""
				}
			} else {
				item.LocalErr = fmt.Errorf("shared resource ownership changed")
				item.LocalFailureStage = "local-ownership"
			}
		}
		out = append(out, item)
	}
	return out
}

// ValidateRemovalLocked requires G and the exact winning closure snapshot.
// Accept only our own successful shared commits; retained failure references
// must still match. Remote failure alone never authorizes local UE removal.
func (p *SharedCleanupPlan) ValidateRemovalLocked(
	ue *amf_context.AmfUe,
	retired *amf_context.AccessRetirementSnapshot,
) error {
	if p == nil || p.ue != ue || !p.used {
		return fmt.Errorf("shared cleanup not executed")
	}
	return ue.ValidateSharedCleanupLocked(retired, p.identity)
}
