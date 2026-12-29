package processor

import (
	stdctx "context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/openapi/models"
)

// TestCreateAMFEventSubscriptionProcedureConcurrentDeregistration is a regression test for
// free5gc/amf#71 ("Amf Event Exposure Subscription causes panic").
//
// CreateAMFEventSubscriptionProcedure used to look up the target UE by SUPI twice for the
// single-SUPI (non-AnyUE, non-GroupId) subscription path:
//   - once near the top of the function, correctly guarded with an "ok" check, returning
//     a UE_NOT_SERVED_BY_AMF problem detail if the UE isn't found;
//   - a second time, further down in the "for immediate use" block, via
//     `ue, _ := amfSelf.AmfUeFindBySupi(subscription.Supi)`, discarding the "ok" flag.
//
// If the UE was deregistered and removed from amfSelf.UePool (e.g. by a concurrent
// deregistration procedure) between those two lookups, the second lookup returned
// (nil, false), and the following `ue.Lock.Lock()` paniced on a nil pointer, crashing the
// whole AMF process. This was reachable by any NF (e.g. NEF) triggering
// AmfCreateEventSubscription, making it a real DoS vector.
//
// The fix reuses the UE reference obtained from the first, validated lookup for the rest of
// the procedure instead of performing a second, unguarded lookup, which removes the race
// window entirely rather than just narrowing it. This test races a concurrent deregistration
// against subscription creation over many iterations to catch any regression back to an
// unguarded second lookup.
func TestCreateAMFEventSubscriptionProcedureConcurrentDeregistration(t *testing.T) {
	previousLevel := logger.Log.GetLevel()
	logger.Log.SetLevel(logrus.ErrorLevel)
	t.Cleanup(func() { logger.Log.SetLevel(previousLevel) })

	amfSelf := context.GetSelf()
	amfSelf.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"},
		AmfId:  "cafe00",
	}}
	p := &Processor{}

	const iterations = 5000
	for i := 0; i < iterations; i++ {
		supi := fmt.Sprintf("imsi-208930000%05d", i)
		amfSelf.NewAmfUe(supi)

		req := models.Amf_EvtExpos_AmfCreateEventSubscription{
			Subscription: &models.Amf_EvtExpos_AmfEventSubscription{
				Supi: supi,
				EventList: []models.Amf_EvtExpos_AmfEvent{
					{Type: models.Amf_EvtExpos_AmfEventType_LOCATION_REPORT},
				},
			},
		}

		// Simulate a concurrent deregistration racing against
		// CreateAMFEventSubscriptionProcedure's use of the UE below. The
		// deleter spins for the whole duration of the call (instead of firing
		// once) so that, on the pre-fix code, at least one delete reliably
		// lands inside the narrow window between the first (validated) UE
		// lookup and the second (previously unguarded) one.
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-stop:
					return
				default:
					amfSelf.UePool.Delete(supi)
				}
			}
		}()

		require.NotPanics(t, func() {
			_, _ = p.CreateAMFEventSubscriptionProcedure(req)
		}, "CreateAMFEventSubscriptionProcedure must not panic when the UE is "+
			"deregistered concurrently with subscription creation (iteration %d)", i)

		close(stop)
		<-done
		amfSelf.UePool.Delete(supi) // ensure clean pool state regardless of race outcome
	}
}

// TestCreateAMFEventSubscriptionProcedureUnknownSupi confirms the baseline, non-racy behavior:
// a SUPI with no corresponding UE in the pool is rejected with UE_NOT_SERVED_BY_AMF instead of
// panicking.
func TestCreateAMFEventSubscriptionProcedureUnknownSupi(t *testing.T) {
	p := &Processor{}

	req := models.Amf_EvtExpos_AmfCreateEventSubscription{
		Subscription: &models.Amf_EvtExpos_AmfEventSubscription{
			Supi: "imsi-208930000099999",
			EventList: []models.Amf_EvtExpos_AmfEvent{
				{Type: models.Amf_EvtExpos_AmfEventType_LOCATION_REPORT},
			},
		},
	}

	var rsp *models.Amf_EvtExpos_AmfCreatedEventSubscription
	var problemDetails *models.ProblemDetails
	require.NotPanics(t, func() {
		rsp, problemDetails = p.CreateAMFEventSubscriptionProcedure(req)
	})

	require.Nil(t, rsp)
	require.NotNil(t, problemDetails)
	require.Equal(t, "UE_NOT_SERVED_BY_AMF", problemDetails.Cause)
}

func TestModifyAMFEventSubscriptionSyncsUEs(t *testing.T) {
	amfSelf := context.GetSelf()
	p := &Processor{}

	// Isolate AnyUE creation from UEs left by other tests, then restore the pool.
	savedUEs := make(map[interface{}]interface{})
	amfSelf.UePool.Range(func(key, value interface{}) bool {
		savedUEs[key] = value
		amfSelf.UePool.Delete(key)
		return true
	})
	t.Cleanup(func() {
		amfSelf.UePool.Range(func(key, _ interface{}) bool {
			amfSelf.UePool.Delete(key)
			return true
		})
		for key, value := range savedUEs {
			amfSelf.UePool.Store(key, value)
		}
	})

	location := models.Amf_EvtExpos_AmfEvent{Type: models.Amf_EvtExpos_AmfEventType_LOCATION_REPORT}
	timezone := models.Amf_EvtExpos_AmfEvent{Type: models.Amf_EvtExpos_AmfEventType_TIMEZONE_REPORT}
	presence := models.Amf_EvtExpos_AmfEvent{Type: models.Amf_EvtExpos_AmfEventType_PRESENCE_IN_AOI_REPORT}

	type patchStep struct {
		op    string
		path  string
		value *models.Amf_EvtExpos_AmfEvent
		want  []models.Amf_EvtExpos_AmfEvent
	}
	cases := []struct {
		name  string
		steps []patchStep
	}{
		{
			name: "add_append",
			steps: []patchStep{{
				op: "add", path: "/eventList/-", value: &presence,
				want: []models.Amf_EvtExpos_AmfEvent{location, timezone, presence},
			}},
		},
		{
			name: "add_insert",
			steps: []patchStep{{
				op: "add", path: "/eventList/1", value: &presence,
				want: []models.Amf_EvtExpos_AmfEvent{location, presence, timezone},
			}},
		},
		{
			name: "remove",
			steps: []patchStep{{
				op: "remove", path: "/eventList/0",
				want: []models.Amf_EvtExpos_AmfEvent{timezone},
			}},
		},
		{
			name: "replace",
			steps: []patchStep{{
				op: "replace", path: "/eventList/0", value: &presence,
				want: []models.Amf_EvtExpos_AmfEvent{presence, timezone},
			}},
		},
		{
			name: "add_then_replace",
			steps: []patchStep{
				{
					op: "add", path: "/eventList/-", value: &presence,
					want: []models.Amf_EvtExpos_AmfEvent{location, timezone, presence},
				},
				{
					op: "replace", path: "/eventList/0", value: &timezone,
					want: []models.Amf_EvtExpos_AmfEvent{timezone, timezone, presence},
				},
			},
		},
	}

	for _, scope := range []string{"AnyUE", "GroupId", "SingleUE"} {
		t.Run(scope, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					// These procedures only need identity, group, map and the zero-value lock.
					// No registration, timers, network services or GUAMI allocation is needed.
					ues := []*context.AmfUe{
						{Supi: "imsi-208930000014551", GroupID: "issue-1455-target"},
						{Supi: "imsi-208930000014552", GroupID: "issue-1455-target"},
						{Supi: "imsi-208930000014553", GroupID: "issue-1455-other"},
					}
					const unrelatedID = "issue-1455-unrelated"
					for _, ue := range ues {
						ue.EventSubscriptionsInfo = map[string]*context.AmfUeEventSubscription{
							unrelatedID: {
								EventSubscription: &models.Amf_Comm_ExtAmfEventSubscription{
									EventList: []models.Amf_EvtExpos_AmfEvent{presence},
								},
							},
						}
						amfSelf.UePool.Store(ue.Supi, ue)
					}
					t.Cleanup(func() {
						for _, ue := range ues {
							amfSelf.UePool.Delete(ue.Supi)
						}
					})

					sub := &models.Amf_EvtExpos_AmfEventSubscription{
						EventList:      []models.Amf_EvtExpos_AmfEvent{location, timezone},
						EventNotifyUri: "https://example.invalid/events",
					}
					targetCount := 0
					switch scope {
					case "AnyUE":
						sub.AnyUE = true
						targetCount = 3
					case "GroupId":
						sub.GroupId = "issue-1455-target"
						targetCount = 2
					case "SingleUE":
						sub.Supi = ues[0].Supi
						targetCount = 1
					}
					created, problem := p.CreateAMFEventSubscriptionProcedure(
						models.Amf_EvtExpos_AmfCreateEventSubscription{Subscription: sub},
					)
					require.Nil(t, problem)
					require.NotNil(t, created)
					id := created.SubscriptionId
					t.Cleanup(func() {
						require.Nil(t, p.DeleteAMFEventSubscriptionProcedure(id))
					})

					// Give each target UE distinct local state that PATCH must preserve.
					infos := make([]*context.AmfUeEventSubscription, targetCount)
					for i, ue := range ues[:targetCount] {
						info := ue.EventSubscriptionsInfo[id]
						require.NotNil(t, info)
						require.NotNil(t, info.EventSubscription)
						require.Equal(t, []models.Amf_EvtExpos_AmfEvent{location, timezone},
							info.EventSubscription.EventList)
						info.Timestamp = time.Unix(int64(100+i), 0).UTC()
						info.RemainReports = new(int32)
						*info.RemainReports = int32(10 + i)
						infos[i] = info
					}

					for _, step := range tc.steps {
						updated, patchProblem := p.ModifyAMFEventSubscriptionProcedure(id,
							models.ModifySubscriptionRequestBody{
								AmfUpdateEventSubscriptions: []models.Amf_EvtExpos_AmfUpdateEventSubscriptionItem{
									{Op: step.op, Path: step.path, Value: step.value},
								},
							})
						require.Nil(t, patchProblem)
						require.NotNil(t, updated)
						require.NotNil(t, updated.Subscription)
						require.Equal(t, step.want, updated.Subscription.EventList)
						stored, ok := amfSelf.FindEventSubscription(id)
						require.True(t, ok)
						require.Equal(t, step.want, stored.EventSubscription.EventList)

						for i, ue := range ues {
							info, attached := ue.EventSubscriptionsInfo[id]
							if i < targetCount {
								require.True(t, attached)
								require.NotNil(t, info)
								require.NotNil(t, info.EventSubscription)
								require.Equal(t, step.want, info.EventSubscription.EventList,
									"%s %s: UE %s still has a stale EventList", step.op, step.path, ue.Supi)
								require.Same(t, infos[i], info, "preserve the UE-local subscription record")
								require.Equal(t, time.Unix(int64(100+i), 0).UTC(), info.Timestamp)
								require.NotNil(t, info.RemainReports)
								require.Equal(t, int32(10+i), *info.RemainReports)
								require.Equal(t, sub.EventNotifyUri, info.EventSubscription.EventNotifyUri)
							} else {
								require.False(t, attached, "do not attach the subscription to unrelated UEs")
							}
							require.Equal(t, []models.Amf_EvtExpos_AmfEvent{presence},
								ue.EventSubscriptionsInfo[unrelatedID].EventSubscription.EventList)
						}
					}
				})
			}
		})
	}
}

func TestCreateAMFEventSubscriptionProcedureGroupIdImmediateReport(t *testing.T) {
	previousLevel := logger.Log.GetLevel()
	logger.Log.SetLevel(logrus.ErrorLevel)
	t.Cleanup(func() { logger.Log.SetLevel(previousLevel) })

	amfSelf := context.GetSelf()
	amfSelf.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"},
		AmfId:  "cafe00",
	}}
	p := &Processor{}

	const supiInGroup = "imsi-208930000000001"
	const supiOutOfGroup = "imsi-208930000000002"
	ueInGroup := amfSelf.NewAmfUe(supiInGroup)
	ueInGroup.GroupID = "G1"
	ueOutOfGroup := amfSelf.NewAmfUe(supiOutOfGroup)
	ueOutOfGroup.GroupID = "G2"

	var rsp *models.Amf_EvtExpos_AmfCreatedEventSubscription
	t.Cleanup(func() {
		if rsp != nil {
			p.DeleteAMFEventSubscriptionProcedure(rsp.SubscriptionId)
		}
		amfSelf.UePool.Delete(supiInGroup)
		amfSelf.UePool.Delete(supiOutOfGroup)
	})

	req := models.Amf_EvtExpos_AmfCreateEventSubscription{
		Subscription: &models.Amf_EvtExpos_AmfEventSubscription{
			GroupId: "G1",
			EventList: []models.Amf_EvtExpos_AmfEvent{
				{
					Type:          models.Amf_EvtExpos_AmfEventType_LOCATION_REPORT,
					ImmediateFlag: true,
				},
			},
			Options: &models.Amf_EvtExpos_AmfEventMode{
				Trigger:    models.Amf_EvtExpos_AmfEventTrigger_CONTINUOUS,
				MaxReports: 5,
			},
		},
	}

	var problemDetails *models.ProblemDetails
	require.NotPanics(t, func() {
		rsp, problemDetails = p.CreateAMFEventSubscriptionProcedure(req)
	}, "CreateAMFEventSubscriptionProcedure must not panic when a GroupId immediate "+
		"event subscription exists alongside UEs outside that group")

	require.Nil(t, problemDetails)
	require.NotNil(t, rsp)
	require.NotEmpty(t, rsp.ReportList, "the UE in group G1 must receive an immediate report")
	require.Len(t, rsp.ReportList, 1, "only the UE in group G1 must be reported on")
	require.Equal(t, supiInGroup, rsp.ReportList[0].Supi)

	_, ok := ueInGroup.EventSubscriptionsInfo[rsp.SubscriptionId]
	require.True(t, ok, "the UE in group G1 must have the subscription backfilled")
	_, ok = ueOutOfGroup.EventSubscriptionsInfo[rsp.SubscriptionId]
	require.False(t, ok, "the UE outside group G1 must not have the subscription backfilled")
}

func bearerFor(nfId string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + nfId + `"}`))
	return "Bearer x." + payload + ".y"
}

func requestWithToken(method, authorization string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequestWithContext(stdctx.Background(), method, "/", nil)
	c.Request.Header.Set("Authorization", authorization)
	return c, w
}

// TestSubscriptionOwnerChecks covers binding a subscription to the NF instance that created it.
func TestSubscriptionOwnerChecks(t *testing.T) {
	self := context.GetSelf()
	saved := self.OAuth2Required.Load()
	t.Cleanup(func() { self.OAuth2Required.Store(saved) })
	self.OAuth2Required.Store(true)
	p := &Processor{}

	const subId = "owner-test-sub"
	self.NewEventSubscription(subId, &context.AMFContextEventSubscription{OwnerNfId: "nf-owner"})
	t.Cleanup(func() { self.DeleteEventSubscription(subId) })

	c, w := requestWithToken(http.MethodPatch, bearerFor("nf-owner"))
	if !p.authorizeSubscriptionOwner(c, subId) {
		t.Errorf("the owner must be allowed, got status %d", w.Code)
	}
	c, w = requestWithToken(http.MethodPatch, bearerFor("nf-other"))
	if p.authorizeSubscriptionOwner(c, subId) || w.Code != http.StatusForbidden {
		t.Errorf("another NF must be rejected with 403, got status %d", w.Code)
	}
	c, _ = requestWithToken(http.MethodPatch, "")
	if p.authorizeSubscriptionOwner(c, subId) {
		t.Error("a request without a token must be rejected")
	}
	c, _ = requestWithToken(http.MethodPatch, bearerFor("nf-other"))
	if !p.authorizeSubscriptionOwner(c, "no-such-subscription") {
		t.Error("an unknown subscription must pass through so the procedure answers 404")
	}

	self.OAuth2Required.Store(false)
	c, _ = requestWithToken(http.MethodPatch, bearerFor("nf-other"))
	if !p.authorizeSubscriptionOwner(c, subId) {
		t.Error("without OAuth2 there is no identity to enforce")
	}
}

func TestCreateSubscriptionRequiresMatchingNfId(t *testing.T) {
	self := context.GetSelf()
	saved := self.OAuth2Required.Load()
	t.Cleanup(func() { self.OAuth2Required.Store(saved) })
	self.OAuth2Required.Store(true)
	p := &Processor{}

	body := models.Amf_EvtExpos_AmfCreateEventSubscription{
		Subscription: &models.Amf_EvtExpos_AmfEventSubscription{NfId: "someone-else"},
	}
	c, w := requestWithToken(http.MethodPost, bearerFor("nf-caller"))
	p.HandleCreateAMFEventSubscription(c, body)
	if w.Code != http.StatusForbidden {
		t.Errorf("NfId different from the token subject must be rejected with 403, got %d", w.Code)
	}
}
