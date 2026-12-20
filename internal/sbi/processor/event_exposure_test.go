package processor

import (
	"fmt"
	"testing"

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

const (
	filterTestGroup = "group-1456"
	filterTestUe1   = "imsi-208930000014561" // in the group, two GPSIs
	filterTestUe2   = "imsi-208930000014562" // in the group, one GPSI
	filterTestUe3   = "imsi-208930000014563" // in the group, no GPSI
	filterTestUe4   = "imsi-208930000014564" // outside the group

	filterTestGpsi1       = "msisdn-14561"
	filterTestGpsi1Second = "msisdn-14561-second"
	filterTestGpsi2       = "msisdn-14562"
	filterTestGpsi4       = "msisdn-14564"
)

// setupFilterTestUes replaces the content of the UE pool with the four UEs above for the
// duration of the test.
func setupFilterTestUes(t *testing.T) map[string]*context.AmfUe {
	t.Helper()
	uePool := &context.GetSelf().UePool

	saved := make(map[any]any)
	uePool.Range(func(key, value any) bool {
		saved[key] = value
		return true
	})
	uePool.Clear()
	t.Cleanup(func() {
		uePool.Clear()
		for key, value := range saved {
			uePool.Store(key, value)
		}
	})

	ues := map[string]*context.AmfUe{
		filterTestUe1: {
			Gpsi:    filterTestGpsi1,
			GroupID: filterTestGroup,
			AccessAndMobilitySubscriptionData: &models.Udm_SDM_AccessAndMobilitySubscriptionData{
				Gpsis: []string{filterTestGpsi1, filterTestGpsi1Second},
			},
		},
		filterTestUe2: {Gpsi: filterTestGpsi2, GroupID: filterTestGroup},
		filterTestUe3: {GroupID: filterTestGroup},
		filterTestUe4: {Gpsi: filterTestGpsi4, GroupID: "another-group"},
	}
	for supi, ue := range ues {
		ue.Supi = supi
		ue.EventSubscriptionsInfo = make(map[string]*context.AmfUeEventSubscription)
		uePool.Store(supi, ue)
	}
	return ues
}

func createFilterTestSubscription(
	t *testing.T, subscription models.Amf_EvtExpos_AmfEventSubscription, immediate bool,
) *models.Amf_EvtExpos_AmfCreatedEventSubscription {
	t.Helper()
	p := &Processor{}

	subscription.EventList = []models.Amf_EvtExpos_AmfEvent{{
		Type:          models.Amf_EvtExpos_AmfEventType_LOCATION_REPORT,
		ImmediateFlag: immediate,
	}}

	var rsp *models.Amf_EvtExpos_AmfCreatedEventSubscription
	var problemDetails *models.ProblemDetails
	require.NotPanics(t, func() {
		rsp, problemDetails = p.CreateAMFEventSubscriptionProcedure(
			models.Amf_EvtExpos_AmfCreateEventSubscription{Subscription: &subscription})
	})
	require.Nil(t, problemDetails)
	require.NotNil(t, rsp)
	t.Cleanup(func() {
		// A ONE_TIME subscription is already gone once reported.
		if _, ok := context.GetSelf().FindEventSubscription(rsp.SubscriptionId); ok {
			p.DeleteAMFEventSubscriptionProcedure(rsp.SubscriptionId)
		}
	})
	return rsp
}

func storedSupis(ues map[string]*context.AmfUe, subscriptionID string) []string {
	supis := []string{}
	for supi, ue := range ues {
		if _, ok := ue.EventSubscriptionsInfo[subscriptionID]; ok {
			supis = append(supis, supi)
		}
	}
	return supis
}

func reportedSupis(rsp *models.Amf_EvtExpos_AmfCreatedEventSubscription) []string {
	supis := []string{}
	for _, report := range rsp.ReportList {
		supis = append(supis, report.Supi)
	}
	return supis
}

// TestCreateAMFEventSubscriptionProcedureUeFilter covers free5gc/free5gc#1456: the
// Include/Exclude SUPI/GPSI lists must restrict both the UEs an AnyUE or GroupId subscription
// is stored on and the UEs reported on immediately.
func TestCreateAMFEventSubscriptionProcedureUeFilter(t *testing.T) {
	testCases := []struct {
		name         string
		subscription models.Amf_EvtExpos_AmfEventSubscription
		wantAnyUe    []string
		wantGroup    []string
	}{
		{
			name:      "no lists",
			wantAnyUe: []string{filterTestUe1, filterTestUe2, filterTestUe3, filterTestUe4},
			wantGroup: []string{filterTestUe1, filterTestUe2, filterTestUe3},
		},
		{
			name: "exclude SUPI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				ExcludeSupiList: []string{filterTestUe1},
			},
			wantAnyUe: []string{filterTestUe2, filterTestUe3, filterTestUe4},
			wantGroup: []string{filterTestUe2, filterTestUe3},
		},
		{
			name: "exclude GPSI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				ExcludeGpsiList: []string{filterTestGpsi2},
			},
			wantAnyUe: []string{filterTestUe1, filterTestUe3, filterTestUe4},
			wantGroup: []string{filterTestUe1, filterTestUe3},
		},
		{
			name: "exclude SUPI and GPSI of different UEs",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				ExcludeSupiList: []string{filterTestUe1},
				ExcludeGpsiList: []string{filterTestGpsi2},
			},
			wantAnyUe: []string{filterTestUe3, filterTestUe4},
			wantGroup: []string{filterTestUe3},
		},
		{
			name: "include SUPI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeSupiList: []string{filterTestUe1},
			},
			wantAnyUe: []string{filterTestUe1},
			wantGroup: []string{filterTestUe1},
		},
		{
			name: "include GPSI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeGpsiList: []string{filterTestGpsi2},
			},
			wantAnyUe: []string{filterTestUe2},
			wantGroup: []string{filterTestUe2},
		},
		{
			name: "include SUPI and GPSI of different UEs",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeSupiList: []string{filterTestUe1},
				IncludeGpsiList: []string{filterTestGpsi2},
			},
			wantAnyUe: []string{filterTestUe1, filterTestUe2},
			wantGroup: []string{filterTestUe1, filterTestUe2},
		},
		{
			name: "exclusion overrides inclusion",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeSupiList: []string{filterTestUe1, filterTestUe2},
				ExcludeSupiList: []string{filterTestUe1},
			},
			wantAnyUe: []string{filterTestUe2},
			wantGroup: []string{filterTestUe2},
		},
		{
			name: "excluded GPSI overrides included SUPI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeSupiList: []string{filterTestUe1, filterTestUe2},
				ExcludeGpsiList: []string{filterTestGpsi1},
			},
			wantAnyUe: []string{filterTestUe2},
			wantGroup: []string{filterTestUe2},
		},
		{
			name: "excluded SUPI overrides included GPSI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeGpsiList: []string{filterTestGpsi1, filterTestGpsi2},
				ExcludeSupiList: []string{filterTestUe1},
			},
			wantAnyUe: []string{filterTestUe2},
			wantGroup: []string{filterTestUe2},
		},
		{
			name: "exclude second GPSI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				ExcludeGpsiList: []string{filterTestGpsi1Second},
			},
			wantAnyUe: []string{filterTestUe2, filterTestUe3, filterTestUe4},
			wantGroup: []string{filterTestUe2, filterTestUe3},
		},
		{
			name: "include second GPSI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeGpsiList: []string{filterTestGpsi1Second},
			},
			wantAnyUe: []string{filterTestUe1},
			wantGroup: []string{filterTestUe1},
		},
		{
			name: "empty string in exclude GPSI list does not match UE without GPSI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				ExcludeGpsiList: []string{""},
			},
			wantAnyUe: []string{filterTestUe1, filterTestUe2, filterTestUe3, filterTestUe4},
			wantGroup: []string{filterTestUe1, filterTestUe2, filterTestUe3},
		},
		{
			name: "empty string in include GPSI list does not match UE without GPSI",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeGpsiList: []string{""},
			},
			wantAnyUe: []string{},
			wantGroup: []string{},
		},
		{
			name: "empty lists are treated as absent",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeSupiList: []string{},
				IncludeGpsiList: []string{},
				ExcludeSupiList: []string{},
				ExcludeGpsiList: []string{},
			},
			wantAnyUe: []string{filterTestUe1, filterTestUe2, filterTestUe3, filterTestUe4},
			wantGroup: []string{filterTestUe1, filterTestUe2, filterTestUe3},
		},
		{
			name: "inclusion does not add a UE from outside the group",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				IncludeSupiList: []string{filterTestUe1, filterTestUe4},
				IncludeGpsiList: []string{filterTestGpsi4},
			},
			wantAnyUe: []string{filterTestUe1, filterTestUe4},
			wantGroup: []string{filterTestUe1},
		},
		{
			name: "every UE excluded",
			subscription: models.Amf_EvtExpos_AmfEventSubscription{
				ExcludeSupiList: []string{filterTestUe1, filterTestUe2, filterTestUe3, filterTestUe4},
			},
			wantAnyUe: []string{},
			wantGroup: []string{},
		},
	}

	for _, tc := range testCases {
		for _, scope := range []string{"AnyUE", "GroupId"} {
			for _, immediate := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/immediate=%t", tc.name, scope, immediate), func(t *testing.T) {
					ues := setupFilterTestUes(t)
					subscription := tc.subscription
					want := tc.wantAnyUe
					if scope == "AnyUE" {
						subscription.AnyUE = true
					} else {
						subscription.GroupId = filterTestGroup
						want = tc.wantGroup
					}

					rsp := createFilterTestSubscription(t, subscription, immediate)

					require.ElementsMatch(t, want, storedSupis(ues, rsp.SubscriptionId))
					stored, ok := context.GetSelf().FindEventSubscription(rsp.SubscriptionId)
					require.True(t, ok)
					require.ElementsMatch(t, want, stored.UeSupiList)
					if immediate {
						require.ElementsMatch(t, want, reportedSupis(rsp))
					} else {
						require.Empty(t, rsp.ReportList)
					}
				})
			}
		}
	}
}

// TestCreateAMFEventSubscriptionProcedureUeFilterTrigger checks that filtered-out UEs neither
// get reported on nor consume reports, whatever the trigger of the subscription.
func TestCreateAMFEventSubscriptionProcedureUeFilterTrigger(t *testing.T) {
	for _, scope := range []string{"AnyUE", "GroupId"} {
		subscription := models.Amf_EvtExpos_AmfEventSubscription{
			IncludeSupiList: []string{filterTestUe1, filterTestUe2, filterTestUe3},
			ExcludeSupiList: []string{filterTestUe1},
		}
		if scope == "AnyUE" {
			subscription.AnyUE = true
		} else {
			subscription.GroupId = filterTestGroup
		}
		want := []string{filterTestUe2, filterTestUe3}

		t.Run(scope+"/ONE_TIME", func(t *testing.T) {
			ues := setupFilterTestUes(t)
			oneTime := subscription
			oneTime.Options = &models.Amf_EvtExpos_AmfEventMode{
				Trigger: models.Amf_EvtExpos_AmfEventTrigger_ONE_TIME,
			}

			rsp := createFilterTestSubscription(t, oneTime, true)

			require.ElementsMatch(t, want, reportedSupis(rsp))
			require.Empty(t, storedSupis(ues, rsp.SubscriptionId))
			_, ok := context.GetSelf().FindEventSubscription(rsp.SubscriptionId)
			require.False(t, ok)
		})

		t.Run(scope+"/CONTINUOUS", func(t *testing.T) {
			ues := setupFilterTestUes(t)
			const maxReports = 10
			continuous := subscription
			continuous.Options = &models.Amf_EvtExpos_AmfEventMode{
				Trigger:    models.Amf_EvtExpos_AmfEventTrigger_CONTINUOUS,
				MaxReports: maxReports,
			}

			rsp := createFilterTestSubscription(t, continuous, true)

			require.ElementsMatch(t, want, reportedSupis(rsp))
			require.ElementsMatch(t, want, storedSupis(ues, rsp.SubscriptionId))
			// The counter is currently shared by all the UEs of the subscription, so it must
			// have been decremented once per selected UE only.
			info := ues[filterTestUe2].EventSubscriptionsInfo[rsp.SubscriptionId]
			require.NotNil(t, info.RemainReports)
			require.Equal(t, int32(maxReports-len(want)), *info.RemainReports)
		})
	}
}

// TestCreateAMFEventSubscriptionProcedureSingleUeIgnoresFilter checks that the lists, which do
// not apply to a single-UE subscription, leave it unaffected.
func TestCreateAMFEventSubscriptionProcedureSingleUeIgnoresFilter(t *testing.T) {
	ues := setupFilterTestUes(t)

	rsp := createFilterTestSubscription(t, models.Amf_EvtExpos_AmfEventSubscription{
		Supi:            filterTestUe1,
		IncludeSupiList: []string{filterTestUe2},
		IncludeGpsiList: []string{filterTestGpsi2},
		ExcludeSupiList: []string{filterTestUe1},
		ExcludeGpsiList: []string{filterTestGpsi1},
	}, true)

	require.Equal(t, []string{filterTestUe1}, storedSupis(ues, rsp.SubscriptionId))
	require.Equal(t, []string{filterTestUe1}, reportedSupis(rsp))
}

func TestIsUeSelectedEmptySupi(t *testing.T) {
	ue := &context.AmfUe{}

	require.True(t, isUeSelected(ue, &models.Amf_EvtExpos_AmfEventSubscription{
		ExcludeSupiList: []string{""},
	}), "an empty SUPI must not be matched by an exclusion")
	require.False(t, isUeSelected(ue, &models.Amf_EvtExpos_AmfEventSubscription{
		IncludeSupiList: []string{""},
	}), "an empty SUPI must not be matched by an inclusion")
}
