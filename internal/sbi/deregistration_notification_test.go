package sbi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	business_metrics "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
	metrics_utils "github.com/free5gc/util/metrics/utils"
)

type deregistrationTestApp struct {
	ServerAmf
	consumer *consumer.Consumer
}

func (a *deregistrationTestApp) Consumer() *consumer.Consumer { return a.consumer }

func attachDeregistrationTestRanUe(t *testing.T, ue *amf_context.AmfUe, access models.AccessType) *amf_context.RanUe {
	t.Helper()
	ran := &amf_context.AmfRan{AnType: access, Log: logger.NgapLog}
	ranUe, err := ran.NewRanUe(1)
	require.NoError(t, err)
	ue.AttachRanUe(ranUe)
	return ranUe
}

func TestDeregistrationNotificationAccessScope(t *testing.T) {
	self := amf_context.GetSelf()
	previousGuamis := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = previousGuamis })

	const supi = "imsi-208930000001321"
	threeGPP := models.AccessType_3_GPP_ACCESS
	nonThreeGPP := models.AccessType_NON_3_GPP_ACCESS
	for _, tc := range []struct {
		name       string
		target     models.AccessType
		other      models.AccessType
		otherState string
		nilState   models.AccessType
		wantError  bool
		wantRemove bool
	}{
		{name: "invalid access", target: "invalid", wantError: true},
		{name: "missing 3gpp state", target: threeGPP, other: nonThreeGPP, nilState: threeGPP, wantError: true},
		{name: "missing non3gpp state", target: threeGPP, other: nonThreeGPP, nilState: nonThreeGPP, wantError: true},
		{name: "3gpp target other registered idle", target: threeGPP, other: nonThreeGPP, otherState: "registered"},
		{name: "non3gpp target other registered idle", target: nonThreeGPP, other: threeGPP, otherState: "registered"},
		{name: "other access authenticating", target: threeGPP, other: nonThreeGPP, otherState: "authentication"},
		{name: "3gpp target last access", target: threeGPP, other: nonThreeGPP, wantRemove: true},
		{name: "non3gpp target last access", target: nonThreeGPP, other: threeGPP, wantRemove: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue := self.NewAmfUe(supi)
			t.Cleanup(func() { ue.Remove() })
			ue.UeCmRegistered[threeGPP] = true
			ue.UeCmRegistered[nonThreeGPP] = true
			ue.State[threeGPP].Set(amf_context.Registered)
			ue.State[nonThreeGPP].Set(amf_context.Registered)
			if tc.other != "" {
				switch tc.otherState {
				case "registered":
					ue.State[tc.other].Set(amf_context.Registered)
				case "authentication":
					ue.State[tc.other].Set(amf_context.Authentication)
				default:
					ue.State[tc.other].Set(amf_context.Deregistered)
				}
			}
			if tc.nilState != "" {
				ue.State[tc.nilState] = nil
			}
			sm := amf_context.NewSmContext(1)
			sm.SetAccessType(threeGPP)
			ue.StoreSmContext(1, sm)
			// Non-empty IDs ensure an unintended consumer call would fail the test.
			if !tc.wantRemove {
				ue.SdmSubscriptionId = "subscription"
				ue.PolicyAssociationId = "policy"
				ue.ContextValid = true
			}

			// The server has no consumer, so any unexpected UDM request fails the test.
			s := &Server{}
			notification := models.Udm_UECM_DeregistrationData{
				AccessType: tc.target, DeregReason: models.Udm_UECM_DeregistrationReason_SUBSCRIPTION_WITHDRAWN,
			}
			pd, err := s.DeregistrationNotificationProcedure(ue, notification)
			require.Nil(t, pd)
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			if !tc.wantError && !tc.wantRemove {
				require.True(t, ue.CmIdle(tc.other))
				require.False(t, ue.UeCmRegistered[tc.target])
				require.True(t, ue.UeCmRegistered[tc.other])

				// Repeating the notification must preserve the other access registration.
				pd, err = s.DeregistrationNotificationProcedure(ue, notification)
				require.NoError(t, err)
				require.Nil(t, pd)
				require.False(t, ue.UeCmRegistered[tc.target])
				require.True(t, ue.UeCmRegistered[tc.other])
			} else {
				require.True(t, ue.UeCmRegistered[threeGPP])
				require.True(t, ue.UeCmRegistered[nonThreeGPP])
			}
			stored, found := self.AmfUeFindBySupi(supi)
			if tc.wantRemove {
				require.False(t, found)
				_, found = ue.SmContextFindByPDUSessionID(1)
				require.False(t, found)
			} else {
				require.True(t, found)
				require.Same(t, ue, stored)
				require.Equal(t, "subscription", ue.SdmSubscriptionId)
				require.Equal(t, "policy", ue.PolicyAssociationId)
				require.True(t, ue.ContextValid)
				remaining, smFound := ue.SmContextFindByPDUSessionID(1)
				require.True(t, smFound)
				require.Same(t, sm, remaining)
			}
		})
	}
}

func TestDeregistrationNotificationReachabilityTimers(t *testing.T) {
	self := amf_context.GetSelf()
	previousGuamis := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = previousGuamis })

	threeGPP := models.AccessType_3_GPP_ACCESS
	nonThreeGPP := models.AccessType_NON_3_GPP_ACCESS
	for _, tc := range []struct {
		name      string
		target    models.AccessType
		nilState  models.AccessType
		nilTimers bool
		wantError bool
		wantStop  bool
	}{
		{name: "3gpp target idle", target: threeGPP, wantStop: true},
		{name: "non3gpp target idle", target: nonThreeGPP},
		{name: "nil timers", target: threeGPP, nilTimers: true, wantStop: true},
		{name: "invalid access", target: "invalid", wantError: true},
		{name: "nil target state", target: threeGPP, nilState: threeGPP, wantError: true},
		{name: "nil other state", target: threeGPP, nilState: nonThreeGPP, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue := self.NewAmfUe("imsi-208930000001324")
			t.Cleanup(ue.Remove)
			ue.State[threeGPP].Set(amf_context.Registered)
			ue.State[nonThreeGPP].Set(amf_context.Registered)
			if tc.nilState != "" {
				ue.State[tc.nilState] = nil
			}
			var mobile, implicit *amf_context.Timer
			if !tc.nilTimers {
				mobile = amf_context.NewTimer(time.Hour, 0, func(int32) {}, func() {})
				implicit = amf_context.NewTimer(time.Hour, 0, func(int32) {}, func() {})
				ue.MobileReachableTimer = mobile
				ue.ImplicitDeregistrationTimer = implicit
			}
			require.Nil(t, ue.GetRanUe(threeGPP))
			s := &Server{}
			notification := models.Udm_UECM_DeregistrationData{
				AccessType: tc.target, DeregReason: models.Udm_UECM_DeregistrationReason_SUBSCRIPTION_WITHDRAWN,
			}
			for i := 0; i < 2; i++ {
				pd, err := s.DeregistrationNotificationProcedure(ue, notification)
				require.Nil(t, pd)
				if tc.wantError {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
				if tc.wantStop {
					require.Nil(t, ue.MobileReachableTimer)
					require.Nil(t, ue.ImplicitDeregistrationTimer)
				} else {
					require.Same(t, mobile, ue.MobileReachableTimer)
					require.Same(t, implicit, ue.ImplicitDeregistrationTimer)
				}
			}
		})
	}
}

func TestDeregistrationNotificationStopsReachabilityTimerCallbacks(t *testing.T) {
	self := amf_context.GetSelf()
	previousGuamis := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = previousGuamis })
	ue := self.NewAmfUe("imsi-208930000001325")
	t.Cleanup(ue.Remove)
	ue.State[models.AccessType_NON_3_GPP_ACCESS].Set(amf_context.Registered)
	expired := make(chan string, 2)
	ue.MobileReachableTimer = amf_context.NewTimer(40*time.Millisecond, 0, func(int32) {}, func() {
		expired <- "mobile reachable"
	})
	ue.ImplicitDeregistrationTimer = amf_context.NewTimer(40*time.Millisecond, 0, func(int32) {}, func() {
		expired <- "implicit deregistration"
	})
	_, err := (&Server{}).DeregistrationNotificationProcedure(ue, models.Udm_UECM_DeregistrationData{
		AccessType:  models.AccessType_3_GPP_ACCESS,
		DeregReason: models.Udm_UECM_DeregistrationReason_SUBSCRIPTION_WITHDRAWN,
	})
	require.NoError(t, err)
	require.Nil(t, ue.MobileReachableTimer)
	require.Nil(t, ue.ImplicitDeregistrationTimer)
	select {
	case timer := <-expired:
		t.Fatalf("stopped timer fired: %s", timer)
	case <-time.After(120 * time.Millisecond):
	}
}

func TestDeregistrationNotificationTargetGmmState(t *testing.T) {
	self := amf_context.GetSelf()
	previousGuamis := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = previousGuamis })
	threeGPP, nonThreeGPP := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
	initial := models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION
	for _, tc := range []struct {
		name      string
		target    models.AccessType
		other     models.AccessType
		state     fsm.StateType
		reason    models.Udm_UECM_DeregistrationReason
		connected bool
		want      fsm.StateType
	}{
		{"3gpp idle", threeGPP, nonThreeGPP, amf_context.Registered, initial, false, amf_context.Deregistered},
		{"3gpp idle no key", threeGPP, nonThreeGPP, amf_context.Registered, initial, false, amf_context.Deregistered},
		{"3gpp connected", threeGPP, nonThreeGPP, amf_context.Registered, initial, true, amf_context.Deregistered},
		{"non3gpp idle", nonThreeGPP, threeGPP, amf_context.Registered, initial, false, amf_context.Deregistered},
		{"non3gpp connected", nonThreeGPP, threeGPP, amf_context.Registered, initial, true, amf_context.Deregistered},
		{"already deregistered", threeGPP, nonThreeGPP, amf_context.Deregistered, initial, false, amf_context.Deregistered},
		{
			"already deregistered connected", threeGPP, nonThreeGPP, amf_context.Deregistered,
			initial, true, amf_context.Deregistered,
		},
		{"authentication", threeGPP, nonThreeGPP, amf_context.Authentication, initial, false, amf_context.Authentication},
		{"security mode", threeGPP, nonThreeGPP, amf_context.SecurityMode, initial, false, amf_context.SecurityMode},
		{"context setup", threeGPP, nonThreeGPP, amf_context.ContextSetup, initial, false, amf_context.ContextSetup},
		{
			"authentication connected", threeGPP, nonThreeGPP, amf_context.Authentication,
			initial, true, amf_context.Authentication,
		},
		{"security mode connected", threeGPP, nonThreeGPP, amf_context.SecurityMode, initial, true, amf_context.SecurityMode},
		{"context setup connected", threeGPP, nonThreeGPP, amf_context.ContextSetup, initial, true, amf_context.ContextSetup},
		{
			"deregistration initiated connected", threeGPP, nonThreeGPP, amf_context.DeregistrationInitiated,
			initial, true, amf_context.DeregistrationInitiated,
		},
		{
			"other reason connected", threeGPP, nonThreeGPP, amf_context.Registered,
			models.Udm_UECM_DeregistrationReason_SUBSCRIPTION_WITHDRAWN, true, amf_context.Registered,
		},
		{
			"deregistration initiated", threeGPP, nonThreeGPP, amf_context.DeregistrationInitiated,
			initial, false, amf_context.DeregistrationInitiated,
		},
		{
			"other reason", threeGPP, nonThreeGPP, amf_context.Registered,
			models.Udm_UECM_DeregistrationReason_SUBSCRIPTION_WITHDRAWN, false, amf_context.Registered,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue := self.NewAmfUe("imsi-208930000001326")
			t.Cleanup(ue.Remove)
			ue.State[tc.target].Set(tc.state)
			ue.State[tc.other].Set(amf_context.Registered)
			ue.UeCmRegistered[tc.target], ue.UeCmRegistered[tc.other] = true, true
			ue.SdmSubscriptionId, ue.PolicyAssociationId, ue.ContextValid = "kept-subscription", "kept-policy", true
			targetArea := []models.Tai{{Tac: "000001"}}
			otherArea := []models.Tai{{Tac: "000002"}}
			newArea := []models.Tai{{Tac: "000003"}}
			ue.RegistrationArea[tc.target], ue.RegistrationArea[tc.other] = targetArea, otherArea
			targetNssai := []models.Nssf_NSSel_AllowedSnssai{{AllowedSnssai: &models.Snssai{Sst: 1}}}
			otherNssai := []models.Nssf_NSSel_AllowedSnssai{{AllowedSnssai: &models.Snssai{Sst: 2}}}
			newNssai := []models.Nssf_NSSel_AllowedSnssai{{AllowedSnssai: &models.Snssai{Sst: 3}}}
			if tc.name != "3gpp idle no key" {
				ue.AllowedNssai[tc.target] = targetNssai
			}
			ue.AllowedNssai[tc.other] = otherNssai
			ue.SubscribedNssai = []models.Nssf_NSSel_SubscribedSnssai{{SubscribedSnssai: &models.Snssai{Sst: 4}}}
			ue.ConfiguredNssai = []models.Nssf_NSSel_ConfiguredSnssai{{ConfiguredSnssai: &models.Snssai{Sst: 5}}}
			sliceInfo := &models.Nssf_NSSel_AuthorizedNetworkSliceInfo{}
			ue.NetworkSliceInfo = sliceInfo
			otherSM := amf_context.NewSmContext(2)
			otherSM.SetAccessType(tc.other)
			ue.StoreSmContext(2, otherSM)
			ue.T3512Value = 1
			otherRan := attachDeregistrationTestRanUe(t, ue, tc.other)
			var targetRan *amf_context.RanUe
			if tc.connected {
				targetRan = attachDeregistrationTestRanUe(t, ue, tc.target)
			}
			require.Equal(t, tc.connected, ue.CmConnect(tc.target))
			notification := models.Udm_UECM_DeregistrationData{AccessType: tc.target, DeregReason: tc.reason}
			for i := 0; i < 2; i++ {
				pd, err := (&Server{}).DeregistrationNotificationProcedure(ue, notification)
				require.NoError(t, err)
				require.Nil(t, pd)
				require.Equal(t, tc.want, ue.State[tc.target].Current())
				require.True(t, ue.State[tc.other].Is(amf_context.Registered))
				require.False(t, ue.UeCmRegistered[tc.target])
				require.True(t, ue.UeCmRegistered[tc.other])
				if tc.reason == initial && tc.state == amf_context.Registered {
					if i == 0 {
						require.Nil(t, ue.RegistrationArea[tc.target])
						require.NotContains(t, ue.AllowedNssai, tc.target)
						ue.RegistrationArea[tc.target] = newArea
						ue.AllowedNssai[tc.target] = newNssai
					} else {
						require.Equal(t, newArea, ue.RegistrationArea[tc.target])
						require.Equal(t, newNssai, ue.AllowedNssai[tc.target])
					}
				} else {
					require.Equal(t, targetArea, ue.RegistrationArea[tc.target])
					require.Equal(t, targetNssai, ue.AllowedNssai[tc.target])
				}
				require.Equal(t, otherArea, ue.RegistrationArea[tc.other])
				require.Contains(t, ue.AllowedNssai, tc.other)
				require.Equal(t, otherNssai, ue.AllowedNssai[tc.other])
				require.Equal(t, int32(4), ue.SubscribedNssai[0].SubscribedSnssai.Sst)
				require.Equal(t, int32(5), ue.ConfiguredNssai[0].ConfiguredSnssai.Sst)
				require.Same(t, sliceInfo, ue.NetworkSliceInfo)
				removeTarget := tc.connected && tc.reason == initial && tc.state == amf_context.Registered
				if removeTarget {
					require.Nil(t, ue.GetRanUe(tc.target))
					require.Nil(t, targetRan.GetAmfUe())
					require.Nil(t, targetRan.Ran.RanUeFindByRanUeNgapID(targetRan.RanUeNgapId))
					_, found := self.RanUePool.Load(targetRan.AmfUeNgapId)
					require.False(t, found)
					if tc.target == threeGPP {
						require.Nil(t, ue.MobileReachableTimer)
						require.Nil(t, ue.ImplicitDeregistrationTimer)
					}
				} else {
					require.Equal(t, targetRan, ue.GetRanUe(tc.target))
				}
				require.Same(t, otherRan, ue.GetRanUe(tc.other))
				require.Same(t, ue, otherRan.GetAmfUe())
				require.Same(t, otherRan, otherRan.Ran.RanUeFindByRanUeNgapID(otherRan.RanUeNgapId))
				storedRan, found := self.RanUePool.Load(otherRan.AmfUeNgapId)
				require.True(t, found)
				require.Same(t, otherRan, storedRan)
			}
			if tc.connected && tc.reason == initial && tc.state == amf_context.Registered {
				newRan := attachDeregistrationTestRanUe(t, ue, tc.target)
				pd, err := (&Server{}).DeregistrationNotificationProcedure(ue, notification)
				require.NoError(t, err)
				require.Nil(t, pd)
				require.Same(t, newRan, ue.GetRanUe(tc.target))
				require.Same(t, ue, newRan.GetAmfUe())
			}
			stored, found := self.AmfUeFindBySupi(ue.Supi)
			require.True(t, found)
			require.Same(t, ue, stored)
			sm, found := ue.SmContextFindByPDUSessionID(2)
			require.True(t, found)
			require.Same(t, otherSM, sm)
			require.Equal(t, "kept-subscription", ue.SdmSubscriptionId)
			require.Equal(t, "kept-policy", ue.PolicyAssociationId)
			require.True(t, ue.ContextValid)
		})
	}
}

func TestDeregistrationNotificationRanUeRemoveFailure(t *testing.T) {
	self := amf_context.GetSelf()
	previousGuamis := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = previousGuamis })
	ue := self.NewAmfUe("imsi-208930000001329")
	t.Cleanup(ue.Remove)
	target, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
	ue.State[target].Set(amf_context.Registered)
	ue.State[other].Set(amf_context.Registered)
	ue.UeCmRegistered[target], ue.UeCmRegistered[other] = true, true
	ue.RegistrationArea[target] = []models.Tai{{Tac: "000001"}}
	otherArea := []models.Tai{{Tac: "000002"}}
	ue.RegistrationArea[other] = otherArea
	ue.AllowedNssai[target] = []models.Nssf_NSSel_AllowedSnssai{{AllowedSnssai: &models.Snssai{Sst: 1}}}
	otherNssai := []models.Nssf_NSSel_AllowedSnssai{{AllowedSnssai: &models.Snssai{Sst: 2}}}
	ue.AllowedNssai[other] = otherNssai
	ranUe := attachDeregistrationTestRanUe(t, ue, target)
	ran := ranUe.Ran
	ranUe.Ran = nil // Force Remove to fail before detaching anything.
	defer func() { ranUe.Ran = ran }()
	ue.MobileReachableTimer = amf_context.NewTimer(time.Hour, 0, func(int32) {}, func() {})
	pd, err := (&Server{}).DeregistrationNotificationProcedure(ue, models.Udm_UECM_DeregistrationData{
		AccessType: target, DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
	})
	require.NoError(t, err)
	require.Nil(t, pd)
	require.True(t, ue.State[target].Is(amf_context.Deregistered))
	require.Same(t, ranUe, ue.GetRanUe(target))
	require.Nil(t, ue.RegistrationArea[target])
	require.Equal(t, otherArea, ue.RegistrationArea[other])
	require.NotContains(t, ue.AllowedNssai, target)
	require.Contains(t, ue.AllowedNssai, other)
	require.Equal(t, otherNssai, ue.AllowedNssai[other])
	require.Nil(t, ue.MobileReachableTimer)
	require.False(t, ue.UeCmRegistered[target])
	require.True(t, ue.UeCmRegistered[other])
}

func metricValue(t *testing.T, metric prometheus.Metric) float64 {
	t.Helper()
	var value dto.Metric
	require.NoError(t, metric.Write(&value))
	if value.Gauge != nil {
		return value.Gauge.GetValue()
	}
	require.NotNil(t, value.Counter)
	return value.Counter.GetValue()
}

func TestDeregistrationNotificationMetrics(t *testing.T) {
	// Metric enable flags are process-wide and have no disable function.
	const childEnv = "AMF_DEREG_METRICS_TEST"
	if os.Getenv(childEnv) == "" {
		cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run=^TestDeregistrationNotificationMetrics$")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, string(output))
		return
	}
	metrics_utils.EnableBusinessMetrics()
	business_metrics.EnableGmmStateMetrics()
	business_metrics.EnableUeConnectivityMetrics()
	self := amf_context.GetSelf()
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	threeGPP, nonThreeGPP := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
	for _, tc := range []struct {
		name      string
		target    models.AccessType
		other     models.AccessType
		connected bool
	}{
		{"3gpp idle", threeGPP, nonThreeGPP, false},
		{"3gpp connected", threeGPP, nonThreeGPP, true},
		{"non3gpp idle", nonThreeGPP, threeGPP, false},
		{"non3gpp connected", nonThreeGPP, threeGPP, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry := prometheus.NewRegistry()
			registry.MustRegister(business_metrics.GetGMMStatesHandlerMetrics("test")...)
			ueMetrics := business_metrics.GetUEHandlerMetrics("test")
			registry.MustRegister(ueMetrics...)
			registryConnectivity := ueMetrics[0].(*prometheus.GaugeVec)
			ue := self.NewAmfUe("imsi-208930000001328")
			t.Cleanup(ue.Remove)
			ue.State[tc.target].Set(amf_context.Registered)
			ue.State[tc.other].Set(amf_context.Registered)
			ue.GmmStateEnterTime = time.Now().Add(-time.Second)
			enterTime := ue.GmmStateEnterTime
			if tc.connected {
				attachDeregistrationTestRanUe(t, ue, tc.target)
				business_metrics.IncrUeConnectivityGauge(tc.target)
			}
			business_metrics.IncrUeConnectivityGauge(tc.other)
			business_metrics.IncrGmmStateGauge(string(tc.target), string(amf_context.Registered))
			business_metrics.IncrGmmStateGauge(string(tc.other), string(amf_context.Registered))
			// Get the exact labeled collectors up front; missing updates cannot look like a missing series.
			targetGauge := business_metrics.GmmStateGauge.WithLabelValues(string(tc.target), string(amf_context.Registered))
			otherGauge := business_metrics.GmmStateGauge.WithLabelValues(string(tc.other), string(amf_context.Registered))
			connectivity := registryConnectivity.WithLabelValues(string(tc.target))
			otherConnectivity := registryConnectivity.WithLabelValues(string(tc.other))
			transition := business_metrics.GmmTransitionCounter.WithLabelValues(
				string(amf_context.Registered), string(amf_context.Deregistered),
			)
			require.Equal(t, float64(1), metricValue(t, targetGauge))
			if tc.connected {
				require.Equal(t, float64(1), metricValue(t, connectivity))
			} else {
				require.Equal(t, float64(0), metricValue(t, connectivity))
			}
			require.Equal(t, float64(0), metricValue(t, transition))
			notification := models.Udm_UECM_DeregistrationData{
				AccessType: tc.target, DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
			}
			for i := 0; i < 2; i++ {
				pd, err := (&Server{}).DeregistrationNotificationProcedure(ue, notification)
				require.NoError(t, err)
				require.Nil(t, pd)
				require.Equal(t, float64(0), metricValue(t, targetGauge))
				require.Equal(t, float64(1), metricValue(t, otherGauge))
				require.Equal(t, float64(0), metricValue(t, connectivity))
				require.Equal(t, float64(1), metricValue(t, otherConnectivity))
				require.Equal(t, float64(1), metricValue(t, transition))
				require.Equal(t, enterTime, ue.GmmStateEnterTime)
			}
		})
	}
}

func TestDeregistrationNotificationReleasesOnlyTargetSmContexts(t *testing.T) {
	self := amf_context.GetSelf()
	previousGuamis, previousOAuth := self.ServedGuamiList, self.OAuth2Required.Load()
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	self.OAuth2Required.Store(false)
	t.Cleanup(func() { self.ServedGuamiList = previousGuamis; self.OAuth2Required.Store(previousOAuth) })
	for _, tc := range []struct {
		name         string
		status       int
		targetState  fsm.StateType
		wantTargetSM bool
	}{
		{"success", http.StatusNoContent, amf_context.Registered, false},
		{"failure", http.StatusInternalServerError, amf_context.Registered, true},
		{"already deregistered", http.StatusNoContent, amf_context.Deregistered, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests []string
			smf := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests = append(requests, r.Method+" "+r.URL.Path)
				w.WriteHeader(tc.status)
			}), &http2.Server{}))
			t.Cleanup(smf.Close)
			c, err := consumer.NewConsumer(nil)
			require.NoError(t, err)
			server := &Server{ServerAmf: &deregistrationTestApp{consumer: c}}
			ue := self.NewAmfUe("imsi-208930000001322")
			t.Cleanup(ue.Remove)
			target, other := models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS
			ue.State[target].Set(tc.targetState)
			ue.State[other].Set(amf_context.Registered)
			ue.UeCmRegistered[target], ue.UeCmRegistered[other] = true, true
			for id, access := range map[int32]models.AccessType{1: target, 2: other} {
				sm := amf_context.NewSmContext(id)
				sm.SetAccessType(access)
				sm.SetSmfUri(smf.URL)
				sm.SetSmContextRef(string('0' + id))
				ue.StoreSmContext(id, sm)
			}
			pd, err := server.DeregistrationNotificationProcedure(ue, models.Udm_UECM_DeregistrationData{
				AccessType: target, DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
			})
			require.NoError(t, err)
			require.Nil(t, pd)
			require.Equal(t, []string{"POST /nsmf-pdusession/v1/sm-contexts/1/release"}, requests)
			require.True(t, ue.State[target].Is(amf_context.Deregistered))
			require.True(t, ue.State[other].Is(amf_context.Registered))
			require.False(t, ue.UeCmRegistered[target])
			require.True(t, ue.UeCmRegistered[other])
			_, found := ue.SmContextFindByPDUSessionID(1)
			require.Equal(t, tc.wantTargetSM, found)
			_, found = ue.SmContextFindByPDUSessionID(2)
			require.True(t, found)
			_, found = self.AmfUeFindBySupi(ue.Supi)
			require.True(t, found)
		})
	}
}

func TestDeregistrationNotificationLastAccessNotifiesUDMAndPCF(t *testing.T) {
	self := amf_context.GetSelf()
	previousGuamis, previousOAuth := self.ServedGuamiList, self.OAuth2Required.Load()
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	self.OAuth2Required.Store(false)
	t.Cleanup(func() { self.ServedGuamiList = previousGuamis; self.OAuth2Required.Store(previousOAuth) })

	var requests []string
	nf := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{}))
	t.Cleanup(nf.Close)
	c, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	server := &Server{ServerAmf: &deregistrationTestApp{consumer: c}}
	ue := self.NewAmfUe("imsi-208930000001323")
	t.Cleanup(ue.Remove)
	ue.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Registered)
	ue.SdmSubscriptionId, ue.NudmSDMUri = "subscription", nf.URL
	ue.PolicyAssociationId, ue.PcfUri = "policy", nf.URL
	ue.AmPolicyAssociation = &models.Pcf_AMPolCtrl_PolicyAssociation{}

	pd, err := server.DeregistrationNotificationProcedure(ue, models.Udm_UECM_DeregistrationData{
		AccessType:  models.AccessType_3_GPP_ACCESS,
		DeregReason: models.Udm_UECM_DeregistrationReason_SUBSCRIPTION_WITHDRAWN,
	})
	require.NoError(t, err)
	require.Nil(t, pd)
	require.Len(t, requests, 2)
	require.Contains(t, requests[0], "/sdm-subscriptions/subscription")
	require.Contains(t, requests[1], "/policies/policy")
	require.Empty(t, ue.SdmSubscriptionId)
	require.Empty(t, ue.PolicyAssociationId)
	_, found := self.AmfUeFindBySupi(ue.Supi)
	require.False(t, found)
}
