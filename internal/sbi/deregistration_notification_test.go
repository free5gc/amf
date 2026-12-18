package sbi

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/openapi/models"
)

type deregistrationTestApp struct {
	ServerAmf
	consumer *consumer.Consumer
}

func (a *deregistrationTestApp) Consumer() *consumer.Consumer { return a.consumer }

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

func TestDeregistrationNotificationReleasesOnlyTargetSmContexts(t *testing.T) {
	self := amf_context.GetSelf()
	previousGuamis, previousOAuth := self.ServedGuamiList, self.OAuth2Required.Load()
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	self.OAuth2Required.Store(false)
	t.Cleanup(func() { self.ServedGuamiList = previousGuamis; self.OAuth2Required.Store(previousOAuth) })

	var paths []string
	smf := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{}))
	t.Cleanup(smf.Close)
	c, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	server := &Server{ServerAmf: &deregistrationTestApp{consumer: c}}
	ue := self.NewAmfUe("imsi-208930000001322")
	t.Cleanup(ue.Remove)
	ue.State[models.AccessType_NON_3_GPP_ACCESS].Set(amf_context.Registered)
	for id, access := range map[int32]models.AccessType{
		1: models.AccessType_3_GPP_ACCESS,
		2: models.AccessType_NON_3_GPP_ACCESS,
	} {
		sm := amf_context.NewSmContext(id)
		sm.SetAccessType(access)
		sm.SetSmfUri(smf.URL)
		sm.SetSmContextRef(string('0' + id))
		ue.StoreSmContext(id, sm)
	}
	pd, err := server.DeregistrationNotificationProcedure(ue, models.Udm_UECM_DeregistrationData{
		AccessType:  models.AccessType_3_GPP_ACCESS,
		DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
	})
	require.NoError(t, err)
	require.Nil(t, pd)
	require.Equal(t, []string{"/nsmf-pdusession/v1/sm-contexts/1/release"}, paths)
	_, found := ue.SmContextFindByPDUSessionID(1)
	require.False(t, found)
	_, found = ue.SmContextFindByPDUSessionID(2)
	require.True(t, found)
	_, found = self.AmfUeFindBySupi(ue.Supi)
	require.True(t, found)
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
