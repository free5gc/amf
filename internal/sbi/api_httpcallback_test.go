package sbi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

func TestNotificationRoutesWithoutOAuthToken(t *testing.T) {
	amfContext := amf_context.GetSelf()
	previousOAuth := amfContext.OAuth2Required.Load()
	previousConfig := factory.AmfConfig
	t.Cleanup(func() {
		amfContext.OAuth2Required.Store(previousOAuth)
		factory.AmfConfig = previousConfig
	})
	amfContext.OAuth2Required.Store(true)
	factory.AmfConfig = &factory.Config{
		Configuration: &factory.Configuration{
			ServiceNameList: []string{string(models.Nrf_NFMgmt_ServiceName_NAMF_COMM)},
		},
	}

	router := newRouter(&Server{})
	for _, path := range []string{
		"/am-policy/test/update",
		"/am-policy/test/terminate",
		"/smContextStatus/imsi-208930000001155/1",
		"/n1-message-notify",
		"/deregistration/imsi-208930000001155",
	} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequestWithContext(
				t.Context(), http.MethodPost, factory.AmfCallbackResUriPrefix+path, strings.NewReader("{"),
			)
			req.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()

			router.ServeHTTP(response, req)

			// Malformed input lets the actual handler respond without invoking the processor.
			require.Equal(t, http.StatusBadRequest, response.Code)
			require.Contains(t, response.Body.String(), "INVALID_MSG_FORMAT")
		})
	}

	t.Run("non-notification services still require OAuth", func(t *testing.T) {
		req := httptest.NewRequestWithContext(
			t.Context(), http.MethodPost, factory.AmfCommResUriPrefix+"/ue-contexts/test/n1-n2-messages", nil,
		)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, http.StatusUnauthorized, response.Code)
	})
}

type deregistrationNotificationTestAmf struct {
	ServerAmf
	client *consumer.Consumer
}

func (amf deregistrationNotificationTestAmf) Consumer() *consumer.Consumer {
	return amf.client
}

func newDeregistrationNotificationTestUe(t *testing.T, releaseStatus int) (
	*Server, *amf_context.AmfUe, func() []string,
) {
	t.Helper()
	amfSelf := amf_context.GetSelf()
	previousOAuth := amfSelf.OAuth2Required.Load()
	previousGuamiList := amfSelf.ServedGuamiList
	previousConfig := factory.AmfConfig
	t.Cleanup(func() {
		amfSelf.OAuth2Required.Store(previousOAuth)
		amfSelf.ServedGuamiList = previousGuamiList
		factory.AmfConfig = previousConfig
	})
	amfSelf.OAuth2Required.Store(false)
	amfSelf.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00",
	}}
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}

	var mu sync.Mutex
	var requests []string
	nf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/release") && releaseStatus != http.StatusNoContent {
			http.Error(w, "SMF release rejected", releaseStatus)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	nf.Config.Protocols = new(http.Protocols)
	nf.Config.Protocols.SetUnencryptedHTTP2(true)
	nf.Start()
	t.Cleanup(nf.Close)

	client, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	server := &Server{ServerAmf: deregistrationNotificationTestAmf{client: client}}
	ue := amfSelf.NewAmfUe("imsi-208930000001586")
	t.Cleanup(ue.Remove)
	ue.SdmSubscriptionId = "subscription-1586"
	ue.NudmSDMUri = nf.URL
	ue.PolicyAssociationId = "policy-1586"
	ue.PcfUri = nf.URL
	ue.AmPolicyAssociation = &models.Pcf_AMPolCtrl_PolicyAssociation{}
	for i, accessType := range []models.AccessType{
		models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS,
	} {
		ue.SetGmmState(accessType, amf_context.Registered)
		ue.UeCmRegistered[accessType] = true
		ue.RegistrationArea[accessType] = []models.Tai{{Tac: "000001"}}
		ue.AllowedNssai[accessType] = []models.Nssf_NSSel_AllowedSnssai{{}}
		ue.ReleaseCause[accessType] = &amf_context.CauseAll{}
		ran := &amf_context.AmfRan{AnType: accessType, Log: logger.NgapLog}
		ranUe, ranErr := ran.NewRanUe(int64(i + 1))
		require.NoError(t, ranErr)
		ue.AttachRanUe(ranUe)

		smContext := amf_context.NewSmContext(int32(i + 1))
		smContext.SetAccessType(accessType)
		smContext.SetSmfUri(nf.URL)
		smContext.SetSmContextRef(fmt.Sprintf("session-%d", i+1))
		ue.StoreSmContext(smContext.PduSessionID(), smContext)
	}
	return server, ue, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), requests...)
	}
}

func TestDeregistrationNotificationPreservesOtherAccess(t *testing.T) {
	tests := []struct {
		name            string
		otherRegistered bool
		otherConnected  bool
		otherSession    bool
		targetConnected bool
		releaseStatus   int
	}{
		{"connected", true, true, true, true, http.StatusNoContent},
		{"registered CM-IDLE without sessions", true, false, false, true, http.StatusNoContent},
		{"session-only context", false, false, true, true, http.StatusNoContent},
		{"target CM-IDLE", true, true, true, false, http.StatusNoContent},
		{"SMF release fails", true, true, true, true, http.StatusInternalServerError},
	}
	for _, accessType := range []models.AccessType{
		models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS,
	} {
		for _, tc := range tests {
			t.Run(string(accessType)+"/"+tc.name, func(t *testing.T) {
				server, ue, requests := newDeregistrationNotificationTestUe(t, tc.releaseStatus)
				otherAccessType := models.AccessType_NON_3_GPP_ACCESS
				targetSessionID, otherSessionID := int32(1), int32(2)
				if accessType == models.AccessType_NON_3_GPP_ACCESS {
					otherAccessType = models.AccessType_3_GPP_ACCESS
					targetSessionID, otherSessionID = otherSessionID, targetSessionID
				}
				ue.T3512Value = 3600
				if !tc.otherRegistered {
					ue.SetGmmState(otherAccessType, amf_context.Deregistered)
					ue.UeCmRegistered[otherAccessType] = false
				}
				if !tc.otherConnected {
					require.NoError(t, ue.GetRanUe(otherAccessType).Remove())
				}
				if !tc.otherSession {
					ue.DeleteSmContext(otherSessionID)
				}
				targetRanUe := ue.GetRanUe(accessType)
				if !tc.targetConnected {
					require.NoError(t, targetRanUe.Remove())
				}
				otherRanUe := ue.GetRanUe(otherAccessType)
				otherSmContext, _ := ue.SmContextFindByPDUSessionID(otherSessionID)
				otherState := ue.State[otherAccessType].Current()
				otherRegistrationArea := ue.RegistrationArea[otherAccessType]
				otherAllowedNssai := ue.AllowedNssai[otherAccessType]
				otherReleaseCause := ue.ReleaseCause[otherAccessType]
				policy := ue.AmPolicyAssociation
				mobileReachableTimer := ue.MobileReachableTimer
				data := models.Udm_UECM_DeregistrationData{
					DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
					AccessType:  accessType,
				}

				problem, err := server.DeregistrationNotificationProcedure(ue, data)
				require.NoError(t, err)
				require.Nil(t, problem)

				got, ok := amf_context.GetSelf().AmfUeFindBySupi(ue.Supi)
				require.True(t, ok, "the other access still needs the pooled UE")
				require.Same(t, ue, got)
				require.Nil(t, ue.GetRanUe(accessType))
				require.Nil(t, targetRanUe.GetAmfUe())
				_, ok = amf_context.GetSelf().RanUePool.Load(targetRanUe.AmfUeNgapId)
				require.False(t, ok)
				require.True(t, ue.State[accessType].Is(amf_context.Deregistered))
				require.False(t, ue.UeCmRegistered[accessType])
				require.Empty(t, ue.RegistrationArea[accessType])
				require.Empty(t, ue.AllowedNssai[accessType])
				require.Nil(t, ue.ReleaseCause[accessType])
				_, ok = ue.SmContextFindByPDUSessionID(targetSessionID)
				require.False(t, ok, "target context is discarded even if its SMF release fails")
				if otherRanUe == nil {
					require.Nil(t, ue.GetRanUe(otherAccessType))
				} else {
					require.Same(t, otherRanUe, ue.GetRanUe(otherAccessType))
					require.Same(t, ue, otherRanUe.GetAmfUe())
				}
				remainingSession, ok := ue.SmContextFindByPDUSessionID(otherSessionID)
				require.Equal(t, tc.otherSession, ok)
				if tc.otherSession {
					require.Same(t, otherSmContext, remainingSession)
				}
				require.Equal(t, otherState, ue.State[otherAccessType].Current())
				require.Equal(t, tc.otherRegistered, ue.UeCmRegistered[otherAccessType])
				require.Equal(t, otherRegistrationArea, ue.RegistrationArea[otherAccessType])
				require.Equal(t, otherAllowedNssai, ue.AllowedNssai[otherAccessType])
				require.Same(t, otherReleaseCause, ue.ReleaseCause[otherAccessType])
				require.Equal(t, "subscription-1586", ue.SdmSubscriptionId)
				require.Equal(t, "policy-1586", ue.PolicyAssociationId)
				require.Same(t, policy, ue.AmPolicyAssociation)
				if accessType == models.AccessType_3_GPP_ACCESS {
					require.Nil(t, ue.MobileReachableTimer)
					require.Nil(t, ue.ImplicitDeregistrationTimer)
				} else {
					require.Equal(t, mobileReachableTimer, ue.MobileReachableTimer)
				}

				problem, err = server.DeregistrationNotificationProcedure(ue, data)
				require.NoError(t, err)
				require.Nil(t, problem)
				require.Equal(t, []string{
					fmt.Sprintf("POST /nsmf-pdusession/v1/sm-contexts/session-%d/release", targetSessionID),
				}, requests(), "shared subscriptions and policies must not be deleted, even on a repeated callback")
			})
		}
	}
}

func TestDeregistrationNotificationRemovesLastAccess(t *testing.T) {
	for _, accessType := range []models.AccessType{
		models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS,
	} {
		for _, dualAccess := range []bool{false, true} {
			name := "single access"
			if dualAccess {
				name = "last of two accesses"
			}
			t.Run(string(accessType)+"/"+name, func(t *testing.T) {
				server, ue, requests := newDeregistrationNotificationTestUe(t, http.StatusNoContent)
				otherAccessType := models.AccessType_NON_3_GPP_ACCESS
				targetSessionID, otherSessionID := int32(1), int32(2)
				if accessType == models.AccessType_NON_3_GPP_ACCESS {
					otherAccessType = models.AccessType_3_GPP_ACCESS
					targetSessionID, otherSessionID = otherSessionID, targetSessionID
				}
				var expected []string
				if dualAccess {
					problem, err := server.DeregistrationNotificationProcedure(ue, models.Udm_UECM_DeregistrationData{
						DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
						AccessType:  otherAccessType,
					})
					require.NoError(t, err)
					require.Nil(t, problem)
					_, ok := amf_context.GetSelf().AmfUeFindBySupi(ue.Supi)
					require.True(t, ok)
					expected = append(expected,
						fmt.Sprintf("POST /nsmf-pdusession/v1/sm-contexts/session-%d/release", otherSessionID))
				} else {
					ue.SetGmmState(otherAccessType, amf_context.Deregistered)
					ue.UeCmRegistered[otherAccessType] = false
					require.NoError(t, ue.GetRanUe(otherAccessType).Remove())
					ue.DeleteSmContext(otherSessionID)
				}

				problem, err := server.DeregistrationNotificationProcedure(ue, models.Udm_UECM_DeregistrationData{
					DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
					AccessType:  accessType,
				})
				require.NoError(t, err)
				require.Nil(t, problem)

				expected = append(expected,
					fmt.Sprintf("POST /nsmf-pdusession/v1/sm-contexts/session-%d/release", targetSessionID),
					"DELETE /nudm-sdm/v2/"+ue.Supi+"/sdm-subscriptions/subscription-1586",
					"DELETE /npcf-am-policy-control/v1/policies/policy-1586",
				)
				require.Equal(t, expected, requests())
				_, ok := amf_context.GetSelf().AmfUeFindBySupi(ue.Supi)
				require.False(t, ok)
				require.Nil(t, ue.GetRanUe(accessType))
				require.Nil(t, ue.GetRanUe(otherAccessType))
				_, ok = ue.SmContextFindByPDUSessionID(targetSessionID)
				require.False(t, ok)
				_, ok = ue.SmContextFindByPDUSessionID(otherSessionID)
				require.False(t, ok)
				require.Empty(t, ue.SdmSubscriptionId)
				require.Empty(t, ue.PolicyAssociationId)
				require.Nil(t, ue.AmPolicyAssociation)
			})
		}
	}
}

func TestDeregistrationNotificationRejectsInvalidAccess(t *testing.T) {
	server, ue, requests := newDeregistrationNotificationTestUe(t, http.StatusNoContent)

	problem, err := server.DeregistrationNotificationProcedure(ue, models.Udm_UECM_DeregistrationData{
		DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
		AccessType:  "invalid",
	})

	require.NoError(t, err)
	require.NotNil(t, problem)
	require.Equal(t, int32(http.StatusBadRequest), problem.Status)
	require.Empty(t, requests())
	got, ok := amf_context.GetSelf().AmfUeFindBySupi(ue.Supi)
	require.True(t, ok)
	require.Same(t, ue, got)
}
