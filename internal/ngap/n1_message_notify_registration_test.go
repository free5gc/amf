package ngap

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/internal/sbi/processor"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

// Join the callback's initial NAS dispatch before the simulated UE answers it.
func startNotifiedRegistration(t *testing.T, peers *corePeers, incoming *air,
	notification models.N1MessageNotifyRequestBody,
) *amf_context.AmfUe {
	t.Helper()
	started := make(chan struct{})
	peers.beforeAuthentication = func() { close(started) }
	p := &processor.Processor{}
	require.Nil(t, p.N1MessageNotifyProcedure(notification))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("notification did not reach the local AUSF fixture")
	}
	candidate := incoming.ranUe.GetAmfUe()
	require.NotNil(t, candidate)
	func() {
		candidate.Lock.Lock()
		defer candidate.Lock.Unlock()
		require.True(t, candidate.ProvisionalRegistration.Load())
		require.True(t, candidate.State[incoming.ran.AnType].Is(amf_context.Authentication))
	}()
	return candidate
}

func TestN1MessageNotifyRegistrationContinuesAfterSecurityMode(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	const access = models.AccessType_3_GPP_ACCESS
	for _, scenario := range []struct {
		name         string
		registration uint8
		stored       bool
		notifySupi   string
	}{
		{"initial on stored context", ie.RegType_InitialReg, true, victimSupi},
		{"initial without stored context", ie.RegType_InitialReg, false, victimSupi},
		{"initial without notification SUPI", ie.RegType_InitialReg, false, ""},
		{"stored subscriber resolved after authentication", ie.RegType_InitialReg, true, ""},
		{"mobility on stored context", ie.RegType_MobilityRegUpdating, true, victimSupi},
		{"periodic on stored context", ie.RegType_PeriodicRegUpdating, true, victimSupi},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			peers := newCorePeers(t, victimSupi)
			self := amf_context.GetSelf()
			NewAmfContext(self)
			self.NrfUri = peers.URL
			stored := registeredVictim(t, peers)
			incoming := newNotifyLifecycleConnection(t, stored)
			oldRanUe := stored.GetRanUe(access)
			t.Cleanup(func() {
				if self.RanUeFindByAmfUeNgapID(oldRanUe.AmfUeNgapId) == oldRanUe {
					require.NoError(t, oldRanUe.Remove())
				}
			})
			oldGuti, oldTmsi := stored.GetGuti(), stored.GetTmsi()
			paging := stored.T3513
			session, found := stored.SmContextFindByPDUSessionID(5)
			require.True(t, found)
			if !scenario.stored {
				stored.Remove()
			}

			request := unverifiedRegistrationRequest(scenario.registration, bindingSuci)
			if scenario.registration == ie.RegType_InitialReg {
				request.PDUSessStatus = nil
			}
			if scenario.registration == ie.RegType_PeriodicRegUpdating {
				request.UESecCapability = nil
			}
			candidate := startNotifiedRegistration(t, peers, incoming,
				notifyLifecycleRequest(incoming, scenario.notifySupi, plainNas(t, request)))
			t.Cleanup(func() {
				if candidate.GetTmsi() != 0 {
					candidate.Remove()
				}
			})
			// Reuse the subscription fixture to isolate registration continuation from UDM data retrieval.
			candidate.ContextValid = true
			candidate.Pei = stored.Pei
			candidate.SubscribedNssai = stored.SubscribedNssai
			unchanged := func() {
				t.Helper()
				pooled, exists := self.AmfUeFindBySupi(victimSupi)
				require.Equal(t, scenario.stored, exists)
				if scenario.stored {
					require.Same(t, stored, pooled)
					require.Same(t, oldRanUe, stored.GetRanUe(access))
					require.Same(t, stored, oldRanUe.GetAmfUe())
					require.Equal(t, oldGuti, stored.GetGuti())
					require.Equal(t, oldTmsi, stored.GetTmsi())
					require.Same(t, paging, stored.T3513)
					require.Equal(t, bindingKnasInt, stored.KnasInt)
					require.True(t, stored.State[access].Is(amf_context.Registered))
				}
				require.Empty(t, peers.beyondAuthentication())
			}
			unchanged()
			incoming.authenticate(akaResStar)
			unchanged()
			require.True(t, candidate.State[access].Is(amf_context.SecurityMode))
			require.Positive(t, candidate.GetTmsi())
			incoming.ueSec.UplinkCount.Set(0, 0)
			incoming.uplink(incoming.protected(&nas_message.SecModeComplete{
				NASMsgCntr: &ie.NASMsgCntr{Contents: plainNas(t, request)},
			}, nas_message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx))

			selected := incoming.ranUe.GetAmfUe()
			require.NotNil(t, selected)
			require.False(t, selected.ProvisionalRegistration.Load())
			if scenario.stored {
				require.Same(t, stored, selected)
				require.Zero(t, candidate.GetTmsi())
				require.Nil(t, candidate.T3560)
				require.Nil(t, candidate.GetRanUe(access))
				require.True(t, candidate.State[access].Is(amf_context.Deregistered))
				require.Nil(t, oldRanUe.GetAmfUe())
				retained, exists := selected.SmContextFindByPDUSessionID(5)
				require.True(t, exists)
				require.Same(t, session, retained)
			} else {
				require.Same(t, candidate, selected)
			}
			pooled, exists := self.AmfUeFindBySupi(victimSupi)
			require.True(t, exists)
			require.Same(t, selected, pooled)
			require.Same(t, incoming.ranUe, selected.GetRanUe(access))
			_, messages := incoming.sent()
			require.Len(t, messages, 1)
			require.IsType(t, &nas_message.RegAccept{}, messages[0])
			incoming.uplink(incoming.protected(&nas_message.RegComplete{},
				nas_message.SecHdrTypeIntegrityProtectedAndCiphered))
			require.True(t, selected.State[access].Is(amf_context.Registered))
			_, exists = selected.SmContextFindByPDUSessionID(5)
			require.Equal(t, scenario.stored && scenario.registration != ie.RegType_InitialReg, exists)
		})
	}
}

func TestN1MessageNotifySecurityFailureCleansOnlyCandidate(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	const authenticationFailure = "authentication"
	for _, failure := range []string{authenticationFailure, "authentication procedure error", "security mode"} {
		t.Run(failure, func(t *testing.T) {
			peers := newCorePeers(t, victimSupi)
			self := amf_context.GetSelf()
			NewAmfContext(self)
			self.NrfUri = peers.URL
			stored := registeredVictim(t, peers)
			incoming := newNotifyLifecycleConnection(t, stored)
			oldRanUe := stored.GetRanUe(incoming.ran.AnType)
			guti, tmsi := stored.GetGuti(), stored.GetTmsi()
			paging := stored.T3513
			session, exists := stored.SmContextFindByPDUSessionID(5)
			require.True(t, exists)
			request := unverifiedRegistrationRequest(ie.RegType_InitialReg, bindingSuci)
			notification := notifyLifecycleRequest(incoming, victimSupi, plainNas(t, request))
			notification.JsonData.RegistrationCtxtContainer.UeContext.PcfAmPolicyUri = peers.URL + "/policies/existing"
			candidate := startNotifiedRegistration(t, peers, incoming, notification)
			// Model transferred references to resources still held by the registered context.
			candidate.StoreSmContext(5, session)
			candidate.PcfUri = peers.URL
			candidate.PolicyAssociationId = "existing"
			candidate.AmPolicyAssociation = &models.Pcf_AMPolCtrl_PolicyAssociation{}
			switch failure {
			case authenticationFailure:
				incoming.authenticate(bytes.Repeat([]byte{0x99}, 16))
			case "authentication procedure error":
				// Exercise the error transition without changing the shared HTTP fixture.
				require.NoError(t, gmm.GmmFSM.SendEvent(candidate.State[incoming.ran.AnType],
					gmm.AuthErrorEvent, fsm.ArgsType{
						gmm.ArgAmfUe: candidate, gmm.ArgAccessType: incoming.ran.AnType,
					}, candidate.GmmLog))
			case "security mode":
				incoming.authenticate(akaResStar)
				incoming.uplink(plainNas(t, &nas_message.SecModeRej{
					Cause5GMM: &ie.Cause5GMM{Value: ie.Cause5GMM_SecModeRejected},
				}))
			}
			procedures, _ := incoming.sent()
			require.Contains(t, procedures, sentRelease)
			pooled, found := self.AmfUeFindBySupi(victimSupi)
			require.True(t, found)
			require.Same(t, stored, pooled)
			require.Same(t, oldRanUe, stored.GetRanUe(incoming.ran.AnType))
			require.Same(t, stored, oldRanUe.GetAmfUe())
			require.Equal(t, guti, stored.GetGuti())
			require.Equal(t, tmsi, stored.GetTmsi())
			require.Same(t, paging, stored.T3513)
			require.Equal(t, bindingKnasInt, stored.KnasInt)
			retained, found := stored.SmContextFindByPDUSessionID(5)
			require.True(t, found)
			require.Same(t, session, retained)
			require.Empty(t, peers.beyondAuthentication())
			require.Zero(t, candidate.GetTmsi())
			require.Nil(t, candidate.T3560)
			require.Nil(t, incoming.ranUe.GetAmfUe())
			require.Nil(t, self.RanUeFindByAmfUeNgapID(incoming.ranUe.AmfUeNgapId))
		})
	}
}

func TestN1MessageNotifyRejectsMissingMessageData(t *testing.T) {
	for _, scenario := range []struct {
		name    string
		request models.N1MessageNotifyRequestBody
	}{
		{"missing JSON", models.N1MessageNotifyRequestBody{}},
		{"missing NAS", models.N1MessageNotifyRequestBody{JsonData: &models.Amf_Comm_N1MessageNotification{}}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			p := &processor.Processor{}
			problem := p.N1MessageNotifyProcedure(scenario.request)
			require.NotNil(t, problem)
			require.EqualValues(t, 400, problem.Status)
			require.Equal(t, "MANDATORY_IE_MISSING", problem.Cause)
		})
	}
}

func TestN1MessageNotifyKeepsAlreadyAttachedRanUe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		self := amf_context.GetSelf()
		NewAmfContext(self)
		stored := bindingVictim(t, true)
		defer stored.Remove()
		incoming := newNotifyLifecycleConnection(t, stored)
		oldRanUe := stored.GetRanUe(incoming.ran.AnType)
		defer func() { require.NoError(t, oldRanUe.Remove()) }()
		gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(stored, incoming.ranUe)
		guti, tmsi := stored.GetGuti(), stored.GetTmsi()
		p := &processor.Processor{}
		require.Nil(t, p.N1MessageNotifyProcedure(notifyLifecycleRequest(incoming, victimSupi, []byte{0x7e})))
		synctest.Wait()
		require.Same(t, stored, incoming.ranUe.GetAmfUe())
		require.Same(t, incoming.ranUe, stored.GetRanUe(incoming.ran.AnType))
		require.Equal(t, guti, stored.GetGuti())
		require.Equal(t, tmsi, stored.GetTmsi())
	})
}
