package ngap

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

const cancellationPolicyID = "existing"

func TestN1MessageNotifyProvisionalCancellationKeepsBorrowedResources(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	const access = models.AccessType_3_GPP_ACCESS
	for _, scenario := range []struct {
		name         string
		securityMode bool
		switchOff    bool
	}{
		{"cancel authentication on switch off", false, true},
		{"cancel security mode on switch off", true, true},
		{"cancel security mode without switch off", true, false},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			peers := newCorePeers(t, victimSupi)
			self := amf_context.GetSelf()
			NewAmfContext(self)
			self.NrfUri = peers.URL
			stored := registeredVictim(t, peers)
			incoming := newNotifyLifecycleConnection(t, stored)
			oldRan := stored.GetRanUe(access)
			guti, tmsi := stored.GetGuti(), stored.GetTmsi()
			paging := stored.T3513
			ulCount, dlCount := stored.NASCounts()
			session, found := stored.SmContextFindByPDUSessionID(5)
			require.True(t, found)
			request := unverifiedRegistrationRequest(ie.RegType_InitialReg, bindingSuci)
			candidate := startNotifiedRegistration(t, peers, incoming,
				notifyLifecycleRequest(incoming, victimSupi, plainNas(t, request)))
			// Model borrowed references as in the security-failure regression fixture.
			candidate.StoreSmContext(5, session)
			candidate.PcfUri = peers.URL
			candidate.PolicyAssociationId = cancellationPolicyID
			candidate.AmPolicyAssociation = &models.Pcf_AMPolCtrl_PolicyAssociation{}
			candidate.ContextValid = true
			candidate.NudmSDMUri = peers.URL
			candidate.NudmUECMUri = peers.URL
			candidate.SdmSubscriptionId = "borrowed-subscription"
			candidate.UeCmRegistered[access] = true
			if scenario.securityMode {
				incoming.authenticate(akaResStar)
				require.True(t, candidate.State[access].Is(amf_context.SecurityMode))
			}
			incoming.sent()
			incoming.uplink(plainNas(t, &nas_message.DeregReqUEOrig{
				DeregType:   &ie.DeregType{Switchoff: scenario.switchOff, AccessType: ie.AccessType_3gpp},
				Ngksi:       &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: 1},
				MobileId5GS: &bindingGuti,
			}))
			pooled, found := self.AmfUeFindBySupi(victimSupi)
			require.True(t, found)
			require.Same(t, stored, pooled)
			require.Same(t, oldRan, stored.GetRanUe(access))
			require.Same(t, stored, oldRan.GetAmfUe())
			require.Equal(t, guti, stored.GetGuti())
			require.Equal(t, tmsi, stored.GetTmsi())
			require.Same(t, paging, stored.T3513)
			require.Equal(t, bindingKnasInt, stored.KnasInt)
			require.Equal(t, bindingKnasEnc, stored.KnasEnc)
			currentUL, currentDL := stored.NASCounts()
			require.Equal(t, ulCount, currentUL)
			require.Equal(t, dlCount, currentDL)
			require.True(t, stored.State[access].Is(amf_context.Registered))
			retained, found := stored.SmContextFindByPDUSessionID(5)
			require.True(t, found)
			require.Same(t, session, retained)
			require.Empty(t, peers.beyondAuthentication(), "provisional cancellation must preserve borrowed NF resources")
			require.True(t, candidate.ProvisionalRegistration.Load())
			require.True(t, candidate.State[access].Is(amf_context.Deregistered))
			require.True(t, candidate.State[models.AccessType_NON_3_GPP_ACCESS].Is(amf_context.Deregistered))
			require.Zero(t, candidate.GetTmsi())
			require.Nil(t, candidate.T3560)
			require.Nil(t, candidate.T3570)
			require.Nil(t, candidate.GetRanUe(access))
			require.Nil(t, incoming.ranUe.GetAmfUe())
			require.Nil(t, self.RanUeFindByAmfUeNgapID(incoming.ranUe.AmfUeNgapId))
			procedures, messages := incoming.sent()
			require.Contains(t, procedures, sentRelease)
			if scenario.switchOff {
				require.Empty(t, messages)
			} else {
				require.Len(t, messages, 1)
				require.IsType(t, &nas_message.DeregAcceptUEOrig{}, messages[0])
			}
			require.NotPanics(t, func() {
				handleUEContextReleaseCompleteMain(incoming.ran, incoming.ranUe, nil, nil, nil, nil)
			})
			require.Same(t, stored, oldRan.GetAmfUe())
			require.Empty(t, peers.beyondAuthentication())
		})
	}
}

func TestRegisteredDeregistrationStillReleasesOwnedResources(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	const access = models.AccessType_3_GPP_ACCESS
	for _, switchOff := range []bool{true, false} {
		name := "switch off"
		if !switchOff {
			name = "normal deregistration"
		}
		t.Run(name, func(t *testing.T) {
			peers := newCorePeers(t, victimSupi)
			self := amf_context.GetSelf()
			NewAmfContext(self)
			stored := registeredVictim(t, peers)
			stored.PcfUri = peers.URL
			stored.PolicyAssociationId = cancellationPolicyID
			stored.AmPolicyAssociation = &models.Pcf_AMPolCtrl_PolicyAssociation{}
			stored.NudmSDMUri = peers.URL
			stored.NudmUECMUri = peers.URL
			stored.SdmSubscriptionId = "owned-subscription"
			stored.UeCmRegistered[access] = true
			connection := newAir(t, access)
			connection.ranUe, err = connection.ran.NewRanUe(1)
			require.NoError(t, err)
			gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(stored, connection.ranUe)
			connection.ueSec = bindingUESecurity()
			connection.ueSec.UplinkCount.Set(0, 5)
			connection.uplink(connection.protected(&nas_message.DeregReqUEOrig{
				DeregType:   &ie.DeregType{Switchoff: switchOff, AccessType: ie.AccessType_3gpp},
				Ngksi:       &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: 1},
				MobileId5GS: &bindingGuti,
			}, nas_message.SecHdrTypeIntegrityProtectedAndCiphered))
			require.False(t, stored.ProvisionalRegistration.Load())
			require.True(t, stored.State[access].Is(amf_context.Deregistered))
			require.Contains(t, peers.beyondAuthentication(), "POST /nsmf-pdusession/v1/sm-contexts/smctx-5/release")
			require.Contains(t, peers.beyondAuthentication(), "DELETE /npcf-am-policy-control/v1/policies/existing")
			require.Nil(t, stored.AmPolicyAssociation)
			require.Empty(t, stored.SdmSubscriptionId)
			require.False(t, stored.UeCmRegistered[access])
			require.Contains(t, peers.beyondAuthentication(),
				"DELETE /nudm-sdm/v2/"+victimSupi+"/sdm-subscriptions/owned-subscription")
			require.Contains(t, peers.beyondAuthentication(),
				"PATCH /nudm-uecm/v1/"+victimSupi+"/registrations/amf-3gpp-access")
			require.Nil(t, stored.T3513)
			procedures, messages := connection.sent()
			require.Contains(t, procedures, sentRelease)
			if switchOff {
				require.Empty(t, messages)
			} else {
				require.Len(t, messages, 1)
				require.IsType(t, &nas_message.DeregAcceptUEOrig{}, messages[0])
			}
			require.True(t, connection.ranUe.ReleasePending)
			require.Equal(t, amf_context.UeContextReleaseUeContext, connection.ranUe.ReleaseAction)
			handleUEContextReleaseCompleteMain(connection.ran, connection.ranUe, nil, nil, nil, nil)
			_, pooled := self.AmfUeFindBySupi(victimSupi)
			require.False(t, pooled)
			require.Zero(t, stored.GetTmsi())
			require.Nil(t, connection.ranUe.GetAmfUe())
		})
	}
}
