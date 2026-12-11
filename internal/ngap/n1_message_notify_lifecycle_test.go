package ngap

import (
	"bytes"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/internal/sbi/processor"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
)

// The incoming N1 connection is separate from the registered UE's connection.
// Both remain observable so a failed candidate cannot hide a lost association.
func newNotifyLifecycleConnection(t *testing.T, stored *amf_context.AmfUe) *air {
	t.Helper()
	old := newAir(t, models.AccessType_3_GPP_ACCESS)
	oldRanUe, err := old.ran.NewRanUe(1)
	require.NoError(t, err)
	gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(stored, oldRanUe)

	incoming := newAir(t, models.AccessType_3_GPP_ACCESS)
	incoming.ranUe, err = incoming.ran.NewRanUe(2)
	require.NoError(t, err)
	incoming.ranUe.UpdateLocation(BuildInitialUEMessage(t, 2, nil, "").UserLocationInformation)
	self := amf_context.GetSelf()
	self.AmfRanPool.Store(incoming.conn, incoming.ran)
	t.Cleanup(func() {
		self.AmfRanPool.Delete(incoming.conn)
		if candidate := incoming.ranUe.GetAmfUe(); candidate != nil && candidate != stored {
			candidate.Remove()
		} else if self.RanUeFindByAmfUeNgapID(incoming.ranUe.AmfUeNgapId) == incoming.ranUe {
			require.NoError(t, incoming.ranUe.Remove())
		}
	})
	return incoming
}

func notifyLifecycleRequest(incoming *air, supi string, nasPdu []byte) models.N1MessageNotifyRequestBody {
	ranUeID := int32(incoming.ranUe.RanUeNgapId)
	return models.N1MessageNotifyRequestBody{
		JsonData: &models.Amf_Comm_N1MessageNotification{
			N1MessageContainer: &models.Amf_Comm_N1MessageContainer{
				N1MessageClass:   models.Amf_Comm_N1MessageClass_5_GMM,
				N1MessageContent: &models.RefToBinaryData{ContentId: "n1Msg"},
			},
			RegistrationCtxtContainer: &models.Amf_Comm_RegistrationContextContainer{
				UeContext:      &models.Amf_Comm_UeContext{Supi: supi},
				RanNodeId:      incoming.ran.RanId,
				AnType:         incoming.ran.AnType,
				AnN2ApId:       &ranUeID,
				InitialAmfName: "initial-amf",
				UserLocation: &models.UserLocation{NrLocation: &models.NrLocation{
					Tai: &models.Tai{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, Tac: "000001"},
				}},
			},
		},
		BinaryDataN1Message: &multipart.RelatedContent{ContentID: "n1Msg", Content: nasPdu},
	}
}

// TS 24.501 4.4.4.3: an unsuccessful authentication preserves the stored
// 5GMM and NAS security contexts. Exercise the real notification entry point.
func TestN1MessageNotifyPreservesStoredContextUntilAuthentication(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	peers := newCorePeers(t, victimSupi)
	self := amf_context.GetSelf()
	NewAmfContext(self)
	self.NrfUri = peers.URL
	stored := registeredVictim(t, peers)
	incoming := newNotifyLifecycleConnection(t, stored)
	oldRanUe := stored.GetRanUe(incoming.ran.AnType)
	guti, tmsi := stored.GetGuti(), stored.GetTmsi()
	paging := stored.T3513
	session, ok := stored.SmContextFindByPDUSessionID(5)
	require.True(t, ok)
	ulCount, dlCount := stored.NASCounts()

	authenticationStarted := make(chan struct{})
	releaseAuthentication := make(chan struct{})
	var releaseOnce sync.Once
	resume := func() { releaseOnce.Do(func() { close(releaseAuthentication) }) }
	defer resume()
	peers.beforeAuthentication = func() {
		close(authenticationStarted)
		<-releaseAuthentication
	}

	registration := unverifiedRegistrationRequest(ie.RegType_InitialReg, bindingSuci)
	p := &processor.Processor{}
	require.Nil(t, p.N1MessageNotifyProcedure(notifyLifecycleRequest(incoming, victimSupi, plainNas(t, registration))))
	select {
	case <-authenticationStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("notification did not reach the local AUSF authentication fixture")
	}
	candidate := incoming.ranUe.GetAmfUe()
	require.NotNil(t, candidate)
	require.NotSame(t, stored, candidate)
	t.Cleanup(func() {
		if candidate.GetTmsi() != 0 && incoming.ranUe.GetAmfUe() != candidate {
			candidate.Remove()
		}
	})

	assertStored := func() {
		t.Helper()
		pooled, found := self.AmfUeFindBySupi(victimSupi)
		assert.True(t, found)
		assert.True(t, pooled == stored, "uncompleted notification replaced the stored SUPI entry")
		byGuti, found := self.AmfUeFindByGuti(guti)
		assert.True(t, found)
		assert.True(t, byGuti == stored, "stored GUTI no longer resolves to the registered context")
		assert.True(t, stored.State[incoming.ran.AnType].Is(amf_context.Registered))
		assert.True(t, stored.SecurityContextAvailable)
		assert.False(t, stored.MacFailed)
		assert.Equal(t, bindingKnasInt, stored.KnasInt)
		assert.Equal(t, bindingKnasEnc, stored.KnasEnc)
		assert.Same(t, paging, stored.T3513, "pending candidate stopped existing paging")
		assert.Equal(t, guti, stored.GetGuti())
		assert.Equal(t, tmsi, stored.GetTmsi())
		currentUL, currentDL := stored.NASCounts()
		assert.Equal(t, ulCount, currentUL)
		assert.Equal(t, dlCount, currentDL)
		assert.Same(t, oldRanUe, stored.GetRanUe(incoming.ran.AnType))
		assert.Same(t, stored, oldRanUe.GetAmfUe())
		currentSession, exists := stored.SmContextFindByPDUSessionID(5)
		assert.True(t, exists)
		assert.Same(t, session, currentSession)
		assert.Empty(t, peers.beyondAuthentication())
	}
	assertStored()
	resume()
	// The callback holds this lock across its synchronous NAS/FSM dispatch.
	// Acquiring it after the AUSF barrier joins that dispatch before using air.
	func() {
		candidate.Lock.Lock()
		defer candidate.Lock.Unlock()
		require.True(t, candidate.State[incoming.ran.AnType].Is(amf_context.Authentication))
	}()
	incoming.authenticate(bytes.Repeat([]byte{0x99}, 16))
	assertStored()
	assert.Nil(t, incoming.ranUe.GetAmfUe())
	assert.Nil(t, candidate.GetRanUe(incoming.ran.AnType))
	assert.Zero(t, candidate.GetTmsi(), "failed candidate retained its allocated TMSI")
	assert.Nil(t, candidate.T3560)
	assert.Nil(t, self.RanUeFindByAmfUeNgapID(incoming.ranUe.AmfUeNgapId))
}

// A decode failure releases the notification's candidate while retaining the
// incoming RanUe for its owner to release, matching the HandleNAS cleanup tests.
func TestN1MessageNotifyDecodeFailureCleansCandidate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		self := amf_context.GetSelf()
		NewAmfContext(self)
		stored := bindingVictim(t, true)
		defer stored.Remove()
		incoming := newNotifyLifecycleConnection(t, stored)
		guti, tmsi := stored.GetGuti(), stored.GetTmsi()
		oldRanUe := stored.GetRanUe(incoming.ran.AnType)

		p := &processor.Processor{}
		require.Nil(t, p.N1MessageNotifyProcedure(notifyLifecycleRequest(incoming, victimSupi, []byte{0x7e})))
		synctest.Wait()

		pooled, found := self.AmfUeFindBySupi(victimSupi)
		assert.True(t, found)
		assert.True(t, pooled == stored, "NAS decode failure replaced the stored SUPI entry")
		assert.Equal(t, guti, stored.GetGuti())
		assert.Equal(t, tmsi, stored.GetTmsi())
		assert.True(t, stored.State[incoming.ran.AnType].Is(amf_context.Registered))
		assert.Same(t, oldRanUe, stored.GetRanUe(incoming.ran.AnType))
		assert.Same(t, stored, oldRanUe.GetAmfUe())
		assert.True(t, incoming.ranUe.GetAmfUe() == nil, "decode failure left the candidate attached")
		assert.Same(t, incoming.ranUe, self.RanUeFindByAmfUeNgapID(incoming.ranUe.AmfUeNgapId))
		assert.Same(t, incoming.ranUe, incoming.ran.RanUeFindByRanUeNgapID(incoming.ranUe.RanUeNgapId))
	})
}
