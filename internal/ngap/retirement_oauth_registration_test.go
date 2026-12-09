package ngap

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/internal/sbi/processor"
	"github.com/free5gc/amf/pkg/app"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

type retirementRegistrationApp struct {
	app.App
	c *consumer.Consumer
}

func (a *retirementRegistrationApp) Consumer() *consumer.Consumer  { return a.c }
func (*retirementRegistrationApp) Processor() *processor.Processor { return &processor.Processor{} }

// Exercise actual callback, authentication, protected Security Mode Complete and
// Initial Registration. Pool deletion alone is not proof of lawful admission.
func TestSharedOAuthFailureAllowsAuthenticatedInitialRegistration(t *testing.T) {
	previous := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previous })
	aApp := &retirementRegistrationApp{}
	var err error
	aApp.c, err = consumer.NewConsumer(aApp)
	require.NoError(t, err)
	NewAmfContext(context.GetSelf())
	self := context.GetSelf()
	oldNRF, oldID, oldOAuth := self.NrfUri, self.NfId, self.OAuth2Required.Load()
	t.Cleanup(func() { self.NrfUri = oldNRF; self.NfId = oldID; self.OAuth2Required.Store(oldOAuth) })
	peers := newCorePeers(t, victimSupi)
	victim := registeredVictim(t, peers)
	victim.StopT3513()
	sm, exists := victim.SmContextFindByPDUSessionID(5)
	require.True(t, exists)
	require.True(t, victim.CompareAndDeleteSmContext(5, sm))
	victim.SdmSubscriptionId = "failed-subscription"
	victim.NudmSDMUri = peers.URL
	victim.UdmId = uuid.NewString()
	self.NfId = uuid.NewString()
	nrf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
	}))
	nrf.Config.Protocols = new(http.Protocols)
	nrf.Config.Protocols.SetUnencryptedHTTP2(true)
	nrf.Start()
	t.Cleanup(nrf.Close)
	self.NrfUri = nrf.URL
	self.OAuth2Required.Store(true)
	server := &sbi.Server{ServerAmf: aApp}
	problem, err := server.DeregistrationNotificationProcedure(victim, models.Udm_UECM_DeregistrationData{
		AccessType:  models.AccessType_3_GPP_ACCESS,
		DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
	})
	require.NoError(t, err)
	require.NotNil(t, problem)
	require.EqualValues(t, 500, problem.Status)
	_, exists = self.AmfUeFindBySupi(victimSupi)
	require.False(t, exists)
	// NF service is available again; no timer, retry notification or manual old-UE
	// deletion is needed before a fresh subscriber registration can authenticate.
	self.OAuth2Required.Store(false)
	self.NrfUri = peers.URL
	radio := newAir(t, models.AccessType_3_GPP_ACCESS)
	request := unverifiedRegistrationRequest(ie.RegType_InitialReg, bindingSuci)
	request.Ngksi = &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: ie.NASKeyNA}
	request.PDUSessStatus = nil
	radio.initialUEMessage(plainNas(t, request), "", false)
	newer := radio.ranUe.GetAmfUe()
	require.NotNil(t, newer)
	require.NotSame(t, victim, newer)
	t.Cleanup(newer.Remove)
	radio.authenticate(akaResStar)
	// Reuse existing registration fixture subscription data. Authentication and
	// NAS security remain real and are not bypassed by this subscription fixture.
	newer.ContextValid = true
	newer.Pei = victim.Pei
	newer.SubscribedNssai = victim.SubscribedNssai
	awaitAdmission(t, completeAdmission(t, radio, request))
	_, messages := radio.sent()
	require.Len(t, messages, 1)
	require.Equal(t, nas_message.MsgTypeRegAccept, messages[0].MsgType())
	radio.uplink(radio.protected(&nas_message.RegComplete{}, nas_message.SecHdrTypeIntegrityProtectedAndCiphered))
	require.True(t, newer.State[models.AccessType_3_GPP_ACCESS].Is(context.Registered))
	pooled, exists := self.AmfUeFindBySupi(victimSupi)
	require.True(t, exists)
	require.Same(t, newer, pooled)
}
