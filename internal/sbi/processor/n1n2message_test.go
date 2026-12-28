package processor

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
)

const testN1N2Supi = "imsi-208930000001155"

// newN1N2TestUe builds a CM-Connected AmfUe holding PDU Session 1 whose 3GPP RanUe has already completed
// the initial context setup, so that a PDU_RES_SETUP_REQ takes the PDU Session Resource Setup Request path.
func newN1N2TestUe(t *testing.T) (*context.AmfUe, *context.RanUe) {
	t.Helper()

	amfSelf := context.GetSelf()
	amfSelf.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"},
		AmfId:  "cafe00",
	}}

	ran := &context.AmfRan{
		AnType: models.AccessType_3_GPP_ACCESS,
		Log:    logger.NgapLog,
	}
	ranUe := &context.RanUe{
		Ran:                 ran,
		RanUeNgapId:         1,
		AmfUeNgapId:         1,
		InitialContextSetup: true,
		Log:                 logger.NgapLog,
	}

	ue := amfSelf.NewAmfUe(testN1N2Supi)
	t.Cleanup(func() { amfSelf.UePool.Delete(testN1N2Supi) })
	ue.AccessAndMobilitySubscriptionData = &models.Udm_SDM_AccessAndMobilitySubscriptionData{
		SubscribedUeAmbr: &models.AmbrRm{Uplink: "1 Gbps", Downlink: "1 Gbps"},
	}
	smContext := context.NewSmContext(1)
	smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
	ue.StoreSmContext(1, smContext)
	ue.RanUe[models.AccessType_3_GPP_ACCESS] = ranUe

	return ue, ranUe
}

func newPduResSetupReq() models.N1N2MessageTransferRequestBody {
	return models.N1N2MessageTransferRequestBody{
		JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
			PduSessionId: 1,
			N2InfoContainer: &models.Amf_Comm_N2InfoContainer{
				N2InformationClass: models.Amf_Comm_N2InformationClass_SM,
				SmInfo: &models.Amf_Comm_N2SmInformation{
					PduSessionId: 1,
					SNssai:       &models.Snssai{Sst: 1, Sd: "010203"},
					N2InfoContent: &models.Amf_Comm_N2InfoContent{
						NgapIeType: models.Amf_Comm_NgapIeType_PDU_RES_SETUP_REQ,
					},
				},
			},
		},
		BinaryDataN2Information: &multipart.RelatedContent{Content: []byte{0x00}},
	}
}

// A RanUe detached from the AmfUe (e.g. by ClearHoldingRanUe) may still be referenced by AmfUe.RanUe until
// it is released. N1N2MessageTransfer must reject the request instead of building NGAP message with it.
func TestN1N2MessageTransferProcedureRejectsDetachedRanUe(t *testing.T) {
	ue, ranUe := newN1N2TestUe(t)
	ranUe.DetachAmfUe()

	p := &Processor{}
	rsp, _, problemDetails, transferErr := p.N1N2MessageTransferProcedure(ue.Supi, "", newPduResSetupReq())

	require.Nil(t, rsp)
	require.Nil(t, problemDetails)
	require.NotNil(t, transferErr)
	require.Equal(t, int32(http.StatusConflict), transferErr.Error.Status)
	require.Equal(t, "TEMPORARY_REJECT_REGISTRATION_ONGOING", transferErr.Error.Cause)
}

func TestN1N2MessageTransferProcedureAttachedRanUe(t *testing.T) {
	ue, ranUe := newN1N2TestUe(t)
	ranUe.SetAmfUe(ue)

	p := &Processor{}
	rsp, _, problemDetails, transferErr := p.N1N2MessageTransferProcedure(ue.Supi, "", newPduResSetupReq())

	require.Nil(t, problemDetails)
	require.Nil(t, transferErr)
	require.NotNil(t, rsp)
	require.Equal(t, models.Amf_Comm_N1N2MessageTransferCause_N1_N2_TRANSFER_INITIATED, rsp.Cause)
}

func newSubscriptionTestUe(t *testing.T) *context.AmfUe {
	t.Helper()

	amfSelf := context.GetSelf()
	previousGuamiList := amfSelf.ServedGuamiList
	amfSelf.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"},
		AmfId:  "cafe00",
	}}
	ue := amfSelf.NewAmfUe("imsi-208930000001343")
	t.Cleanup(func() {
		ue.Remove()
		amfSelf.ServedGuamiList = previousGuamiList
	})
	return ue
}

func subscribeN1Message(t *testing.T, p *Processor, ue *context.AmfUe, callbackUri string) string {
	t.Helper()

	created, problemDetails := p.N1N2MessageSubscribeProcedure(ue.Supi,
		models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
			N1MessageClass:      models.Amf_Comm_N1MessageClass_UPDP,
			N1NotifyCallbackUri: callbackUri,
		})
	require.Nil(t, problemDetails)
	require.NotNil(t, created)
	return created.N1n2NotifySubscriptionId
}

// subscriptionCallbackUris returns the callback URIs of the subscriptions stored in the UE context.
func subscriptionCallbackUris(ue *context.AmfUe) []string {
	uris := []string{}
	ue.N1N2MessageSubscription.Range(func(_, value any) bool {
		uris = append(uris, value.(models.Amf_Comm_UeN1N2InfoSubscriptionCreateData).N1NotifyCallbackUri)
		return true
	})
	return uris
}

func TestN1N2MessageUnSubscribeProcedure(t *testing.T) {
	const firstUri, secondUri = "http://pcf.example/first", "http://pcf.example/second"

	ue := newSubscriptionTestUe(t)
	p := &Processor{}
	firstID := subscribeN1Message(t, p, ue, firstUri)
	subscribeN1Message(t, p, ue, secondUri)

	require.Nil(t, p.N1N2MessageUnSubscribeProcedure(ue.Supi, firstID))
	require.Equal(t, []string{secondUri}, subscriptionCallbackUris(ue))

	for _, tc := range []struct {
		name           string
		subscriptionID string
	}{
		{"already removed", firstID},
		{"unknown", "999"},
		{"not a number", "abc"},
		{"out of range", "99999999999999999999"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			problemDetails := p.N1N2MessageUnSubscribeProcedure(ue.Supi, tc.subscriptionID)

			require.NotNil(t, problemDetails)
			require.Equal(t, int32(http.StatusNotFound), problemDetails.Status)
			require.Equal(t, "SUBSCRIPTION_NOT_FOUND", problemDetails.Cause)
			require.Equal(t, []string{secondUri}, subscriptionCallbackUris(ue))
		})
	}
}

func TestN1N2MessageUnSubscribeProcedureUeNotFound(t *testing.T) {
	problemDetails := (&Processor{}).N1N2MessageUnSubscribeProcedure("imsi-208930000009999", "1")

	require.NotNil(t, problemDetails)
	require.Equal(t, int32(http.StatusNotFound), problemDetails.Status)
	require.Equal(t, "CONTEXT_NOT_FOUND", problemDetails.Cause)
}

// The UE policy container is only forwarded to the callback URI while the subscription exists.
func TestHandleN1N2MessageUnSubscribeRequest(t *testing.T) {
	var notifications atomic.Int32
	callbackServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		notifications.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	// The notification client uses HTTP/2 without TLS.
	callbackServer.Config.Protocols = new(http.Protocols)
	callbackServer.Config.Protocols.SetUnencryptedHTTP2(true)
	callbackServer.Start()
	defer callbackServer.Close()

	ue := newSubscriptionTestUe(t)
	p := &Processor{}
	subscriptionID := subscribeN1Message(t, p, ue, callbackServer.URL)

	router := gin.New()
	router.DELETE("/ue-contexts/:ueContextId/n1-n2-messages/subscriptions/:subscriptionId",
		p.HandleN1N2MessageUnSubscribeRequest)
	unsubscribe := func() *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodDelete,
			"/ue-contexts/"+ue.Supi+"/n1-n2-messages/subscriptions/"+subscriptionID, nil))
		return recorder
	}
	sendUePolicyContainer := func() {
		require.NoError(t, gmm.HandleULNASTransport(ue, models.AccessType_3_GPP_ACCESS, &nas_message.ULNASTransport{
			PayloadCntrType: &ie.PayloadCntrType{Value: ie.PayloadCntrType_UEPolicy},
			PayloadCntr:     &ie.PayloadCntr{Contents: []byte{0x01, 0x02}},
		}))
	}

	sendUePolicyContainer()
	require.Equal(t, int32(1), notifications.Load())

	require.Equal(t, http.StatusNoContent, unsubscribe().Code)
	sendUePolicyContainer()
	require.Equal(t, int32(1), notifications.Load())

	recorder := unsubscribe()
	require.Equal(t, http.StatusNotFound, recorder.Code)
	require.Contains(t, recorder.Body.String(), "SUBSCRIPTION_NOT_FOUND")
}
