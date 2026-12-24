package gmm

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nasMessage "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

// A location change the PCF has not acknowledged stays pending, so the next
// mobility or periodic registration update reports it again. Only a successful
// AM Policy Control Update clears it.
func TestLocationChangeStaysPendingWhenPcfUpdateFails(t *testing.T) {
	for _, tc := range []struct {
		name        string
		pcfStatus   int // 0: no PCF URI, so the update fails before any request
		wantPending bool
	}{
		{name: "update error", pcfStatus: 0, wantPending: true},
		{name: "problem details", pcfStatus: http.StatusBadRequest, wantPending: true},
		{name: "success", pcfStatus: http.StatusOK, wantPending: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue, received := locationChangeUe(t, tc.pcfStatus)

			require.NoError(t, HandleMobilityAndPeriodicRegistrationUpdating(
				ue, models.AccessType_3_GPP_ACCESS))
			require.Equal(t, tc.wantPending, ue.LocationChanged)

			if tc.pcfStatus != 0 {
				body := <-received
				require.Equal(t, []string{"LOC_CH"}, body.Triggers)
				require.NotNil(t, body.UserLoc)
				require.NotNil(t, body.UserLoc.NrLocation)
				require.Equal(t, "000002", body.UserLoc.NrLocation.Tai.Tac)
			}
		})
	}
}

type locationUpdateBody struct {
	Triggers []string             `json:"triggers"`
	UserLoc  *models.UserLocation `json:"userLoc"`
}

// locationChangeUe returns a registered UE that moved to TAC 000002 while the
// PCF subscribed to LOC_CH. A nonzero pcfStatus serves the AM Policy Control
// Update with that status and hands the received body over the channel.
func locationChangeUe(t *testing.T, pcfStatus int) (*context.AmfUe, chan locationUpdateBody) {
	t.Helper()
	amfSelf := context.GetSelf()
	tai := models.Tai{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, Tac: "000002"}
	savedGuamis, savedTais := amfSelf.ServedGuamiList, amfSelf.SupportTaiLists
	savedPlmnSupport, savedT3550 := amfSelf.PlmnSupportList, amfSelf.T3550Cfg
	savedOAuth2 := amfSelf.OAuth2Required.Load()
	amfSelf.ServedGuamiList = []models.Guami{
		{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"},
	}
	amfSelf.SupportTaiLists = []models.Tai{tai}
	amfSelf.PlmnSupportList = []factory.PlmnSupportItem{{
		PlmnId:     &models.PlmnId{Mcc: "208", Mnc: "93"},
		SNssaiList: []models.Snssai{{Sst: 1, Sd: "010203"}},
	}}
	amfSelf.T3550Cfg = factory.TimerValue{Enable: false}
	amfSelf.OAuth2Required.Store(false)
	t.Cleanup(func() {
		amfSelf.ServedGuamiList, amfSelf.SupportTaiLists = savedGuamis, savedTais
		amfSelf.PlmnSupportList, amfSelf.T3550Cfg = savedPlmnSupport, savedT3550
		amfSelf.OAuth2Required.Store(savedOAuth2)
	})
	if factory.AmfConfig == nil {
		factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	} else if factory.AmfConfig.Configuration == nil {
		factory.AmfConfig.Configuration = &factory.Configuration{}
	}
	_, err := consumer.NewConsumer(nssaiTestApp{})
	require.NoError(t, err)

	received := make(chan locationUpdateBody, 1)
	pcfUri := ""
	if pcfStatus != 0 {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost ||
				r.URL.Path != "/npcf-am-policy-control/v1/policies/test/update" {
				t.Errorf("unexpected PCF request: %s %s", r.Method, r.URL.Path)
			}
			var body locationUpdateBody
			if decodeErr := json.NewDecoder(r.Body).Decode(&body); decodeErr != nil {
				t.Errorf("decode PCF request: %v", decodeErr)
			}
			received <- body
			if pcfStatus == http.StatusOK {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if _, writeErr := w.Write([]byte(`{"triggers":["LOC_CH"]}`)); writeErr != nil {
					t.Errorf("write PCF response: %v", writeErr)
				}
				return
			}
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(pcfStatus)
			if _, writeErr := w.Write([]byte(`{"status":400,"cause":"INVALID_MSG_FORMAT"}`)); writeErr != nil {
				t.Errorf("write PCF response: %v", writeErr)
			}
		}))
		server.Config.Protocols = new(http.Protocols)
		server.Config.Protocols.SetUnencryptedHTTP2(true) // the SBI client uses h2c
		server.Start()
		t.Cleanup(server.Close)
		pcfUri = server.URL
	}

	ue := amfSelf.NewAmfUe("imsi-208930000007487")
	t.Cleanup(ue.Remove)
	conn := new(ngaptesting.SctpConnStub)
	ran := &context.AmfRan{AnType: models.AccessType_3_GPP_ACCESS, Conn: conn, Log: logger.NgapLog}
	ue.AttachRanUe(&context.RanUe{Ran: ran, RanUeNgapId: 1, AmfUeNgapId: 1, Tai: tai, Log: logger.NgapLog})
	ue.Tai = tai
	ue.Location = models.UserLocation{NrLocation: &models.NrLocation{Tai: &tai}}
	ue.Pei = "imei-123456789012345"
	ue.ContextValid = true
	ue.SubscribedNssai = []models.Nssf_NSSel_SubscribedSnssai{
		{SubscribedSnssai: &models.Snssai{Sst: 1, Sd: "010203"}, DefaultIndication: true},
	}
	ue.RegistrationRequest = &nasMessage.RegReq{}
	ue.RegistrationType5GS = ie.RegType_PeriodicRegUpdating
	ue.LocationChanged = true
	ue.RequestTriggerLocationChange = true
	ue.PcfUri = pcfUri
	ue.PolicyAssociationId = "test"
	ue.AmPolicyAssociation = &models.Pcf_AMPolCtrl_PolicyAssociation{}
	return ue, received
}
