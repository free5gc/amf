package consumer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	Nausf_UEAuthentication "github.com/free5gc/openapi/ausf/UEAU"
	"github.com/free5gc/openapi/models"
)

func TestAuthenticateServingNetworkName(t *testing.T) {
	self := amf_context.GetSelf()
	savedGUAMIs := self.ServedGuamiList
	savedOAuth := self.OAuth2Required.Swap(false)
	t.Cleanup(func() {
		self.ServedGuamiList = savedGUAMIs
		self.OAuth2Required.Store(savedOAuth)
	})

	first := models.Guami{PlmnId: &models.PlmnIdNid{Mcc: "001", Mnc: "01"}}
	second := models.Guami{PlmnId: &models.PlmnIdNid{Mcc: "310", Mnc: "260"}}
	const secondSNN = "5G:mnc260.mcc310.3gppnetwork.org"

	for _, tc := range []struct {
		name   string
		guamis []models.Guami
		plmn   *models.PlmnId
		want   string
	}{
		{
			name:   "single PLMN with two-digit MNC",
			guamis: []models.Guami{first},
			plmn:   &models.PlmnId{Mcc: "001", Mnc: "01"},
			want:   "5G:mnc001.mcc001.3gppnetwork.org",
		},
		{
			name:   "UE served by second PLMN",
			guamis: []models.Guami{first, second},
			plmn:   &models.PlmnId{Mcc: "310", Mnc: "260"},
			want:   secondSNN,
		},
		{
			name:   "same UE with reversed GUAMI order",
			guamis: []models.Guami{second, first},
			plmn:   &models.PlmnId{Mcc: "310", Mnc: "260"},
			want:   secondSNN,
		},
		{
			name:   "missing serving PLMN",
			guamis: []models.Guami{first, second},
		},
		{
			name:   "missing MCC",
			guamis: []models.Guami{first, second},
			plmn:   &models.PlmnId{Mnc: "260"},
		},
		{
			name:   "missing MNC",
			guamis: []models.Guami{first, second},
			plmn:   &models.PlmnId{Mcc: "310"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			self.ServedGuamiList = tc.guamis
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var info models.Ausf_UEAU_AuthenticationInfo
				if err := json.NewDecoder(r.Body).Decode(&info); err != nil {
					t.Errorf("decode authentication request: %v", err)
				}
				if tc.want == "" || info.ServingNetworkName != tc.want {
					t.Errorf("unexpected AUSF request: got SNN %q, want %q", info.ServingNetworkName, tc.want)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				if err := json.NewEncoder(w).Encode(struct{}{}); err != nil {
					t.Errorf("encode authentication response: %v", err)
				}
			}))
			defer server.Close()

			cfg := Nausf_UEAuthentication.NewConfiguration()
			cfg.SetBasePath(server.URL)
			cfg.SetHTTPClient(server.Client())
			service := &nausfService{
				UEAuthenticationClients: map[string]*Nausf_UEAuthentication.APIClient{
					server.URL: Nausf_UEAuthentication.NewAPIClient(cfg),
				},
			}
			ue := &amf_context.AmfUe{AusfUri: server.URL, Tai: models.Tai{PlmnId: tc.plmn}}
			res, pd, err := service.SendUEAuthenticationAuthenticateRequest(ue, nil)
			if tc.want == "" {
				require.ErrorContains(t, err, "missing serving PLMN")
				return
			}
			require.NoError(t, err)
			require.Nil(t, pd)
			require.NotNil(t, res)
		})
	}
}
