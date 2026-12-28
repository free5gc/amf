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

func TestUEAuthenticationRequestIdentity(t *testing.T) {
	self := amf_context.GetSelf()
	oldGuamis, oldOAuth := self.ServedGuamiList, self.OAuth2Required.Load()
	t.Cleanup(func() {
		self.ServedGuamiList = oldGuamis
		self.OAuth2Required.Store(oldOAuth)
	})
	self.ServedGuamiList = newTestAmfContext().ServedGuamiList
	self.OAuth2Required.Store(false)

	const (
		supi = "imsi-208930000000001"
		suci = "suci-0-208-93-0-0-0-0000000001"
	)
	for _, tc := range []struct {
		name, supi, suci, want string
	}{
		{"transferred SUPI only", supi, "", supi},
		{"SUCI only", "", suci, suci},
		{"prefer SUCI when both are available", supi, suci, suci},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("POST /nausf-auth/v1/ue-authentications", func(w http.ResponseWriter, r *http.Request) {
				var info models.Ausf_UEAU_AuthenticationInfo
				if err := json.NewDecoder(r.Body).Decode(&info); err != nil {
					t.Errorf("decode authentication request: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if info.SupiOrSuci != tc.want {
					t.Errorf("supiOrSuci = %q, want %q", info.SupiOrSuci, tc.want)
				}
				w.Header().Set("Content-Type", "application/3gppHal+json")
				w.WriteHeader(http.StatusCreated)
				if err := json.NewEncoder(w).Encode(models.Ausf_UEAU_UEAuthenticationCtx{}); err != nil {
					t.Errorf("encode AUSF response: %v", err)
				}
			})
			server := httptest.NewUnstartedServer(mux)
			server.Config.Protocols = new(http.Protocols)
			server.Config.Protocols.SetUnencryptedHTTP2(true)
			server.Start()
			defer server.Close()

			ue := &amf_context.AmfUe{AusfUri: server.URL}
			ue.SetSuci(tc.suci)
			ue.CopyDataFromUeContextModel(&models.Amf_Comm_UeContext{Supi: tc.supi})
			service := &nausfService{
				UEAuthenticationClients: make(map[string]*Nausf_UEAuthentication.APIClient),
			}
			response, pd, err := service.SendUEAuthenticationAuthenticateRequest(ue, nil)
			require.NoError(t, err)
			require.Nil(t, pd)
			require.NotNil(t, response)
			require.Equal(t, tc.suci, ue.GetSuci())
		})
	}
}
