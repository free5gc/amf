package consumer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
	Npcf_AMPolicy "github.com/free5gc/openapi/pcf/AMPolCtrl"
)

func TestAMPolicyControlCreateSendsSubscribedRFSP(t *testing.T) {
	// Do not run in parallel: AMFContext is shared by the package.
	self := amf_context.GetSelf()
	oldOAuth2Required := self.OAuth2Required.Load()
	oldServedGuamiList := self.ServedGuamiList
	t.Cleanup(func() {
		self.OAuth2Required.Store(oldOAuth2Required)
		self.ServedGuamiList = oldServedGuamiList
	})

	self.OAuth2Required.Store(false)
	self.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"},
		AmfId:  "cafe00",
	}}

	// A pointer distinguishes a missing/null rfsp from an explicit zero.
	type receivedBody struct {
		Supi string `json:"supi"`
		Rfsp *int32 `json:"rfsp"`
	}
	received := make(chan receivedBody, 1)
	const policyPath = "/npcf-am-policy-control/v1/policies"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != policyPath {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected request", http.StatusNotFound)
			return
		}

		var body receivedBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode PCF request: %v", err)
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		select {
		case received <- body:
		default:
			t.Error("received more than one policy creation request")
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", "http://"+r.Host+policyPath+"/rfsp-test")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(`{"suppFeat":"0"}`)); err != nil {
			t.Errorf("write PCF response: %v", err)
		}
	}))
	defer server.Close()

	configuration := Npcf_AMPolicy.NewConfiguration()
	configuration.SetBasePath(server.URL)
	configuration.SetHTTPClient(server.Client())

	service := &npcfService{
		AMPolicyClients: map[string]*Npcf_AMPolicy.APIClient{
			server.URL: Npcf_AMPolicy.NewAPIClient(configuration),
		},
	}
	ue := &amf_context.AmfUe{
		Supi:   "imsi-208930000000001",
		PcfUri: server.URL,
		PlmnId: models.PlmnId{Mcc: "208", Mnc: "93"},
		AccessAndMobilitySubscriptionData: &models.Udm_SDM_AccessAndMobilitySubscriptionData{
			RfspIndex: 42,
		},
	}

	problemDetails, err := service.AMPolicyControlCreate(ue, models.AccessType_3_GPP_ACCESS)
	if err != nil {
		t.Fatalf("AMPolicyControlCreate: %v", err)
	}
	if problemDetails != nil {
		t.Fatalf("AMPolicyControlCreate returned ProblemDetails: %+v", problemDetails)
	}

	select {
	case body := <-received:
		if body.Supi != ue.Supi {
			t.Errorf("sent supi = %q, want %q", body.Supi, ue.Supi)
		}
		if body.Rfsp == nil {
			t.Fatal("PCF request is missing rfsp; want 42")
		}
		if *body.Rfsp != 42 {
			t.Errorf("sent rfsp = %d, want 42", *body.Rfsp)
		}
	default:
		t.Fatal("PCF did not receive a policy creation request")
	}

	if ue.PolicyAssociationId != "rfsp-test" {
		t.Errorf("PolicyAssociationId = %q, want rfsp-test", ue.PolicyAssociationId)
	}
}
