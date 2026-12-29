package consumer

import (
	"net/http"
	"net/http/httptest"
	"testing"

	amf_context "github.com/free5gc/amf/internal/context"
	Npcf_UEPolicy "github.com/free5gc/openapi/pcf/UEPolCtrl"
)

func TestUEPolicyControlDeleteSendsPolAssoIdAndClearsAssociation(t *testing.T) {
	// Do not run in parallel: AMFContext is shared by the package.
	self := amf_context.GetSelf()
	oldOAuth2Required := self.OAuth2Required.Load()
	t.Cleanup(func() {
		self.OAuth2Required.Store(oldOAuth2Required)
	})
	self.OAuth2Required.Store(false)

	const polAssoId = "ue-policy-test"
	received := make(chan string, 1)
	deletePath := "/npcf-ue-policy-control/v1/policies/" + polAssoId
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != deletePath {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected request", http.StatusNotFound)
			return
		}
		select {
		case received <- r.URL.Path:
		default:
			t.Error("received more than one delete request")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	configuration := Npcf_UEPolicy.NewConfiguration()
	configuration.SetBasePath(server.URL)
	configuration.SetHTTPClient(server.Client())

	service := &npcfService{
		UEPolicyClients: map[string]*Npcf_UEPolicy.APIClient{
			server.URL: Npcf_UEPolicy.NewAPIClient(configuration),
		},
	}
	ue := &amf_context.AmfUe{
		Supi:                  "imsi-208930000000001",
		PcfUri:                server.URL,
		UePolicyAssociationId: polAssoId,
		UePolicy:              []byte{0x01, 0x02},
	}

	problemDetails, err := service.UEPolicyControlDelete(ue)
	if err != nil {
		t.Fatalf("UEPolicyControlDelete: %v", err)
	}
	if problemDetails != nil {
		t.Fatalf("UEPolicyControlDelete returned ProblemDetails: %+v", problemDetails)
	}

	select {
	case path := <-received:
		if path != deletePath {
			t.Errorf("deleted path = %q, want %q", path, deletePath)
		}
	default:
		t.Fatal("PCF did not receive a delete request")
	}

	if ue.UePolicyAssociationId != "" {
		t.Errorf("UePolicyAssociationId = %q, want cleared", ue.UePolicyAssociationId)
	}
	if ue.UePolicy != nil {
		t.Errorf("UePolicy = %v, want cleared", ue.UePolicy)
	}
}

func TestUEPolicyControlDeleteNoPcfUri(t *testing.T) {
	service := &npcfService{
		UEPolicyClients: map[string]*Npcf_UEPolicy.APIClient{},
	}
	ue := &amf_context.AmfUe{UePolicyAssociationId: "ue-policy-test"}

	_, err := service.UEPolicyControlDelete(ue)
	if err == nil {
		t.Fatal("UEPolicyControlDelete: want error for missing PcfUri, got nil")
	}
}
