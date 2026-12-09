package callback

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestFailureSnapshotKeepsReplacement(t *testing.T) {
	entered, respond, done := make(
		chan models.Amf_Comm_N1N2MsgTxfrFailureNotification,
		1,
	), make(
		chan struct{},
	), make(
		chan struct{},
	)
	server := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body models.Amf_Comm_N1N2MsgTxfrFailureNotification
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		entered <- body
		<-respond
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{}))
	defer server.Close()
	ue := &amf_context.AmfUe{SdmSubscriptionId: "keep-shared"}
	old := &amf_context.N1N2Message{
		Request: models.N1N2MessageTransferRequestBody{
			JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{N1n2FailureTxfNotifURI: server.URL + "/failure"},
		},
		Status:      models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
		ResourceUri: "old-resource",
	}
	replacement := &amf_context.N1N2Message{ResourceUri: "new-resource"}
	ue.SetPendingN1N2Message(old)
	other := amf_context.NewSmContext(2)
	other.SetAccessType(models.AccessType_NON_3_GPP_ACCESS)
	ue.StoreSmContext(2, other)
	go func() {
		SendN1N2TransferFailureNotificationFor(ue, old, models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING)
		close(done)
	}()
	select {
	case body := <-entered:
		assert.Equal(t, "old-resource", body.N1n2MsgDataUri)
	case <-time.After(5 * time.Second):
		close(respond)
		t.Fatal("failure request did not reach barrier")
	}
	ue.SetPendingN1N2Message(replacement)
	close(respond)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("failure request did not return")
	}
	assert.Same(t, replacement, ue.PendingN1N2Message())
	sm, ok := ue.SmContextFindByPDUSessionID(2)
	require.True(t, ok)
	assert.Same(t, other, sm)
	assert.Equal(t, "keep-shared", ue.SdmSubscriptionId)
}

func TestPreparedFailureSnapshotSurvivesReplacement(t *testing.T) {
	received := make(chan models.Amf_Comm_N1N2MsgTxfrFailureNotification, 1)
	server := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body models.Amf_Comm_N1N2MsgTxfrFailureNotification
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		received <- body
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{}))
	defer server.Close()
	ue := &amf_context.AmfUe{}
	old := &amf_context.N1N2Message{
		Request: models.N1N2MessageTransferRequestBody{
			JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{N1n2FailureTxfNotifURI: server.URL + "/old-failure"},
		},
		Status:      models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
		ResourceUri: "old-resource",
	}
	replacement := &amf_context.N1N2Message{ResourceUri: "replacement"}
	ue.SetPendingN1N2Message(old)
	send := PrepareN1N2TransferFailureNotificationFor(ue, old, models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING)
	require.NotNil(t, send)
	ue.SetPendingN1N2Message(replacement) // force replacement BEFORE worker execution
	done := make(chan struct{})
	go func() { send(); close(done) }()
	select {
	case body := <-received:
		assert.Equal(t, "old-resource", body.N1n2MsgDataUri)
	case <-time.After(4 * time.Second):
		t.Fatal("preemption lost owed failure notification")
	}
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("failure worker blocked")
	}
	assert.Same(t, replacement, ue.PendingN1N2Message())
	assert.Nil(
		t,
		PrepareN1N2TransferFailureNotificationFor(ue, old, models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING),
	)
}
