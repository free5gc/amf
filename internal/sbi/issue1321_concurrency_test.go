package sbi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

// Tests the required gate contract at an existing observable I/O boundary.
// Full NAS admission/handoff ordering still needs the Phase 4 admission API.
func TestIssue1321RetirementSerializesWithRegistration(t *testing.T) {
	f := newIssue1321Fixture(t)
	f.ue.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Registered)
	f.ue.State[models.AccessType_NON_3_GPP_ACCESS].Set(amf_context.Registered)
	f.session(1, models.AccessType_3_GPP_ACCESS)
	gateHeld := make(chan bool, 1)
	f.releaseHook = func() {
		acquired := f.ue.RegistrationMu.TryLock()
		if acquired {
			f.ue.RegistrationMu.Unlock()
		}
		gateHeld <- !acquired
	}
	f.notify(t, models.AccessType_3_GPP_ACCESS, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION)
	select {
	case held := <-gateHeld:
		assert.True(
			t,
			held,
			"Target retirement must exclude concurrent canonical registration while releasing captured sessions",
		)
	case <-time.After(5 * time.Second):
		t.Fatal("no observable SMF release boundary")
	}
}

// Simulates NF->AMF callback while an AMF->NF release waits for that NF's lock.
// G is deliberately held to guard the approved rule: callbacks must not acquire G.
// Callback HTTP has a timeout solely to bound a deadlock failure, never to order work.
func TestIssue1321NFCallbacksDoNotWaitForRegistrationGate(t *testing.T) {
	for _, kind := range []string{"SMStatus", "N1N2"} {
		t.Run(kind, func(t *testing.T) {
			f := newIssue1321Fixture(t)
			old := f.session(1, models.AccessType_3_GPP_ACCESS)
			otherSM := f.session(2, models.AccessType_NON_3_GPP_ACCESS)
			f.session(3, models.AccessType_3_GPP_ACCESS)
			router := gin.New()
			router.POST(
				factory.AmfCallbackResUriPrefix+"/smContextStatus/:supi/:pduSessionId",
				f.server.HTTPSmContextStatusNotify,
			)
			router.POST("/namf-comm/v1/ue-contexts/:ueContextId/n1-n2-messages", f.server.HTTPN1N2MessageTransfer)
			callback := httptest.NewServer(router)
			t.Cleanup(callback.Close)
			var nfSessionMu sync.Mutex
			nfSessionMu.Lock()
			entered := make(chan struct{})
			nfReleaseAcquired := make(chan struct{})
			f.releaseHook = func() { close(entered); nfSessionMu.Lock(); close(nfReleaseAcquired); nfSessionMu.Unlock() }
			f.ue.RegistrationMu.Lock()
			done := make(chan error, 1)
			go func() {
				problem, err := f.server.Consumer().SendReleaseSmContextRequest(f.ue, old, nil, "", nil)
				if problem != nil {
					err = fmt.Errorf("%+v", problem)
				}
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				nfSessionMu.Unlock()
				f.ue.RegistrationMu.Unlock()
				t.Fatal("release did not enter fake NF critical section")
			}
			path := factory.AmfCallbackResUriPrefix + "/smContextStatus/" + f.ue.Supi + "/3"
			body := `{"statusInfo":{"resourceStatus":"RELEASED"}}`
			expected := http.StatusNoContent
			if kind == "N1N2" {
				path = "/namf-comm/v1/ue-contexts/" + f.ue.Supi + "/n1-n2-messages"
				body = `{"pduSessionId":999,"n1MessageContainer":{"n1MessageClass":"SM","n1MessageContent":{"contentId":"n1"}}}`
				expected = http.StatusNotFound
			}
			client := &http.Client{Timeout: 3 * time.Second}
			contentType := "application/json"
			if kind == "N1N2" {
				body = "--issue1321\r\nContent-Type: application/json\r\n\r\n" + body + "\r\n--issue1321\r\n" +
					"Content-Type: application/vnd.3gpp.5gnas" +
					"\r\nContent-ID: n1\r\n\r\n" + string(
					[]byte{0x2e, 1, 0, 0xc3, 0x1c},
				) + "\r\n--issue1321--\r\n"
				contentType = "multipart/related; boundary=issue1321"
			}
			request, requestErr := http.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				callback.URL+path,
				strings.NewReader(body),
			)
			require.NoError(t, requestErr)
			request.Header.Set("Content-Type", contentType)
			response, err := client.Do(request)
			// Unblock both sides before assertions so a regression cannot leak a blocked handler.
			nfSessionMu.Unlock()
			f.ue.RegistrationMu.Unlock()
			require.NoError(t, err, "NF callback must complete while G is held; otherwise NF lock and G form a cycle")
			if response != nil {
				defer func() {
					if closeErr := response.Body.Close(); closeErr != nil {
						t.Error(closeErr)
					}
				}()
				assert.Equal(t, expected, response.StatusCode)
			}
			select {
			case releaseErr := <-done:
				require.NoError(t, releaseErr)
				<-nfReleaseAcquired
			case <-time.After(5 * time.Second):
				t.Fatal("NF release remained blocked after callback")
			}
			actual, exists := f.ue.SmContextFindByPDUSessionID(2)
			assert.True(t, exists)
			assert.Same(t, otherSM, actual)
		})
	}
}

func TestIssue1321ConcurrentAccessNotificationsRetireBoth(t *testing.T) {
	f := newIssue1321Fixture(t)
	// Shared NF IDs are empty to isolate retirement from the independently tested shared fields.
	f.ue.SdmSubscriptionId = ""
	f.ue.PolicyAssociationId = ""
	accesses := []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS}
	for i, access := range accesses {
		f.ue.State[access].Set(amf_context.Registered)
		f.session(int32(i+1), access)
	}
	start := make(chan struct{})
	done := make(chan error, 2)
	for _, access := range accesses {
		go func() {
			<-start
			problem, err := f.server.DeregistrationNotificationProcedure(
				f.ue,
				models.Udm_UECM_DeregistrationData{
					AccessType:  access,
					DeregReason: models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION,
				},
			)
			if problem != nil {
				err = fmt.Errorf("%+v", problem)
			}
			done <- err
		}()
	}
	close(start)
	for range accesses {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent notifications did not finish")
		}
	}
	for _, access := range accesses {
		assert.Equal(t, amf_context.Deregistered, f.ue.State[access].Current())
	}
	_, pooled := amf_context.GetSelf().AmfUeFindBySupi(f.ue.Supi)
	assert.False(t, pooled)
	for _, id := range []int32{1, 2} {
		_, exists := f.ue.SmContextFindByPDUSessionID(id)
		assert.False(t, exists)
	}
	// Start barrier guarantees concurrent invocation, not every internal interleaving.
}
