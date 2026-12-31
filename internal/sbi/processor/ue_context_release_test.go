package processor

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/openapi/models"
)

type regStatusTestAmf struct{ ProcessorAmf }

func (regStatusTestAmf) Consumer() *consumer.Consumer { return consumer.GetConsumer() }

func TestRegistrationStatusUpdateReportsReleaseFailure(t *testing.T) {
	const supi = "imsi-208930000001345"
	type answer struct {
		status int
		body   string
	}
	released := answer{status: http.StatusNoContent}
	failed := answer{http.StatusInternalServerError, `{"status":500,"cause":"SYSTEM_FAILURE"}`}
	notFound := answer{http.StatusNotFound, `{"status":404,"cause":"CONTEXT_NOT_FOUND"}`}
	// free5GC's SMF wraps an SmContextUpdateError without cause.
	notFoundFree5gc := answer{http.StatusNotFound, `{"jsonData":{"error":{"status":404}}}`}
	otherNotFound := answer{http.StatusNotFound, `{"status":404,"cause":"RESOURCE_URI_STRUCTURE_NOT_FOUND"}`}
	const complete, incomplete = `{"regStatusTransferComplete":true}`, `{"regStatusTransferComplete":false}`

	for _, tc := range []struct {
		name     string
		answers  map[string]answer // by SM context ref; sessions 1 and 2 have refs "1" and "2"
		list     []int32
		want     string
		requests []string
	}{
		{"released", map[string]answer{"1": released}, []int32{1}, complete, []string{"1"}},
		{"SMF fails", map[string]answer{"1": failed}, []int32{1}, incomplete, []string{"1"}},
		{"SMF has no context", map[string]answer{"1": notFound}, []int32{1}, complete, []string{"1"}},
		{"free5GC SMF has no context", map[string]answer{"1": notFoundFree5gc}, []int32{1}, complete, []string{"1"}},
		{"404 for another cause", map[string]answer{"1": otherNotFound}, []int32{1}, incomplete, []string{"1"}},
		{"unknown session", nil, []int32{9}, complete, nil},
		{
			"failure before success",
			map[string]answer{"1": failed, "2": released},
			[]int32{1, 2},
			incomplete,
			[]string{"1", "2"},
		},
		{
			"success before failure",
			map[string]answer{"1": released, "2": failed},
			[]int32{1, 2},
			incomplete,
			[]string{"1", "2"},
		},
		{"unknown session and failure", map[string]answer{"1": failed}, []int32{9, 1}, incomplete, []string{"1"}},
		{"empty list", nil, nil, complete, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var requests []string
			mux := http.NewServeMux()
			mux.HandleFunc("POST /nsmf-pdusession/v1/sm-contexts/{ref}/release", func(w http.ResponseWriter, r *http.Request) {
				ref := r.PathValue("ref")
				mu.Lock()
				requests = append(requests, ref)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.answers[ref].status)
				if body := tc.answers[ref].body; body != "" {
					if _, err := w.Write([]byte(body)); err != nil {
						t.Error(err)
					}
				}
			})
			smf := httptest.NewUnstartedServer(mux)
			smf.Config.Protocols = new(http.Protocols)
			smf.Config.Protocols.SetUnencryptedHTTP2(true) // the SBI client speaks HTTP/2 with prior knowledge
			smf.Start()
			t.Cleanup(smf.Close)

			_, err := consumer.NewConsumer(nil)
			require.NoError(t, err)
			amfSelf := context.GetSelf()
			amfSelf.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
			ue := amfSelf.NewAmfUe(supi)
			t.Cleanup(ue.Remove)
			ue.SetGutiAndTmsi("20893cafe0000001345", 0x1345)
			ue.UeCmRegistered[models.AccessType_3_GPP_ACCESS] = true // keeps the UE context
			for psi, ref := range map[int32]string{1: "1", 2: "2"} {
				smContext := context.NewSmContext(psi)
				smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
				smContext.SetSmfUri(smf.URL)
				smContext.SetSmContextRef(ref)
				ue.StoreSmContext(psi, smContext)
			}

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Params = gin.Params{{Key: "ueContextId", Value: "5g-guti-" + ue.GetGuti()}}
			p := &Processor{ProcessorAmf: regStatusTestAmf{}}
			p.HandleRegistrationStatusUpdateRequest(c, models.Amf_Comm_UeRegStatusUpdateReqData{
				TransferStatus:       models.Amf_Comm_UeContextTransferStatus_TRANSFERRED,
				ToReleaseSessionList: tc.list,
			})

			require.Equal(t, http.StatusOK, w.Code)
			require.JSONEq(t, tc.want, w.Body.String())
			require.Equal(t, tc.requests, requests)
		})
	}
}
