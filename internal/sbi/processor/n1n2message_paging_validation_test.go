package processor

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
)

func TestN1N2MalformedRequestPreservesPaging(t *testing.T) {
	tests := []struct {
		name      string
		container *models.Amf_Comm_N2InfoContainer
	}{
		{
			name: "missing N2InfoContainer",
		},
		{
			name: "missing SmInfo",
			container: &models.Amf_Comm_N2InfoContainer{
				N2InformationClass: models.Amf_Comm_N2InformationClass_SM,
			},
		},
		{
			name: "missing N2InfoContent",
			container: &models.Amf_Comm_N2InfoContainer{
				N2InformationClass: models.Amf_Comm_N2InformationClass_SM,
				SmInfo: &models.Amf_Comm_N2SmInformation{
					PduSessionId: 1,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Do not run in parallel: AMF context is shared.
			amfSelf := context.GetSelf()
			previousGuami := amfSelf.ServedGuamiList
			amfSelf.ServedGuamiList = []models.Guami{{
				PlmnId: &models.PlmnIdNid{
					Mcc: "208",
					Mnc: "93",
				},
				AmfId: "cafe00",
			}}
			t.Cleanup(func() {
				amfSelf.ServedGuamiList = previousGuami
			})

			var failureNotifications atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(
				func(w http.ResponseWriter, _ *http.Request) {
					failureNotifications.Add(1)
					w.WriteHeader(http.StatusNoContent)
				},
			))
			t.Cleanup(server.Close)

			ue := amfSelf.NewAmfUe("imsi-208930000001362")
			t.Cleanup(ue.Remove)

			anType := models.AccessType_3_GPP_ACCESS
			ue.State[anType].Set(context.Registered)

			const smfID = "smf-paging-validation-test"
			smContext := context.NewSmContext(1)
			smContext.SetAccessType(anType)
			smContext.SetSmfID(smfID)
			ue.StoreSmContext(1, smContext)

			// An older, lower-priority request is already paging.
			oldMessage := &context.N1N2Message{
				Request: models.N1N2MessageTransferRequestBody{
					JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
						Ppi:                    5,
						N1n2FailureTxfNotifURI: server.URL,
					},
				},
				Status: models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
				ResourceUri: "http://amf.example/namf-comm/v1/" +
					"ue-contexts/imsi-208930000001362/n1-n2-messages/1",
			}
			ue.N1N2Message = oldMessage
			ue.SetOnGoing(anType, &context.OnGoing{
				Procedure: context.OnGoingProcedurePaging,
				Ppi:       5,
			})

			// Keep the timer from expiring naturally during this test.
			ue.StartT3513(
				factory.TimerValue{
					Enable:        true,
					ExpireTime:    time.Hour,
					MaxRetryTimes: 1,
				},
				func(int32) {},
				func() {},
			)
			t.Cleanup(ue.StopT3513)
			oldTimer := ue.T3513
			require.NotNil(t, oldTimer)

			request := models.N1N2MessageTransferRequestBody{
				JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
					PduSessionId:    1,
					NfId:            smfID,
					Ppi:             2, // Higher priority than the old request.
					N2InfoContainer: tc.container,
				},
				// Non-nil N2 bytes are necessary to reach the validation.
				BinaryDataN2Information: &multipart.RelatedContent{
					Content: []byte{0x00},
				},
			}

			p := &Processor{}
			rsp, location, problemDetails, transferErr := p.N1N2MessageTransferProcedure(ue.Supi, "", request)

			require.NotNil(t, problemDetails)
			assert.Equal(t, int32(http.StatusBadRequest), problemDetails.Status)
			assert.Equal(t, "MANDATORY_IE_MISSING", problemDetails.Cause)
			assert.Nil(t, rsp)
			assert.Empty(t, location)
			assert.Nil(t, transferErr)

			// Returning 400 alone is insufficient: the old code does that too.
			assert.Same(t, oldTimer, ue.T3513,
				"malformed request must not stop the old paging timer")
			assert.Same(t, oldMessage, ue.N1N2Message,
				"malformed request must preserve the pending transfer")
			assert.Equal(t,
				models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
				oldMessage.Status,
			)
			assert.Equal(t, context.OnGoingProcedurePaging,
				ue.OnGoing(anType).Procedure)
			assert.Equal(t, int32(5), ue.OnGoing(anType).Ppi)
			assert.Equal(t, int32(0), failureNotifications.Load(),
				"malformed request must not notify failure of the old transfer")
		})
	}
}
