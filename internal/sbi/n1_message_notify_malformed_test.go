package sbi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/sbi/processor"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
)

type n1NotifyMalformedTestAmf struct {
	ServerAmf
}

func (n1NotifyMalformedTestAmf) Processor() *processor.Processor {
	return &processor.Processor{}
}

func malformedN1NotifyRequest(ueContext *models.Amf_Comm_UeContext) models.N1MessageNotifyRequestBody {
	anN2ApID := int32(1)
	return models.N1MessageNotifyRequestBody{
		JsonData: &models.Amf_Comm_N1MessageNotification{
			RegistrationCtxtContainer: &models.Amf_Comm_RegistrationContextContainer{
				UeContext: ueContext,
				RanNodeId: &models.GlobalRanNodeId{
					PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"},
					GNbId:  &models.GNbId{BitLength: 24, GNBValue: "000102"},
				},
				UserLocation:   &models.UserLocation{},
				AnType:         models.AccessType_3_GPP_ACCESS,
				InitialAmfName: "AMF",
				AnN2ApId:       &anN2ApID,
			},
		},
	}
}

// A registration context with a nil SeafData.NgKsi or a nil
// SessionContextList[].SNssai is malformed and must be rejected with 400 before
// an AmfUe is created or the context is copied.
func TestHTTPN1MessageNotifyRejectsMalformedUeContext(t *testing.T) {
	gin.SetMode(gin.TestMode)

	amfSelf := context.GetSelf()
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	router := newRouter(&Server{ServerAmf: n1NotifyMalformedTestAmf{}})

	previousGuami := amfSelf.ServedGuamiList
	amfSelf.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"},
		AmfId:  "cafe00",
	}}
	t.Cleanup(func() { amfSelf.ServedGuamiList = previousGuami })

	testCases := []struct {
		name      string
		supi      string
		ueContext *models.Amf_Comm_UeContext
	}{
		{
			name: "seafData without ngKsi",
			supi: "imsi-208930000009111",
			ueContext: &models.Amf_Comm_UeContext{
				Supi:     "imsi-208930000009111",
				SeafData: &models.Amf_Comm_SeafData{},
			},
		},
		{
			name: "sessionContextList entry without sNssai",
			supi: "imsi-208930000009112",
			ueContext: &models.Amf_Comm_UeContext{
				Supi: "imsi-208930000009112",
				SessionContextList: []models.Amf_Comm_PduSessionContext{
					{PduSessionId: 1, SmContextRef: "x"},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// The reported requests carried a live RAN/RanUe, so the malformed
			// context would otherwise reach the notification goroutine.
			ran := &context.AmfRan{
				RanPresent: context.RanPresentGNbId,
				RanId: &models.GlobalRanNodeId{
					PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"},
					GNbId:  &models.GNbId{BitLength: 24, GNBValue: "000102"},
				},
				AnType: models.AccessType_3_GPP_ACCESS,
				Log:    logger.NgapLog,
			}
			ran.RanUeList.Store(int64(1), &context.RanUe{
				Ran: ran, RanUeNgapId: 1, AmfUeNgapId: 1, Log: logger.NgapLog,
			})
			ranKey := "malformed-n1-notify-" + tc.supi
			amfSelf.AmfRanPool.Store(ranKey, ran)
			t.Cleanup(func() {
				amfSelf.AmfRanPool.Delete(ranKey)
				amfSelf.UePool.Delete(tc.supi)
			})

			contentType, body, err := openapi.Serialize(malformedN1NotifyRequest(tc.ueContext), "multipart/related")
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
				factory.AmfCallbackResUriPrefix+"/n1-message-notify", bytes.NewReader(body))
			req.Header.Set("Content-Type", contentType)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)

			require.Equal(t, http.StatusBadRequest, recorder.Code)
			var problem models.ProblemDetails
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &problem))
			require.Equal(t, "MANDATORY_IE_MISSING", problem.Cause)

			_, found := amfSelf.AmfUeFindBySupi(tc.supi)
			require.False(t, found, "malformed notification created an AmfUe")
		})
	}
}
