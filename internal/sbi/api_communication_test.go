package sbi

import (
	"bytes"
	"context"
	"encoding/json"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/amf/internal/sbi/processor"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

// GHSA-xw5p-5pgh-4xq5: the AMF communication handlers returned the raw
// deserialization error string in the ProblemDetails Detail field, exposing
// fully-qualified internal Go struct names to the client. The handlers must
// keep the detailed error in the server log and return a generic
// client-facing message instead.
func TestDeserializeErrorsDoNotLeakInternals(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{}

	// Truncated JSON guarantees the deserialization failure path.
	malformed := []byte(`{"notificationUri":`)

	handlers := []struct {
		name    string
		handler func(*gin.Context)
	}{
		{"HTTPAMFStatusChangeSubscribeModify", s.HTTPAMFStatusChangeSubscribeModify},
		{"HTTPCreateUEContext", s.HTTPCreateUEContext},
		{"HTTPEBIAssignment", s.HTTPEBIAssignment},
		{"HTTPRegistrationStatusUpdate", s.HTTPRegistrationStatusUpdate},
		{"HTTPReleaseUEContext", s.HTTPReleaseUEContext},
		{"HTTPUEContextTransfer", s.HTTPUEContextTransfer},
		{"HTTPN1N2MessageTransfer", s.HTTPN1N2MessageTransfer},
		{"HTTPN1N2MessageSubscribe", s.HTTPN1N2MessageSubscribe},
		{"HTTPAMFStatusChangeSubscribe", s.HTTPAMFStatusChangeSubscribe},
	}

	for _, tc := range handlers {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/",
				bytes.NewReader(malformed))
			c.Request.Header.Set("Content-Type", "application/json")

			tc.handler(c)

			if w.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 for malformed body, got %d", w.Code)
			}
			body := w.Body.String()
			// The client-facing detail must be the generic message, not the
			// raw deserialization error (which embeds internal details).
			if !bytes.Contains([]byte(body),
				[]byte("Failed to deserialize request body")) {
				t.Fatalf("expected generic detail message, got: %s", body)
			}
		})
	}
}

type ueContextCreateTestAmf struct {
	ServerAmf
	processor *processor.Processor
}

func (amf ueContextCreateTestAmf) Processor() *processor.Processor {
	return amf.processor
}

func TestHTTPCreateUEContextFiltersTargetSlices(t *testing.T) {
	supported := models.Snssai{Sst: 1, Sd: "010203"}
	unsupported := models.Snssai{Sst: 99, Sd: "999999"}
	tests := []struct {
		name             string
		requestSlice     *models.Snssai
		transferredSlice *models.Snssai
		localSlice       *models.Snssai
		wrongSessionID   bool
		differentTAI     bool
		unknownRan       bool
		wantAccepted     bool
	}{
		{name: "explicit supported slice", requestSlice: &supported, wantAccepted: true},
		{name: "explicit unsupported slice takes precedence", requestSlice: &unsupported,
			transferredSlice: &supported, localSlice: &supported},
		{name: "derive supported transferred slice", transferredSlice: &supported, wantAccepted: true},
		{name: "derive unsupported transferred slice", transferredSlice: &unsupported},
		{name: "derive supported local slice", localSlice: &supported, wantAccepted: true},
		{name: "derive unsupported local slice", localSlice: &unsupported},
		{name: "no authoritative slice data"},
		{name: "metadata belongs to another PDU session", transferredSlice: &supported, wrongSessionID: true},
		{name: "slice supported only in another TAI", transferredSlice: &supported, differentTAI: true},
		{name: "target RAN not registered", localSlice: &supported, unknownRan: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			const supi = "imsi-208930000001723"
			amfSelf := amf_context.GetSelf()
			previousGuamis := amfSelf.ServedGuamiList
			t.Cleanup(func() { amfSelf.ServedGuamiList = previousGuamis })
			amfSelf.ServedGuamiList = []models.Guami{{
				PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00",
			}}
			t.Cleanup(func() {
				if ue, ok := amfSelf.AmfUeFindBySupi(supi); ok {
					ue.Remove()
				}
			})

			plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
			targetTai := models.Tai{PlmnId: plmn, Tac: "000001"}
			targetNode := models.GlobalRanNodeId{
				PlmnId: plmn, GNbId: &models.GNbId{GNBValue: "172300", BitLength: 24},
			}
			if !tc.unknownRan {
				ranTai := targetTai
				if tc.differentTAI {
					ranTai.Tac = "000002"
				}
				ran := &amf_context.AmfRan{
					RanId: &targetNode, RanPresent: amf_context.RanPresentGNbId,
					AnType: models.AccessType_3_GPP_ACCESS, Log: logger.NgapLog,
					SupportedTAList: []amf_context.SupportedTAI{{
						Tai: ranTai, SNssaiList: []models.Snssai{supported},
					}},
				}
				amfSelf.AmfRanPool.Store(ran, ran)
				t.Cleanup(func() { amfSelf.AmfRanPool.Delete(ran) })
			}
			var localUe *amf_context.AmfUe
			if tc.localSlice != nil {
				localUe = amfSelf.NewAmfUe(supi)
				t.Cleanup(localUe.Remove)
				smContext := amf_context.NewSmContext(1)
				smContext.SetSnssai(*tc.localSlice)
				smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
				localUe.StoreSmContext(1, smContext)
			}

			ueContext := &models.Amf_Comm_UeContext{Supi: supi}
			if tc.transferredSlice != nil {
				sessionID := int32(1)
				if tc.wrongSessionID {
					sessionID = 2
				}
				ueContext.SessionContextList = []models.Amf_Comm_PduSessionContext{{
					PduSessionId: sessionID, SNssai: tc.transferredSlice,
				}}
			}
			data := models.Amf_Comm_UeContextCreateData{
				UeContext: ueContext,
				TargetId: &models.Amf_Comm_NgRanTargetId{
					RanNodeId: &targetNode, Tai: &targetTai,
				},
				PduSessionList: []models.Amf_Comm_N2SmInformation{{
					PduSessionId: 1, SNssai: tc.requestSlice,
					N2InfoContent: &models.Amf_Comm_N2InfoContent{
						NgapData: &models.RefToBinaryData{ContentId: "n2-session-1"},
					},
				}},
				SourceToTargetData: &models.Amf_Comm_N2InfoContent{
					NgapData: &models.RefToBinaryData{ContentId: "source-to-target"},
				},
				N2NotifyUri: "http://source-amf.example/notify",
			}
			if tc.unknownRan {
				data.PduSessionList = append(data.PduSessionList, models.Amf_Comm_N2SmInformation{
					PduSessionId: 2, SNssai: &unsupported,
				})
			}
			body, err := json.Marshal(data)
			require.NoError(t, err)
			server := &Server{ServerAmf: ueContextCreateTestAmf{processor: &processor.Processor{}}}
			router := gin.New()
			router.PUT(factory.AmfCommResUriPrefix+"/ue-contexts/:ueContextId", server.HTTPCreateUEContext)
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPut,
				factory.AmfCommResUriPrefix+"/ue-contexts/"+supi, bytes.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()

			router.ServeHTTP(response, request)

			t.Logf("PUT %s request=%s; HTTP %d response=%s",
				request.URL.Path, body, response.Code, response.Body.String())
			if tc.unknownRan {
				require.Equal(t, http.StatusForbidden, response.Code)
				var failure models.CreateUEContextResponse403
				require.NoError(t, json.Unmarshal(response.Body.Bytes(), &failure))
				require.NotNil(t, failure.JsonData)
				require.NotNil(t, failure.JsonData.Error)
				require.Equal(t, "HANDOVER_FAILURE", failure.JsonData.Error.Cause)
				found, ok := amfSelf.AmfUeFindBySupi(supi)
				require.True(t, ok)
				require.Same(t, localUe, found, "invalid target must not replace an existing UE")
				return
			}
			require.Equal(t, http.StatusCreated, response.Code)
			mediaType, params, err := mime.ParseMediaType(response.Header().Get("Content-Type"))
			require.NoError(t, err)
			require.Equal(t, "multipart/related", mediaType)
			part, err := multipart.NewReader(bytes.NewReader(response.Body.Bytes()), params["boundary"]).NextPart()
			require.NoError(t, err)
			defer part.Close()
			var created models.Amf_Comm_UeContextCreatedData
			require.NoError(t, json.NewDecoder(part).Decode(&created))
			if tc.wantAccepted {
				require.Len(t, created.PduSessionList, 1)
				require.Equal(t, int32(1), created.PduSessionList[0].PduSessionId)
				require.Equal(t, &supported, created.PduSessionList[0].SNssai)
			} else {
				require.Empty(t, created.PduSessionList, "unverified or unsupported slices must not pass the filter")
			}
		})
	}
}
