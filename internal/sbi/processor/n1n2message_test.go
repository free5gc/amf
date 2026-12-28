package processor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	nas_message "github.com/free5gc/nas/message"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
)

const testN1N2Supi = "imsi-208930000001155"

// newN1N2TestUe builds a CM-Connected AmfUe holding PDU Session 1 whose 3GPP RanUe has already completed
// the initial context setup, so that a PDU_RES_SETUP_REQ takes the PDU Session Resource Setup Request path.
func newN1N2TestUe(t *testing.T) (*context.AmfUe, *context.RanUe) {
	t.Helper()

	amfSelf := context.GetSelf()
	amfSelf.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"},
		AmfId:  "cafe00",
	}}

	ran := &context.AmfRan{
		AnType: models.AccessType_3_GPP_ACCESS,
		Log:    logger.NgapLog,
	}
	ranUe := &context.RanUe{
		Ran:                 ran,
		RanUeNgapId:         1,
		AmfUeNgapId:         1,
		InitialContextSetup: true,
		Log:                 logger.NgapLog,
	}

	ue := amfSelf.NewAmfUe(testN1N2Supi)
	t.Cleanup(func() { amfSelf.UePool.Delete(testN1N2Supi) })
	ue.AccessAndMobilitySubscriptionData = &models.Udm_SDM_AccessAndMobilitySubscriptionData{
		SubscribedUeAmbr: &models.AmbrRm{Uplink: "1 Gbps", Downlink: "1 Gbps"},
	}
	smContext := context.NewSmContext(1)
	smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
	ue.StoreSmContext(1, smContext)
	ue.RanUe[models.AccessType_3_GPP_ACCESS] = ranUe

	return ue, ranUe
}

func newPduResSetupReq() models.N1N2MessageTransferRequestBody {
	return models.N1N2MessageTransferRequestBody{
		JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
			PduSessionId: 1,
			N2InfoContainer: &models.Amf_Comm_N2InfoContainer{
				N2InformationClass: models.Amf_Comm_N2InformationClass_SM,
				SmInfo: &models.Amf_Comm_N2SmInformation{
					PduSessionId: 1,
					SNssai:       &models.Snssai{Sst: 1, Sd: "010203"},
					N2InfoContent: &models.Amf_Comm_N2InfoContent{
						NgapIeType: models.Amf_Comm_NgapIeType_PDU_RES_SETUP_REQ,
					},
				},
			},
		},
		BinaryDataN2Information: &multipart.RelatedContent{Content: []byte{0x00}},
	}
}

// A RanUe detached from the AmfUe (e.g. by ClearHoldingRanUe) may still be referenced by AmfUe.RanUe until
// it is released. N1N2MessageTransfer must reject the request instead of building NGAP message with it.
func TestN1N2MessageTransferProcedureRejectsDetachedRanUe(t *testing.T) {
	ue, ranUe := newN1N2TestUe(t)
	ranUe.DetachAmfUe()

	p := &Processor{}
	rsp, _, problemDetails, transferErr := p.N1N2MessageTransferProcedure(ue.Supi, "", newPduResSetupReq())

	require.Nil(t, rsp)
	require.Nil(t, problemDetails)
	require.NotNil(t, transferErr)
	require.Equal(t, int32(http.StatusConflict), transferErr.Error.Status)
	require.Equal(t, "TEMPORARY_REJECT_REGISTRATION_ONGOING", transferErr.Error.Cause)
}

func TestN1N2MessageTransferProcedureAttachedRanUe(t *testing.T) {
	ue, ranUe := newN1N2TestUe(t)
	ranUe.SetAmfUe(ue)

	p := &Processor{}
	rsp, _, problemDetails, transferErr := p.N1N2MessageTransferProcedure(ue.Supi, "", newPduResSetupReq())

	require.Nil(t, problemDetails)
	require.Nil(t, transferErr)
	require.NotNil(t, rsp)
	require.Equal(t, models.Amf_Comm_N1N2MessageTransferCause_N1_N2_TRANSFER_INITIATED, rsp.Cause)
}

func TestN1N2Non3GPPNotificationBuildResult(t *testing.T) {
	prevMode := gin.Mode()
	gin.SetMode(gin.TestMode)
	defer gin.SetMode(prevMode)
	for _, tc := range []struct {
		name            string
		securityContext bool
		integrityAlg    uint8
		priorPending    bool
		success         bool
	}{
		{"missing security context", false, uint8(nas_message.AlgIntegrity128NIA2), false, false},
		{"invalid integrity algorithm", true, 255, false, false},
		{"failure preserves previous pending transfer", false, uint8(nas_message.AlgIntegrity128NIA2), true, false},
		{"valid notification", true, uint8(nas_message.AlgIntegrity128NIA2), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				amfSelf := context.GetSelf()
				prevGuami, prevCfg := amfSelf.ServedGuamiList, amfSelf.T3565Cfg
				prevScheme, prevIPv4, prevPort := amfSelf.UriScheme, amfSelf.RegisterIPv4, amfSelf.SBIPort
				defer func() {
					amfSelf.ServedGuamiList, amfSelf.T3565Cfg = prevGuami, prevCfg
					amfSelf.UriScheme, amfSelf.RegisterIPv4, amfSelf.SBIPort = prevScheme, prevIPv4, prevPort
				}()
				amfSelf.UriScheme, amfSelf.RegisterIPv4, amfSelf.SBIPort = "http", "127.0.0.18", 8000
				amfSelf.T3565Cfg = factory.TimerValue{
					Enable: true, ExpireTime: time.Hour, MaxRetryTimes: 4,
				}
				ue, ranUe := newN1N2TestUe(t)
				defer ue.Remove()
				ranUe.SetAmfUe(ue)
				ue.State[models.AccessType_3_GPP_ACCESS].Set(context.Registered)
				ue.State[models.AccessType_NON_3_GPP_ACCESS].Set(context.Registered)
				ue.SecurityContextAvailable = tc.securityContext
				ue.CipheringAlg = uint8(nas_message.AlgCiphering128NEA2)
				ue.IntegrityAlg = tc.integrityAlg
				ue.KnasEnc, ue.KnasInt = [16]uint8{1, 2, 3, 4}, [16]uint8{5, 6, 7, 8}

				tai := models.Tai{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, Tac: "000001"}
				snssai := models.Snssai{Sst: 1, Sd: "010203"}
				ue.RegistrationArea[models.AccessType_NON_3_GPP_ACCESS] = []models.Tai{tai}
				smContext := context.NewSmContext(1)
				smContext.SetAccessType(models.AccessType_NON_3_GPP_ACCESS)
				smContext.SetSnssai(snssai)
				ue.StoreSmContext(1, smContext)
				conn := new(ngaptesting.SctpConnStub)
				ranUe.Ran.Conn = conn
				ranUe.Ran.SupportedTAList = []context.SupportedTAI{{Tai: tai, SNssaiList: []models.Snssai{snssai}}}
				ranUe.Ran.RanUeList.Store(ranUe.RanUeNgapId, ranUe)
				amfSelf.RanUePool.Store(ranUe.AmfUeNgapId, ranUe)
				amfSelf.AmfRanPool.Store(conn, ranUe.Ran)
				defer amfSelf.AmfRanPool.Delete(conn)

				var previous *context.N1N2Message
				if tc.priorPending {
					previous = &context.N1N2Message{ResourceUri: "existing-transfer"}
					ue.N1N2Message = previous
				}
				p := &Processor{}
				router := gin.New()
				router.POST("/namf-comm/v1/ue-contexts/:ueContextId/n1-n2-messages", func(c *gin.Context) {
					c.Params = append(c.Params, gin.Param{Key: "reqUri", Value: c.Request.URL.Path})
					p.HandleN1N2MessageTransferRequest(c, newPduResSetupReq())
				})
				recorder := httptest.NewRecorder()
				router.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost,
					"/namf-comm/v1/ue-contexts/"+ue.Supi+"/n1-n2-messages", nil))
				synctest.Wait()
				t.Logf("HTTP=%d Location=%q pending=%t T3565=%t body=%s",
					recorder.Code, recorder.Header().Get("Location"), ue.N1N2Message != nil,
					ue.T3565 != nil, recorder.Body.String())
				if tc.success {
					require.Equal(t, http.StatusAccepted, recorder.Code)
					require.Regexp(t, `^http://127\.0\.0\.18:8000/namf-comm/v1/ue-contexts/`+
						ue.Supi+`/n1-n2-messages/[0-9]+$`, recorder.Header().Get("Location"))
					require.NotNil(t, ue.N1N2Message)
					require.Equal(t, recorder.Header().Get("Location"), ue.N1N2Message.ResourceUri)
					require.Equal(t, models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE, ue.N1N2Message.Status)
					require.NotNil(t, ue.T3565)
					time.Sleep(amfSelf.T3565Cfg.ExpireTime)
					synctest.Wait()
					require.Len(t, conn.MsgList, 1)
					decoded, err := ngapMessage.Parse(conn.MsgList[0])
					require.NoError(t, err)
					require.IsType(t, &ngapMessage.DownlinkNASTransport{}, decoded)
				} else {
					assert.Equal(t, http.StatusInternalServerError, recorder.Code)
					assert.Empty(t, recorder.Header().Get("Location"))
					if previous == nil {
						assert.Nil(t, ue.N1N2Message)
					} else {
						assert.Same(t, previous, ue.N1N2Message)
					}
					assert.Nil(t, ue.T3565)
					assert.Empty(t, conn.MsgList)
					if recorder.Code == http.StatusInternalServerError {
						var problem models.ProblemDetails
						require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &problem))
						assert.Equal(t, "SYSTEM_FAILURE", problem.Cause)
					}
				}
			})
		})
	}
}
