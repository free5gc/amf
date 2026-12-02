package gmm

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nasMessage "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

// Regression for free5gc/free5gc#1335: an unusable discovery result must take the
// selection-error path, returning the original N1 SM payload with 5GMM cause #90
// (TS 24.501 V18.11.1, 5.4.5.3.2), without installing a new SM context.
func TestSmfSelectionFailureReturnsPayload(t *testing.T) {
	// NewConsumer replaces an unexported singleton that this package cannot restore.
	// Run this regression in a separate process so it cannot change another test's
	// consumer, AMF pools/configuration, or HTTP client caches. No production hook is needed.
	const childEnv = "AMF_TEST_SMF_SELECTION_CHILD"
	if os.Getenv(childEnv) != "1" {
		executable, err := os.Executable()
		require.NoError(t, err)
		cmd := exec.CommandContext(t.Context(), executable,
			"-test.run=^TestSmfSelectionFailureReturnsPayload$", "-test.count=1", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}

	const anType = models.AccessType_3_GPP_ACCESS
	self := context.GetSelf()
	oldGuamis, oldTais, oldTimer := self.ServedGuamiList, self.SupportTaiLists, self.T3550Cfg
	oldOAuth := self.OAuth2Required.Load()
	oldConfig := factory.AmfConfig
	t.Cleanup(func() {
		self.ServedGuamiList, self.SupportTaiLists, self.T3550Cfg = oldGuamis, oldTais, oldTimer
		self.OAuth2Required.Store(oldOAuth)
		factory.AmfConfig = oldConfig
	})
	ue := newGutiTestUe(t, false)
	self.OAuth2Required.Store(false)
	_, err := consumer.NewConsumer(nssaiTestApp{})
	require.NoError(t, err)
	conn := ue.GetRanUe(anType).Ran.Conn.(*ngaptesting.SctpConnStub)

	var discoveryCalls, unexpectedCalls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/nnrf-disc/v1/nf-instances" {
			unexpectedCalls.Add(1)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		discoveryCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// Non-empty profiles with no nsmf-pdusession service reproduce #1335.
		if encodeErr := json.NewEncoder(w).Encode(models.Nrf_NFDisc_SearchResult{
			NfInstances: []models.Nrf_NFDisc_NFProfile{{
				NfInstanceId: "smf-without-service", NfType: models.Nrf_NFMgmt_NFType_SMF,
				NfStatus: models.Nrf_NFMgmt_NFStatus_REGISTERED,
			}},
		}); encodeErr != nil {
			t.Error(encodeErr)
		}
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	t.Cleanup(server.Close)
	ue.AllowedNssai[anType] = []models.Nssf_NSSel_AllowedSnssai{{
		AllowedSnssai: &nssaiTestServed,
		NsiInformationList: []models.Nssf_NSSel_NsiInformation{{
			NrfId: server.URL,
		}},
	}}
	smMessage := []byte{0x2e, 0x05, 0x01, 0xc1, 0xff, 0xff}
	require.NoError(t, HandleULNASTransport(ue, anType, &nasMessage.ULNASTransport{
		PayloadCntrType: &ie.PayloadCntrType{Value: ie.PayloadCntrType_N1SMInfo},
		PayloadCntr:     &ie.PayloadCntr{Pct: ie.PayloadCntrType_N1SMInfo, Contents: smMessage},
		PDUSessID:       &ie.PDUSessId2{Value: 5},
		ReqType:         &ie.ReqType{Value: ie.ReqType_InitialReq},
		DNN:             &ie.DNN{Value: "internet"},
	}))
	require.Equal(t, int32(1), discoveryCalls.Load())
	require.Zero(t, unexpectedCalls.Load())
	require.Len(t, conn.MsgList, 1)
	sent := pagingTestNas(t, conn.MsgList)
	require.Len(t, sent, 1)
	dl, ok := sent[0].(*nasMessage.DLNASTransport)
	require.True(t, ok, "NAS message is %T", sent[0])
	require.NotNil(t, dl.Cause5GMM)
	require.Equal(t, ie.Cause5GMM_PayloadWasNotForwarded, dl.Cause5GMM.Value)
	require.NotNil(t, dl.PDUSessID)
	require.Equal(t, uint8(5), dl.PDUSessID.Value)
	require.NotNil(t, dl.PayloadCntrType)
	require.Equal(t, ie.PayloadCntrType_N1SMInfo, dl.PayloadCntrType.Value)
	require.Equal(t, smMessage, dl.PayloadCntr.Contents)
	_, stored := ue.SmContextFindByPDUSessionID(5)
	require.False(t, stored, "failed selection must not store a new SM context")
}
