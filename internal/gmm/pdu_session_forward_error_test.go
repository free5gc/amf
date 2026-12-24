package gmm

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/nas/ie"
	nasMessage "github.com/free5gc/nas/message"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

const forward5GSMTestUUID = "00000000-0000-4000-8000-000000000001"

// newForward5GSMErrorTest returns a UE with PDU session 5 on 3GPP access whose SM context
// points at an SMF stub that answers the update with status and body, plus the UE's
// outbound NGAP connection.
func newForward5GSMErrorTest(t *testing.T, status int, body string) (
	*context.AmfUe, *ngaptesting.SctpConnStub, *context.SmContext,
) {
	t.Helper()
	ue, conn := newNssaiTestUe(t)
	ue.SecurityContextAvailable = true // NEA0, NIA0

	smf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		if body != "" {
			if _, err := w.Write([]byte(body)); err != nil {
				t.Error(err)
			}
		}
	}))
	smf.Config.Protocols = new(http.Protocols)
	smf.Config.Protocols.SetUnencryptedHTTP2(true) // the SBI client speaks HTTP/2 with prior knowledge
	smf.Start()
	t.Cleanup(smf.Close)

	smContext := context.NewSmContext(5)
	smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
	smContext.SetSmfUri(smf.URL)
	smContext.SetSmContextRef("1")
	ue.StoreSmContext(5, smContext)
	return ue, conn, smContext
}

// requirePayloadWasNotForwarded asserts the UE got its 5GSM message back in a DL NAS
// TRANSPORT with 5GMM cause #90 (TS 24.501 5.4.5.2.3 a) 1)).
func requirePayloadWasNotForwarded(t *testing.T, conn *ngaptesting.SctpConnStub, smMessage []byte) {
	t.Helper()
	require.Len(t, conn.MsgList, 1, "the UE got no answer")
	decoded, err := ngapMessage.Parse(conn.MsgList[0])
	require.NoError(t, err)
	downlink, ok := decoded.(*ngapMessage.DownlinkNASTransport)
	require.True(t, ok, "NGAP message is %T", decoded)
	// NEA0: the DL NAS TRANSPORT follows the 7 octets of the security header.
	nasMsg, err := nasMessage.ParseGMM(downlink.NASPDU.Value[7:])
	require.NoError(t, err)
	transport, ok := nasMsg.(*nasMessage.DLNASTransport)
	require.True(t, ok, "NAS message is %T", nasMsg)
	require.Equal(t, smMessage, transport.PayloadCntr.Contents)
	require.Equal(t, uint8(5), transport.PDUSessID.Value)
	require.Equal(t, ie.Cause5GMM_PayloadWasNotForwarded, transport.Cause5GMM.Value)
}

// The SMF answering the SM context update with ProblemDetails used to be logged and
// dropped: the UE never learned its 5GSM message was not forwarded.
func TestForward5GSMMessageToSmfProblemDetailsNotifiesUe(t *testing.T) {
	smMessage := []byte{0x2e, 0x05, 0x02, 0xc1, 0xff, 0xff, 0x91}
	ue, conn, smContext := newForward5GSMErrorTest(t, http.StatusTooManyRequests,
		`{"title":"Too many requests","status":429,"cause":"TOO_MANY_REQUESTS"}`)

	require.NoError(t, forward5GSMMessageToSMF(ue, models.AccessType_3_GPP_ACCESS, 5, smContext, smMessage))
	requirePayloadWasNotForwarded(t, conn, smMessage)
}

// An SBI transport failure before the update (no access token from the NRF) used to be
// logged and dropped the same way.
func TestForward5GSMMessageToSmfTransportErrorNotifiesUe(t *testing.T) {
	smMessage := []byte{0x2e, 0x05, 0x02, 0xc1, 0xff, 0xff, 0x91}
	ue, conn, smContext := newForward5GSMErrorTest(t, http.StatusOK, "")
	smContext.SetSmfID(forward5GSMTestUUID)
	self := context.GetSelf()
	oldOAuth, oldNrf, oldNfId := self.OAuth2Required.Load(), self.NrfUri, self.NfId
	t.Cleanup(func() {
		self.OAuth2Required.Store(oldOAuth)
		self.NrfUri = oldNrf
		self.NfId = oldNfId
	})
	self.OAuth2Required.Store(true)
	self.NrfUri = "http://127.0.0.1:1"
	self.NfId = forward5GSMTestUUID

	require.NoError(t, forward5GSMMessageToSMF(ue, models.AccessType_3_GPP_ACCESS, 5, smContext, smMessage))
	requirePayloadWasNotForwarded(t, conn, smMessage)
}
