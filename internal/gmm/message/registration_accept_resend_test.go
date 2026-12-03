package message

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

func TestRegistrationAcceptResentAfterAuthenticationUsesNewSecurityContext(t *testing.T) {
	for _, scenario := range []struct {
		name         string
		timerEnabled bool
	}{
		{name: "with T3550", timerEnabled: true},
		{name: "without T3550"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			testRegistrationAcceptResent(t, scenario.timerEnabled)
		})
	}
}

func testRegistrationAcceptResent(t *testing.T, timerEnabled bool) {
	t.Helper()
	const access = models.AccessType_3_GPP_ACCESS
	self := context.GetSelf()
	previousGuami, previousTimer := self.ServedGuamiList, self.T3550Cfg
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	self.T3550Cfg = factory.TimerValue{Enable: timerEnabled, ExpireTime: time.Hour, MaxRetryTimes: 4}
	t.Cleanup(func() { self.ServedGuamiList, self.T3550Cfg = previousGuami, previousTimer })
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	ue := self.NewAmfUe("imsi-208930000000129")
	t.Cleanup(ue.Remove)
	conn := new(ngaptesting.SctpConnStub)
	ran := &context.AmfRan{AnType: access, Conn: conn, Log: logger.NgapLog}
	ue.AttachRanUe(&context.RanUe{Ran: ran, RanUeNgapId: 1, AmfUeNgapId: 1, Log: logger.NgapLog})
	ue.State[access].Set(context.ContextSetup)
	ue.SecurityContextAvailable = true
	ue.IntegrityAlg = 2 // 128-5G-IA2
	ue.KnasInt = [16]byte{1, 2, 3, 4}
	ue.NgKsi = models.Amf_Comm_NgKsi{Tsc: models.Amf_Comm_ScType_NATIVE, Ksi: 1}
	ue.NetworkSlicingSubscriptionChanged = true
	ue.T3502Value = 120
	ue.AllowedNssai[access] = []models.Nssf_NSSel_AllowedSnssai{
		{AllowedSnssai: &models.Snssai{Sst: 1, Sd: "010203"}},
	}
	var sessionStatus [16]bool
	sessionStatus[5] = true
	SendRegistrationAccept(ue, access, &sessionStatus, nil, nil, nil, nil)
	decodeAccept := func(index int) *nas_message.RegAccept {
		t.Helper()
		parsedNGAP, parseErr := ngapMessage.Parse(conn.MsgList[index])
		require.NoError(t, parseErr)
		transport, transportOK := parsedNGAP.(*ngapMessage.DownlinkNASTransport)
		require.True(t, transportOK)
		security := nas_message.NewSecCtx(nas_message.UESide, nas_message.Bearer3GPP,
			ie.AlgCiphering(ue.CipheringAlg), ie.AlgIntegrity(ue.IntegrityAlg), ue.KnasEnc[:], ue.KnasInt[:])
		msg, parseErr := nas_message.Parse(transport.NASPDU.Value, security)
		require.NoError(t, parseErr)
		parsedAccept, acceptOK := msg.(*nas_message.RegAccept)
		require.True(t, acceptOK)
		return parsedAccept
	}
	originalAccept := decodeAccept(0)
	require.NotNil(t, originalAccept.NwSlicingInd)
	require.True(t, originalAccept.NwSlicingInd.NSSCI)
	require.False(t, ue.NetworkSlicingSubscriptionChanged)
	guti := ue.GetGuti()
	// Model an accept whose retransmission counter was already three when the
	// authenticated connection replaced it. Re-sending must not reset or increment it.
	var expectedRetries int32
	if timerEnabled {
		expectedRetries = 3
		ue.StartT3550(self.T3550Cfg, func(int32, func() bool) {}, func() {}, expectedRetries)
	}
	resend, retries := ue.RegistrationAcceptResend()
	require.NotNil(t, resend)
	require.Equal(t, expectedRetries, retries)
	ue.StopAll5GSMMTimers()
	ue.KnasInt = [16]byte{5, 6, 7, 8}
	ue.DLCount.Set(0, 5)
	// Re-sending must preserve the original decisions even after UE data and
	// caller-owned session data change, and must not run the builder again.
	ue.T3502Value = 180
	ue.AllowedNssai[access][0].AllowedSnssai.Sst = 2
	sessionStatus[5] = false
	resend(retries)
	require.Equal(t, guti, ue.GetGuti())
	require.Equal(t, timerEnabled, ue.HasT3550())
	if timerEnabled {
		require.Equal(t, expectedRetries, ue.T3550.ExpireTimes())
	}
	require.Len(t, conn.MsgList, 2)
	decoded, err := ngapMessage.Parse(conn.MsgList[1])
	require.NoError(t, err)
	downlink, ok := decoded.(*ngapMessage.DownlinkNASTransport)
	require.True(t, ok)
	require.EqualValues(t, 5, downlink.NASPDU.Value[nas_message.SecHdrLen-1])
	accept := decodeAccept(1)
	require.Equal(t, originalAccept, accept, "resending must preserve every original Accept IE")
	// A second authenticated connection must still reuse the same pending content.
	ue.NetworkSlicingSubscriptionChanged = true
	resend, retries = ue.RegistrationAcceptResend()
	ue.StopAll5GSMMTimers()
	ue.KnasInt = [16]byte{9, 10, 11, 12}
	ue.DLCount.Set(0, 9)
	resend(retries)
	require.Equal(t, originalAccept, decodeAccept(2))
	require.True(t, ue.NetworkSlicingSubscriptionChanged, "resending must not consume a later subscription change")
	ue.ClearRegistrationRequestData(access)
	resend, _ = ue.RegistrationAcceptResend()
	require.Nil(t, resend, "completed registration must not retain an accept")
}
