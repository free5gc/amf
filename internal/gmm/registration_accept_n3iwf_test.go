package gmm

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	gmm_message "github.com/free5gc/amf/internal/gmm/message"
	"github.com/free5gc/amf/internal/logger"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	nasMessage "github.com/free5gc/nas/message"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

func TestN3IWFRegistrationAcceptResendWithoutT3550(t *testing.T) {
	for _, replaceConnection := range []bool{false, true} {
		name := "same connection"
		if replaceConnection {
			name = "new connection"
		}
		t.Run(name, func(t *testing.T) {
			const access = models.AccessType_NON_3_GPP_ACCESS
			ue, _ := registeringUe(t, context.ContextSetup)
			t.Cleanup(ue.Remove)
			self := context.GetSelf()
			previousTimer := self.T3550Cfg
			self.T3550Cfg = factory.TimerValue{Enable: false}
			t.Cleanup(func() { self.T3550Cfg = previousTimer })
			ue.SecurityContextAvailable = true
			ue.NgKsi = models.Amf_Comm_NgKsi{Tsc: models.Amf_Comm_ScType_NATIVE, Ksi: 1}
			ue.Kn3iwf = make([]byte, 32)
			ue.AllowedNssai[access] = []models.Nssf_NSSel_AllowedSnssai{
				{AllowedSnssai: &models.Snssai{Sst: 1, Sd: "010203"}},
			}
			ue.NetworkSlicingSubscriptionChanged = true
			ue.State[access].Set(context.ContextSetup)
			conn := new(ngaptesting.SctpConnStub)
			ran := &context.AmfRan{AnType: access, Conn: conn, Log: logger.NgapLog}
			ranUe := &context.RanUe{Ran: ran, RanUeNgapId: 2, AmfUeNgapId: 2, Log: logger.NgapLog}
			ue.AttachRanUe(ranUe)
			gmm_message.SendRegistrationAccept(ue, access, nil, nil, nil, nil, nil)
			require.Len(t, conn.MsgList, 1)
			setup, setupOK := sent(t, conn, 0).(*ngapMessage.InitialContextSetupRequest)
			require.True(t, setupOK)
			require.Nil(t, setup.NASPDU, "a new N3IWF connection receives Accept only after ICS")
			original, parseErr := nasMessage.Parse(ue.RegistrationAcceptForNon3GPPAccess,
				nasMessage.NewSecCtx(nasMessage.UESide, nasMessage.BearerNon3GPP, 0, 0, nil, nil))
			require.NoError(t, parseErr)
			require.NotNil(t, original.(*nasMessage.RegAccept).NwSlicingInd)
			originalGuti := ue.GetGuti()
			// Model successful ICS and the deferred Accept delivery performed by its handler.
			require.True(t, ranUe.TakeInitialContextSetupPending())
			ranUe.InitialContextSetup = true
			ngap_message.SendDownlinkNasTransport(ranUe, ue.RegistrationAcceptForNon3GPPAccess, nil)
			if replaceConnection {
				resend, retries := ue.RegistrationAcceptResend()
				require.NotNil(t, resend)
				ue.StopAll5GSMMTimers()
				ue.DetachRanUe(access, ranUe)
				ranUe.DetachAmfUe()
				conn = new(ngaptesting.SctpConnStub)
				ran = &context.AmfRan{AnType: access, Conn: conn, Log: logger.NgapLog}
				ranUe = &context.RanUe{Ran: ran, RanUeNgapId: 3, AmfUeNgapId: 3, Log: logger.NgapLog}
				ue.AttachRanUe(ranUe)
				resend(retries)
				require.Len(t, conn.MsgList, 1)
				require.IsType(t, &ngapMessage.InitialContextSetupRequest{}, sent(t, conn, 0))
				require.True(t, ranUe.TakeInitialContextSetupPending())
				ranUe.InitialContextSetup = true
				ngap_message.SendDownlinkNasTransport(ranUe, ue.RegistrationAcceptForNon3GPPAccess, nil)
			}
			before := len(conn.MsgList)
			require.NoError(t, GmmFSM.SendEvent(ue.State[access], GmmMessageEvent, fsm.ArgsType{
				ArgAmfUe: ue, ArgAccessType: access, ArgProcedureCode: int64(0),
				ArgNASMessage: registrationRequest(t, registrationRequestByGuti),
			}, logger.GmmLog))
			require.Len(t, conn.MsgList, before+1)
			transport, transportOK := sent(t, conn, before).(*ngapMessage.DownlinkNASTransport)
			require.True(t, transportOK, "an established N3IWF connection must not receive another ICS")
			resent, decodeErr := nasMessage.Parse(transport.NASPDU.Value,
				nasMessage.NewSecCtx(nasMessage.UESide, nasMessage.BearerNon3GPP, 0, 0, nil, nil))
			require.NoError(t, decodeErr)
			require.Equal(t, original, resent, "resending must preserve the original Accept IEs")
			require.Equal(t, originalGuti, ue.GetGuti())
			require.False(t, ranUe.TakeInitialContextSetupPending(), "no new ICS may be pending")
			require.False(t, ue.HasT3550())
		})
	}
}
