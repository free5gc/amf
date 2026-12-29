package ngap

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

// TS 33.501 6.8.1.2.2, 6.8.1.3: the K_gNB of a new connection comes from the uplink NAS COUNT of the NAS message
// that took the UE out of CM-IDLE. A registration in CM-CONNECTED leaves the K_gNB and the NH chain as they are.
func TestKgnbOfANewConnection(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)

	kamf := bytes.Repeat([]byte{0xab}, 32)
	kdf := func(s ...byte) []byte {
		mac := hmac.New(sha256.New, kamf)
		mac.Write(s)
		return mac.Sum(nil)
	}
	// TS 33.501 A.9 for the uplink NAS COUNT 5 of bindingNas over 3GPP access, and A.10
	kgnb := kdf(0x6e, 0, 0, 0, 5, 0, 4, 1, 0, 1)
	nh := kdf(append(append([]byte{0x6f}, kgnb...), 0, 32)...)

	mobility := unverifiedRegistrationRequest(ie.RegType_MobilityRegUpdating, bindingGuti)
	periodic := unverifiedRegistrationRequest(ie.RegType_PeriodicRegUpdating, bindingGuti)
	testCases := []struct {
		name             string
		msg              nas_message.Message
		connected        bool
		ueContextRequest bool
		sent             string
	}{
		{name: "mobility registration", msg: mobility, ueContextRequest: true, sent: sentICS},
		{name: "periodic registration", msg: periodic, ueContextRequest: true, sent: sentICS},
		// A later INITIAL CONTEXT SETUP REQUEST, for a new PDU session, carries the K_gNB.
		{name: "mobility registration, no UE Context Request", msg: mobility, sent: sentDLNAS},
		{name: "service request, no UE Context Request", msg: bindingServiceRequest(), sent: sentDLNAS},
		{name: "mobility registration in CM-CONNECTED", msg: mobility, connected: true, sent: sentDLNAS},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			peers := newCorePeers(t, victimSupi)
			NewAmfContext(amf_context.GetSelf())
			amf_context.GetSelf().NrfUri = peers.URL
			ue := registeredVictim(t, peers)
			ue.Kamf = hex.EncodeToString(kamf)
			// The keys of an earlier connection, after one path switch
			ue.UpdateSecurityContext(models.AccessType_3_GPP_ACCESS)
			ue.UpdateNH()
			wantKgnb, wantNH, wantNCC := kgnb, nh, uint8(1)
			a := newAir(t, models.AccessType_3_GPP_ACCESS)
			a.ueSec = bindingUESecurity()

			if tc.connected {
				wantKgnb, wantNH, wantNCC = ue.Kgnb, ue.NH, ue.NCC
				a.ranUe, err = a.ran.NewRanUe(1)
				require.NoError(t, err)
				a.ranUe.Tai = amf_context.GetSelf().SupportTaiLists[0]
				a.ranUe.InitialContextSetup = true
				ue.AttachRanUe(a.ranUe)
				a.uplink(bindingNas(t, tc.msg, "ciphered"))
			} else {
				a.initialUEMessage(bindingNas(t, tc.msg, "protected"), bindingFiveGSTmsi, tc.ueContextRequest)
			}

			procedures, nasMessages := a.sent()
			require.Equal(t, []string{tc.sent}, procedures)
			require.Len(t, nasMessages, 1)
			require.Contains(t, []nas_message.MsgType{nas_message.MsgTypeRegAccept, nas_message.MsgTypeSvcAccept},
				nasMessages[0].MsgType())
			if tc.sent == sentICS {
				require.Equal(t, wantKgnb, a.securityKey)
			}
			require.Equal(t, wantKgnb, ue.Kgnb)
			require.Equal(t, wantNH, ue.NH)
			require.Equal(t, wantNCC, ue.NCC)
		})
	}
}
