package nas_security

import (
	"encoding/hex"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

// The initial SECURITY MODE COMMAND resets the NAS COUNTs before it is encoded; Encode protects a
// message under the current downlink NAS COUNT for every security header type, so that a
// retransmitted SECURITY MODE COMMAND takes the next one (TS 24.501 4.4.3.1).
func TestEncodeNewSecurityContextKeepsCounts(t *testing.T) {
	ue := newSecurityTestUE()
	ue.SecurityContextAvailable = true
	ue.ULCount.Set(3, 9)
	ue.DLCount.Set(4, 10)

	payload, err := Encode(
		ue,
		&message.Status5GMM{Cause5GMM: &ie.Cause5GMM{Value: ie.Cause5GMM_ProtError}},
		models.AccessType_3_GPP_ACCESS,
		message.SecHdrTypeIntegrityProtectedWithNew5gNasSecCtx,
	)
	require.NoError(t, err)
	require.Equal(t, message.SecHdrTypeIntegrityProtectedWithNew5gNasSecCtx,
		message.GetSecHdrType(payload))
	header := new(message.SecProtectedHdr)
	require.NoError(t, header.UnmarshalBinary(payload))
	require.Equal(t, uint8(10), header.SequenceNumber)
	require.Equal(t, uint32(3<<8|9), ue.ULCount.Get())
	require.Equal(t, uint32(4<<8|11), ue.DLCount.Get())
}

func TestDecodeUplinkTransportRequiresSecureExchange(t *testing.T) {
	const accessType = models.AccessType_3_GPP_ACCESS
	// The body is from #1734's PCAP; its original MAC cannot be checked without the capture's keys.
	body, err := hex.DecodeString("7e00670100062e0103d159241201")
	require.NoError(t, err)
	msg, err := message.Parse(body, nil)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		state   fsm.StateType
		initial bool
		accept  bool
	}{
		{"initial registered connection", context.Registered, true, false},
		{"established registered connection", context.Registered, false, true},
		{"authentication in progress", context.Authentication, false, false},
		{"security mode in progress", context.SecurityMode, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue := newSecurityTestUE()
			ue.SecurityContextAvailable = true
			ue.State = map[models.AccessType]*fsm.State{accessType: fsm.NewState(tc.state)}
			sender := message.NewSecCtx(message.UESide, message.Bearer3GPP,
				ie.AlgCiphering(ue.CipheringAlg), ie.AlgIntegrity(ue.IntegrityAlg),
				ue.KnasEnc[:], ue.KnasInt[:])
			sender.UplinkCount.Set(0, 3)
			payload, err := message.Marshal(msg, sender, message.SecHdrTypeIntegrityProtectedAndCiphered)
			require.NoError(t, err)

			storedCount := ue.ULCount
			verified, verifyErr := VerifyIntegrity(ue, accessType, payload, tc.initial)
			require.Equal(t, storedCount, ue.ULCount, "pre-binding verification must not change the stored COUNT")
			decoded, protected, decodeErr := Decode(ue, accessType, payload, tc.initial)
			t.Logf("initial=%t state=%s mac_verified=%t verify=%v decode=%v protected=%t uplink_count=%d",
				tc.initial, tc.state, verified, verifyErr, decodeErr, protected, ue.ULCount.Get())
			if tc.accept {
				require.NoError(t, verifyErr)
				require.True(t, verified)
				require.NoError(t, decodeErr)
				require.True(t, protected)
				require.IsType(t, msg, decoded)
				require.Equal(t, uint32(3), ue.ULCount.Get())
			} else {
				assert.Error(t, verifyErr)
				assert.Error(t, decodeErr)
				assert.Nil(t, decoded)
				assert.False(t, protected)
			}
		})
	}
}

func TestDecodeIntegrityProtectedServiceRequest(t *testing.T) {
	ue := newSecurityTestUE()
	ue.SecurityContextAvailable = true
	uplinkSecurity := message.NewSecCtx(
		message.UESide,
		message.Bearer3GPP,
		ie.AlgCiphering(ue.CipheringAlg),
		ie.AlgIntegrity(ue.IntegrityAlg),
		ue.KnasEnc[:],
		ue.KnasInt[:],
	)
	serviceRequest := &message.SvcReq{
		Ngksi: &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: 1},
		// This spelling is the name exported by the NAS API.
		SvcType: &ie.SvcType{Value: ie.SvcType_Signalling}, //nolint:misspell
		TMSI5GS: &ie.MobileId5GS{
			TypeOfId: ie.IdType_5GS_TMSI,
			TMSI5G:   [4]byte{0, 0, 0, 1},
		},
	}
	payload, err := message.Marshal(
		serviceRequest, uplinkSecurity, message.SecHdrTypeIntegrityProtected)
	require.NoError(t, err)

	decoded, integrityProtected, err := Decode(
		ue, models.AccessType_3_GPP_ACCESS, payload, true)
	require.NoError(t, err)
	require.True(t, integrityProtected)
	require.IsType(t, &message.SvcReq{}, decoded)
	require.Equal(t, uint32(0), ue.ULCount.Get())
}

func TestDecodeCipheredMACFailureRestoresCount(t *testing.T) {
	ue := newSecurityTestUE()
	ue.SecurityContextAvailable = true
	ue.ULCount.Set(2, 7)
	uplinkSecurity := message.NewSecCtx(
		message.UESide,
		message.Bearer3GPP,
		ie.AlgCiphering(ue.CipheringAlg),
		ie.AlgIntegrity(ue.IntegrityAlg),
		ue.KnasEnc[:],
		ue.KnasInt[:],
	)
	uplinkSecurity.UplinkCount.Set(2, 8)
	status := &message.Status5GMM{
		Cause5GMM: &ie.Cause5GMM{Value: ie.Cause5GMM_ProtError},
	}
	payload, err := message.Marshal(
		status, uplinkSecurity, message.SecHdrTypeIntegrityProtectedAndCiphered)
	require.NoError(t, err)
	payload[2] ^= 0xff

	_, integrityProtected, err := Decode(
		ue, models.AccessType_3_GPP_ACCESS, payload, false)
	require.Error(t, err)
	require.False(t, integrityProtected)
	require.Equal(t, uint32(2<<8|7), ue.ULCount.Get())
}

// TS 24.501 4.4.3.2: a given NAS COUNT value is accepted at most one time.
func TestDecodeRejectsReplayedUplinkCount(t *testing.T) {
	ue := newSecurityTestUE()
	ue.SecurityContextAvailable = true
	pduSessionReleaseRequest, err := (&message.PDUSessRelReq{PDUSessId: 5, PTI: 2}).MarshalBinary()
	require.NoError(t, err)
	ulNasTransport := &message.ULNASTransport{
		PayloadCntrType: &ie.PayloadCntrType{Value: ie.PayloadCntrType_N1SMInfo},
		PayloadCntr:     &ie.PayloadCntr{Pct: ie.PayloadCntrType_N1SMInfo, Contents: pduSessionReleaseRequest},
		PDUSessID:       &ie.PDUSessId2{Value: 5},
	}
	encode := func(count uint32) []byte {
		uplinkSecurity := message.NewSecCtx(
			message.UESide,
			message.Bearer3GPP,
			ie.AlgCiphering(ue.CipheringAlg),
			ie.AlgIntegrity(ue.IntegrityAlg),
			ue.KnasEnc[:],
			ue.KnasInt[:],
		)
		uplinkSecurity.UplinkCount.Set(uint16(count>>8), uint8(count))
		payload, marshalErr := message.Marshal(
			ulNasTransport, uplinkSecurity, message.SecHdrTypeIntegrityProtectedAndCiphered)
		require.NoError(t, marshalErr)
		return payload
	}
	atCount100 := encode(100)

	decoded, integrityProtected, err := Decode(ue, models.AccessType_3_GPP_ACCESS, atCount100, false)
	require.NoError(t, err)
	require.True(t, integrityProtected)
	require.IsType(t, &message.ULNASTransport{}, decoded)
	require.Equal(t, uint32(100), ue.ULCount.Get())

	_, integrityProtected, err = Decode(ue, models.AccessType_3_GPP_ACCESS, atCount100, false)
	require.Error(t, err)
	require.False(t, integrityProtected)
	require.Equal(t, uint32(100), ue.ULCount.Get())

	_, integrityProtected, err = Decode(ue, models.AccessType_3_GPP_ACCESS, encode(101), false)
	require.NoError(t, err)
	require.True(t, integrityProtected)
	require.Equal(t, uint32(101), ue.ULCount.Get())
}

// TS 24.501 4.4.4.3: until the secure exchange of NAS messages has been established, that is while the AMF
// authenticates the UE or runs the security mode control, it processes the messages of the clause's list that are not
// integrity protected; once it has been established, it discards them.
func TestDecodePlainMessagesBeforeSecureExchange(t *testing.T) {
	testCases := []struct {
		name  string
		state fsm.StateType
		msg   message.Message
	}{
		{
			name:  "authentication response",
			state: context.Authentication,
			msg:   &message.AuthRsp{AuthRspParam: &ie.AuthRspParam{Res: make([]byte, 16)}},
		},
		{
			name:  "identity response with the SUCI",
			state: context.Authentication,
			msg: &message.IdRsp{MobileId: &ie.MobileId5GS{
				TypeOfId:   ie.IdType_5GS_SUCI,
				PlmnId:     ie.PlmnId{MCC: "208", MNC: "93"},
				MSINLength: 10,
			}},
		},
		{
			name:  "security mode reject",
			state: context.SecurityMode,
			msg:   &message.SecModeRej{Cause5GMM: &ie.Cause5GMM{Value: ie.Cause5GMM_SecModeRejected}},
		},
		{
			name:  "deregistration request",
			state: context.SecurityMode,
			msg: &message.DeregReqUEOrig{
				DeregType: &ie.DeregType{AccessType: ie.AccessType_3gpp},
				Ngksi:     &ie.NASKeySetId{Ksi: ie.NASKeyNA},
				MobileId5GS: &ie.MobileId5GS{
					TypeOfId: ie.IdType_5GS_TMSI,
					TMSI5G:   [4]byte{0, 0, 0, 1},
				},
			},
		},
	}
	for _, tc := range testCases {
		payload, err := message.Marshal(tc.msg, nil, message.SecHdrTypePlainNas)
		require.NoError(t, err, tc.name)
		for _, state := range []fsm.StateType{tc.state, context.Registered} {
			ue := newSecurityTestUE()
			ue.SecurityContextAvailable = true
			ue.State = map[models.AccessType]*fsm.State{models.AccessType_3_GPP_ACCESS: fsm.NewState(state)}

			decoded, integrityProtected, decodeErr := Decode(ue, models.AccessType_3_GPP_ACCESS, payload, false)
			require.False(t, integrityProtected, tc.name)
			if state == tc.state {
				require.NoError(t, decodeErr, "a plain %s in the %s state", tc.name, state)
				require.IsType(t, tc.msg, decoded)
			} else {
				require.Error(t, decodeErr, "a plain %s after the secure exchange is established", tc.name)
			}
		}
	}
}

func newSecurityTestUE() *context.AmfUe {
	ue := &context.AmfUe{
		CipheringAlg: uint8(message.AlgCiphering128NEA2),
		IntegrityAlg: uint8(message.AlgIntegrity128NIA2),
		KnasEnc:      [16]byte{1, 2, 3, 4},
		KnasInt:      [16]byte{5, 6, 7, 8},
		NASLog:       logrus.NewEntry(logrus.New()),
	}
	return ue
}
