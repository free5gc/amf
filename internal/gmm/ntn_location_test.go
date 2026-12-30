package gmm

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nasMessage "github.com/free5gc/nas/message"
	"github.com/free5gc/ngap/aper"
	ngapie "github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi/models"
)

const ntnTestAnType = models.AccessType_3_GPP_ACCESS

// newNtnTestUe is a registered UE whose gNB serves its TA with the given RAT type and locates it in locatedTac.
func newNtnTestUe(t *testing.T, ratType models.RatType, locatedTac byte) (*context.AmfUe, *ngaptesting.SctpConnStub) {
	t.Helper()
	ue := newGutiTestUe(t, true)
	amfSelf := context.GetSelf()
	amfSelf.NtnNotAllowedLocations = []models.Tai{{PlmnId: gutiTestTai.PlmnId, Tac: "00000a"}}
	plmnSupportList := amfSelf.PlmnSupportList
	amfSelf.PlmnSupportList = []factory.PlmnSupportItem{{
		PlmnId: gutiTestTai.PlmnId, SNssaiList: []models.Snssai{{Sst: 1, Sd: "010203"}},
	}}
	t.Cleanup(func() {
		amfSelf.NtnNotAllowedLocations = nil
		amfSelf.PlmnSupportList = plmnSupportList
	})

	ranUe := ue.GetRanUe(ntnTestAnType)
	ranUe.Ran.RanPresent = context.RanPresentGNbId
	ranUe.Ran.SupportedTAList = []context.SupportedTAI{{
		Tai: gutiTestTai, RatType: ratType, SNssaiList: []models.Snssai{{Sst: 1, Sd: "010203"}},
	}}
	ranUe.NRNTNTAIInformation = &ngapie.NRNTNTAIInformation{
		ServingPLMN:                 &ngapie.PLMNIdentity{Value: aper.OctetString{0x02, 0xf8, 0x39}},
		TACListInNRNTN:              &ngapie.TACListInNRNTN{},
		UELocationDerivedTACInNRNTN: &ngapie.TAC{Value: aper.OctetString{0, 0, locatedTac}},
	}
	conn := ranUe.Ran.Conn.(*ngaptesting.SctpConnStub)
	conn.MsgList = nil
	ue.ConfigurationUpdateCommandFlags = nil
	return ue, conn
}

func TestNtnLocationNotAllowed(t *testing.T) {
	tests := []struct {
		name    string
		ratType models.RatType
		tac     byte
		want    bool
	}{
		{"GEO, located in a listed TAC", models.RatType_NR_GEO, 0x0a, true},
		{"LEO, located in a listed TAC", models.RatType_NR_LEO, 0x0a, true},
		{"GEO, located elsewhere", models.RatType_NR_GEO, 0x01, false},
		{"terrestrial NR", "", 0x0a, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ue, _ := newNtnTestUe(t, tt.ratType, tt.tac)
			require.Equal(t, tt.want, ntnLocationNotAllowed(ue, ntnTestAnType))
		})
	}
}

// TS 23.501 5.4.11.4: the NAS request is rejected with 5GMM cause #78.
func TestNasRequestsRejectedAtNotAllowedLocation(t *testing.T) {
	register := func(ue *context.AmfUe, regType uint8) {
		ue.Tai = gutiTestTai
		ue.ContextValid = true
		ue.Pei = "imeisv-1234567890123456"
		ue.SubscribedNssai = []models.Nssf_NSSel_SubscribedSnssai{{
			SubscribedSnssai: &models.Snssai{Sst: 1, Sd: "010203"}, DefaultIndication: true,
		}}
		ue.RegistrationType5GS = regType
		ue.RegistrationRequest = &nasMessage.RegReq{
			RegType5GS:     &ie.RegType5GS{FOR_Pending: true, Value: regType},
			Capability5GMM: &ie.Capability5GMM{},
		}
	}
	tests := []struct {
		name string
		want nasMessage.MsgType
		run  func(*context.AmfUe) error
	}{
		{"initial registration", nasMessage.MsgTypeRegRej, func(ue *context.AmfUe) error {
			register(ue, ie.RegType_InitialReg)
			return HandleInitialRegistration(ue, ntnTestAnType)
		}},
		{"mobility registration", nasMessage.MsgTypeRegRej, func(ue *context.AmfUe) error {
			register(ue, ie.RegType_MobilityRegUpdating)
			return HandleMobilityAndPeriodicRegistrationUpdating(ue, ntnTestAnType)
		}},
		{"service request", nasMessage.MsgTypeSvcRej, func(ue *context.AmfUe) error {
			return HandleServiceRequest(ue, ntnTestAnType, &nasMessage.SvcReq{
				Ngksi:   &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: 1},
				SvcType: &ie.SvcType{Value: ie.SvcType_ElevatedSignalling},
			})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ue, conn := newNtnTestUe(t, models.RatType_NR_GEO, 0x0a)
			err := tt.run(ue)
			if tt.want == nasMessage.MsgTypeRegRej {
				require.ErrorContains(t, err, "not allowed to operate at the UE location")
			} else {
				require.NoError(t, err)
			}

			sent := pagingTestNas(t, conn.MsgList)
			require.Len(t, sent, 1)
			require.Equal(t, tt.want, sent[0].MsgType())
			switch msg := sent[0].(type) {
			case *nasMessage.RegRej:
				require.Equal(t, ie.Cause5GMM_PLMNNotAllowed_UELocation, msg.Cause5GMM.Value)
			case *nasMessage.SvcRej:
				require.Equal(t, ie.Cause5GMM_PLMNNotAllowed_UELocation, msg.Cause5GMM.Value)
			default:
				t.Fatalf("unexpected message %T", msg)
			}
		})
	}
}

func TestPduSessionRefusedAtNotAllowedLocation(t *testing.T) {
	ue, conn := newNtnTestUe(t, models.RatType_NR_GEO, 0x0a)

	require.NoError(t, transport5GSMMessage(ue, ntnTestAnType, &nasMessage.ULNASTransport{
		PayloadCntr: &ie.PayloadCntr{Contents: []byte{0x2e, 0x05, 0x01, 0xc1}},
		PDUSessID:   &ie.PDUSessId2{Value: 5},
		ReqType:     &ie.ReqType{Value: ie.ReqType_InitialReq},
	}))

	sent := pagingTestNas(t, conn.MsgList)
	require.Len(t, sent, 1)
	transport, ok := sent[0].(*nasMessage.DLNASTransport)
	require.True(t, ok, "unexpected message %T", sent[0])
	require.Equal(t, ie.Cause5GMM_PayloadWasNotForwarded, transport.Cause5GMM.Value)
}
