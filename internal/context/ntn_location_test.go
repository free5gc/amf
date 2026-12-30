package context

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi/models"
)

func ntnTestTai(tac string) models.Tai {
	return models.Tai{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, Tac: tac}
}

func ntnTestRanUe(located *ie.TAC, broadcast ...byte) *RanUe {
	tacs := &ie.TACListInNRNTN{}
	for _, b := range broadcast {
		tacs.List = append(tacs.List, ie.TAC{Value: aper.OctetString{0, 0, b}})
	}
	return &RanUe{Log: logger.NgapLog, NRNTNTAIInformation: &ie.NRNTNTAIInformation{
		ServingPLMN:                 &ie.PLMNIdentity{Value: aper.OctetString{0x02, 0xf8, 0x39}},
		TACListInNRNTN:              tacs,
		UELocationDerivedTACInNRNTN: located,
	}}
}

func TestNTNTais(t *testing.T) {
	ranUe := ntnTestRanUe(&ie.TAC{Value: aper.OctetString{0, 0, 0x0a}}, 1, 2)
	require.Equal(t, []models.Tai{ntnTestTai("000001"), ntnTestTai("000002")}, ranUe.NTNBroadcastTais())
	require.Equal(t, ntnTestTai("00000a"), *ranUe.NTNUeLocationTai())

	require.Nil(t, ntnTestRanUe(nil, 1).NTNUeLocationTai())
	terrestrial := &RanUe{Log: logger.NgapLog}
	require.Nil(t, terrestrial.NTNBroadcastTais())
	require.Nil(t, terrestrial.NTNUeLocationTai())
}

func TestAllocateRegistrationAreaKeepsBroadcastTais(t *testing.T) {
	amf := &AMFContext{SupportTaiLists: []models.Tai{
		ntnTestTai("000001"), ntnTestTai("000002"), ntnTestTai("000003"),
	}}
	const anType = models.AccessType_3_GPP_ACCESS
	tests := []struct {
		name  string
		ranUe *RanUe
		want  []models.Tai
	}{
		{"terrestrial", &RanUe{Log: logger.NgapLog}, []models.Tai{ntnTestTai("000001")}},
		{
			"broadcast TAIs the AMF supports are added once", ntnTestRanUe(nil, 1, 3, 9, 3),
			[]models.Tai{ntnTestTai("000001"), ntnTestTai("000003")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ue := &AmfUe{
				Tai:              ntnTestTai("000001"),
				RanUe:            map[models.AccessType]*RanUe{anType: tt.ranUe},
				RegistrationArea: map[models.AccessType][]models.Tai{},
			}
			amf.AllocateRegistrationArea(ue, anType)
			require.Equal(t, tt.want, ue.RegistrationArea[anType])
		})
	}
}

func TestPlmnNotAllowedAtUeLocation(t *testing.T) {
	amf := &AMFContext{NtnNotAllowedLocations: []models.Tai{ntnTestTai("00000A")}}
	listed, other := ntnTestTai("00000a"), ntnTestTai("000001")
	otherPlmn := models.Tai{PlmnId: &models.PlmnId{Mcc: "001", Mnc: "01"}, Tac: "00000a"}

	require.True(t, amf.PlmnNotAllowedAtUeLocation(&listed))
	require.False(t, amf.PlmnNotAllowedAtUeLocation(&other))
	require.False(t, amf.PlmnNotAllowedAtUeLocation(&otherPlmn))
	require.False(t, amf.PlmnNotAllowedAtUeLocation(nil))
}
