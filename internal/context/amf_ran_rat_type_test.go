package context

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

func TestUeRatTypeFollowsSatelliteTA(t *testing.T) {
	plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
	taiOf := func(tac string) models.Tai { return models.Tai{PlmnId: plmn, Tac: tac} }
	ran := &AmfRan{
		RanPresent: RanPresentGNbId,
		SupportedTAList: []SupportedTAI{
			{Tai: taiOf("000001")},
			{Tai: taiOf("000002"), RatType: models.RatType_NR_GEO},
			{Tai: taiOf("000003"), RatType: models.RatType_NR_LEO},
		},
	}

	tests := []struct {
		name string
		ran  *AmfRan
		tai  models.Tai
		want models.RatType
	}{
		{"terrestrial TA", ran, taiOf("000001"), models.RatType_NR},
		{"GEO TA", ran, taiOf("000002"), models.RatType_NR_GEO},
		{"LEO TA", ran, taiOf("000003"), models.RatType_NR_LEO},
		{"TA the gNB does not support", ran, taiOf("000009"), models.RatType_NR},
		{
			"same TAC in another PLMN", ran,
			models.Tai{PlmnId: &models.PlmnId{Mcc: "001", Mnc: "01"}, Tac: "000002"},
			models.RatType_NR,
		},
		{
			"ng-eNB ignores the satellite TA", &AmfRan{RanPresent: RanPresentNgeNbId, SupportedTAList: ran.SupportedTAList},
			taiOf("000002"), models.RatType_NR,
		},
		{"N3IWF", &AmfRan{RanPresent: RanPresentN3IwfId}, taiOf("000002"), models.RatType_VIRTUAL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.ran.UeRatType(tt.tai))
		})
	}
}
