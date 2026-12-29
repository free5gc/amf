package context

import (
	"testing"

	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

func TestSatelliteBackhaulCategory(t *testing.T) {
	plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
	ctx := &AMFContext{SatelliteBackhaulPool: make(map[string]models.SatelliteBackhaulCategory)}
	ctx.LoadSatelliteBackhaul([]factory.SatelliteBackhaul{
		{Category: models.SatelliteBackhaulCategory_GEO, PlmnId: plmn, GnbIds: []string{"ABCDEF", "000102"}},
		{
			Category: models.SatelliteBackhaulCategory_LEO, PlmnId: &models.PlmnId{Mcc: "001", Mnc: "01"},
			GnbIds: []string{"000102"},
		},
	})

	gnb := func(plmn *models.PlmnId, id string) *models.GlobalRanNodeId {
		return &models.GlobalRanNodeId{PlmnId: plmn, GNbId: &models.GNbId{BitLength: 24, GNBValue: id}}
	}
	tests := []struct {
		name string
		id   *models.GlobalRanNodeId
		want models.SatelliteBackhaulCategory
	}{
		{"listed gNB", gnb(plmn, "000102"), models.SatelliteBackhaulCategory_GEO},
		{"hex case does not matter", gnb(plmn, "abcdef"), models.SatelliteBackhaulCategory_GEO},
		{
			"same gNB ID in another PLMN", gnb(&models.PlmnId{Mcc: "001", Mnc: "01"}, "000102"),
			models.SatelliteBackhaulCategory_LEO,
		},
		{"unlisted gNB", gnb(plmn, "ffffff"), ""},
		{"listed gNB ID in an unlisted PLMN", gnb(&models.PlmnId{Mcc: "310", Mnc: "260"}, "000102"), ""},
		{"no RAN node ID", nil, ""},
		{"no PLMN", &models.GlobalRanNodeId{GNbId: &models.GNbId{GNBValue: "000102"}}, ""},
		{"not a gNB", &models.GlobalRanNodeId{PlmnId: plmn, N3IwfId: "000102"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ctx.SatelliteBackhaulCategory(tt.id); got != tt.want {
				t.Errorf("SatelliteBackhaulCategory() = %q, want %q", got, tt.want)
			}
		})
	}
}
