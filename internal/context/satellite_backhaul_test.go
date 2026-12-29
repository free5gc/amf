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

// ranAt returns a RAN node that is the gNB gnbID of the test PLMN.
func ranAt(gnbID string) *AmfRan {
	return &AmfRan{RanId: &models.GlobalRanNodeId{
		PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, GNbId: &models.GNbId{BitLength: 24, GNBValue: gnbID},
	}}
}

// withSatelliteBackhaul configures GEO for the gNB 000001 and LEO for the gNB 000002.
func withSatelliteBackhaul(t *testing.T) {
	t.Helper()
	// Not run in parallel: AMFContext is shared by the package.
	self := GetSelf()
	old := self.SatelliteBackhaulPool
	t.Cleanup(func() { self.SatelliteBackhaulPool = old })
	self.SatelliteBackhaulPool = make(map[string]models.SatelliteBackhaulCategory)
	plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
	self.LoadSatelliteBackhaul([]factory.SatelliteBackhaul{
		{Category: models.SatelliteBackhaulCategory_GEO, PlmnId: plmn, GnbIds: []string{"000001"}},
		{Category: models.SatelliteBackhaulCategory_LEO, PlmnId: plmn, GnbIds: []string{"000002"}},
	})
}

// The category reported when the user plane is activated at a RAN node follows what the SMF was told
// (TS 23.501 clause 5.43.4, TS 29.502 clause 5.2.2.8.2.21).
func TestSatelliteBackhaulChange(t *testing.T) {
	withSatelliteBackhaul(t)
	tests := []struct {
		name     string
		signaled models.SatelliteBackhaulCategory
		ran      *AmfRan
		want     models.SatelliteBackhaulCategory
	}{
		{"newly served by a satellite backhaul", "", ranAt("000001"), models.SatelliteBackhaulCategory_GEO},
		{"same category", models.SatelliteBackhaulCategory_GEO, ranAt("000001"), ""},
		{"category change", models.SatelliteBackhaulCategory_GEO, ranAt("000002"), models.SatelliteBackhaulCategory_LEO},
		{
			"back to a terrestrial backhaul", models.SatelliteBackhaulCategory_GEO, ranAt("ffffff"),
			models.SatelliteBackhaulCategory_NON_SATELLITE,
		},
		{"terrestrial to terrestrial", "", ranAt("ffffff"), ""},
		{
			"RAN node without an ID after a satellite backhaul", models.SatelliteBackhaulCategory_LEO, &AmfRan{},
			models.SatelliteBackhaulCategory_NON_SATELLITE,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			smContext := NewSmContext(5)
			smContext.SetSatelliteBackhaulCat(tt.signaled)

			var got models.SatelliteBackhaulCategory
			smContext.ActivateUpCnx(tt.ran, &RanUe{}, func() bool {
				got = smContext.SatelliteBackhaulChange()
				return true
			})

			if got != tt.want {
				t.Errorf("SatelliteBackhaulChange() = %q, want %q", got, tt.want)
			}
			// only the activation being sent has something to report
			if after := smContext.SatelliteBackhaulChange(); after != "" {
				t.Errorf("SatelliteBackhaulChange() after the activation = %q, want none", after)
			}
		})
	}
}

// A non-satellite backhaul is not kept as a category: it is the absence of one.
func TestSetSatelliteBackhaulCatNonSatellite(t *testing.T) {
	withSatelliteBackhaul(t)
	smContext := NewSmContext(5)
	smContext.SetSatelliteBackhaulCat(models.SatelliteBackhaulCategory_GEO)
	smContext.SetSatelliteBackhaulCat(models.SatelliteBackhaulCategory_NON_SATELLITE)

	var got models.SatelliteBackhaulCategory
	smContext.ActivateUpCnx(ranAt("ffffff"), &RanUe{}, func() bool {
		got = smContext.SatelliteBackhaulChange()
		return true
	})
	if got != "" {
		t.Errorf("SatelliteBackhaulChange() = %q, want none: the SMF was told of a terrestrial backhaul", got)
	}
}
