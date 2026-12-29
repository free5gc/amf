package consumer

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

func TestBuildCreateSmContextRequestSatelliteBackhaulCategory(t *testing.T) {
	// Do not run in parallel: AMFContext is shared by the package.
	self := amf_context.GetSelf()
	oldGuamiList := self.ServedGuamiList
	oldPool := self.SatelliteBackhaulPool
	t.Cleanup(func() {
		self.ServedGuamiList = oldGuamiList
		self.SatelliteBackhaulPool = oldPool
	})
	plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	self.SatelliteBackhaulPool = make(map[string]models.SatelliteBackhaulCategory)
	self.LoadSatelliteBackhaul([]factory.SatelliteBackhaul{
		{Category: models.SatelliteBackhaulCategory_GEO, PlmnId: plmn, GnbIds: []string{"000102"}},
	})

	testCases := []struct {
		name string
		ran  *amf_context.AmfRan
		want models.SatelliteBackhaulCategory
	}{
		{
			"gNB with a configured category", &amf_context.AmfRan{RanId: &models.GlobalRanNodeId{
				PlmnId: plmn, GNbId: &models.GNbId{BitLength: 24, GNBValue: "000102"},
			}},
			models.SatelliteBackhaulCategory_GEO,
		},
		{"gNB without a configured category", &amf_context.AmfRan{RanId: &models.GlobalRanNodeId{
			PlmnId: plmn, GNbId: &models.GNbId{BitLength: 24, GNBValue: "ffffff"},
		}}, ""},
		{"RAN node without an ID", &amf_context.AmfRan{}, ""},
		{"no RAN", nil, ""},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ue := &amf_context.AmfUe{RanUe: map[models.AccessType]*amf_context.RanUe{
				models.AccessType_3_GPP_ACCESS: {Ran: tc.ran},
			}}
			smContext := amf_context.NewSmContext(5)
			smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)

			data := (&nsmfService{}).buildCreateSmContextRequest(ue, smContext, nil)
			require.Equal(t, tc.want, data.SatelliteBackhaulCat)
		})
	}

	t.Run("UE without a RAN UE", func(t *testing.T) {
		smContext := amf_context.NewSmContext(5)
		smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
		data := (&nsmfService{}).buildCreateSmContextRequest(&amf_context.AmfUe{}, smContext, nil)
		require.Empty(t, data.SatelliteBackhaulCat)
	})
}
