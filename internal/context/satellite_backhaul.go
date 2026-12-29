package context

import (
	"strings"

	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

func satelliteBackhaulKey(plmnID *models.PlmnId, gnbID string) string {
	return plmnID.Mcc + plmnID.Mnc + "-" + strings.ToLower(gnbID)
}

func (context *AMFContext) LoadSatelliteBackhaul(list []factory.SatelliteBackhaul) {
	for _, item := range list {
		for _, gnbID := range item.GnbIds {
			context.SatelliteBackhaulPool[satelliteBackhaulKey(item.PlmnId, gnbID)] = item.Category
		}
	}
}

// SatelliteBackhaulCategory returns the configured satellite backhaul category of the gNB, or "" if
// the AMF is not aware of one.
func (context *AMFContext) SatelliteBackhaulCategory(ranID *models.GlobalRanNodeId) models.SatelliteBackhaulCategory {
	if ranID == nil || ranID.PlmnId == nil || ranID.GNbId == nil {
		return ""
	}
	return context.SatelliteBackhaulPool[satelliteBackhaulKey(ranID.PlmnId, ranID.GNbId.GNBValue)]
}
