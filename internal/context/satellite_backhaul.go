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

// SetSatelliteBackhaulCat keeps the satellite backhaul category signaled to the SMF.
func (c *SmContext) SetSatelliteBackhaulCat(category models.SatelliteBackhaulCategory) {
	if category == models.SatelliteBackhaulCategory_NON_SATELLITE {
		category = ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.satBackhaulCat = category
}

// SatelliteBackhaulChange returns the satellite backhaul category to report to the SMF when the user plane is
// activated at a RAN node whose backhaul differs from what the SMF was told: its category, or non-satellite
// when it was told of a satellite backhaul (TS 23.501 clause 5.43.4). It is "" if there is nothing to report.
func (c *SmContext) SatelliteBackhaulChange() models.SatelliteBackhaulCategory {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.activatingRan == nil {
		return ""
	}
	current := GetSelf().SatelliteBackhaulCategory(c.activatingRan.RanId)
	switch current {
	case c.satBackhaulCat:
		return ""
	case "":
		return models.SatelliteBackhaulCategory_NON_SATELLITE
	default:
		return current
	}
}
