package message

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

// TS 38.413 9.3.1.85: the RAT restrictions of the UE go to the gNB in one item for the serving PLMN, with the bit of
// every restricted RAT set, satellite RATs included.
func TestBuildIEMobilityRestrictionListRatRestrictions(t *testing.T) {
	ue := new(context.AmfUe)
	ue.PlmnId = models.PlmnId{Mcc: "208", Mnc: "93"}
	ue.AccessAndMobilitySubscriptionData = &models.Udm_SDM_AccessAndMobilitySubscriptionData{
		RatRestrictions: []models.RatType{models.RatType_NR_GEO, models.RatType_NR_LEO},
	}

	list := BuildIEMobilityRestrictionList(ue)

	require.NotNil(t, list.RATRestrictions)
	require.Len(t, list.RATRestrictions.List, 1)
	require.Equal(t, []byte{0x14}, list.RATRestrictions.List[0].RATRestrictionInformation.Value.Bytes)
}

func TestBuildIEMobilityRestrictionListWithoutRatRestrictions(t *testing.T) {
	ue := new(context.AmfUe)
	ue.PlmnId = models.PlmnId{Mcc: "208", Mnc: "93"}
	require.Nil(t, BuildIEMobilityRestrictionList(ue).RATRestrictions)
}
