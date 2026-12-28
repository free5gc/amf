package message

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestBuildIEMobilityRestrictionListServiceAreaTACs(t *testing.T) {
	for _, restriction := range []models.RestrictionType{
		models.RestrictionType_ALLOWED_AREAS,
		models.RestrictionType_NOT_ALLOWED_AREAS,
	} {
		t.Run(string(restriction), func(t *testing.T) {
			res := &models.ServiceAreaRestriction{RestrictionType: restriction}
			ue := &context.AmfUe{
				PlmnId:              models.PlmnId{Mcc: "001", Mnc: "01"},
				AmPolicyAssociation: &models.Pcf_AMPolCtrl_PolicyAssociation{ServAreaRes: res},
				AccessAndMobilitySubscriptionData: &models.Udm_SDM_AccessAndMobilitySubscriptionData{
					RatRestrictions: []models.RatType{models.RatType_NR},
				},
			}

			for _, areas := range [][]models.Area{nil, {}, {{}, {Tacs: []string{}}}} {
				res.Areas = areas
				got := BuildIEMobilityRestrictionList(ue)
				require.Nil(t, got.ServiceAreaInformation)
				require.NotNil(t, got.ServingPLMN)
				require.NotNil(t, got.RATRestrictions)
				require.Len(t, got.RATRestrictions.List, 1)
			}

			res.Areas = []models.Area{{}, {Tacs: []string{"010203"}}}
			got := BuildIEMobilityRestrictionList(ue)
			require.NotNil(t, got.ServiceAreaInformation)
			require.Len(t, got.ServiceAreaInformation.List, 1)
			item := got.ServiceAreaInformation.List[0]
			if restriction == models.RestrictionType_ALLOWED_AREAS {
				require.Nil(t, item.NotAllowedTACs)
				require.NotNil(t, item.AllowedTACs)
				require.Len(t, item.AllowedTACs.List, 1)
				require.Equal(t, []byte{1, 2, 3}, []byte(item.AllowedTACs.List[0].Value))
			} else {
				require.Nil(t, item.AllowedTACs)
				require.NotNil(t, item.NotAllowedTACs)
				require.Len(t, item.NotAllowedTACs.List, 1)
				require.Equal(t, []byte{1, 2, 3}, []byte(item.NotAllowedTACs.List[0].Value))
			}
		})
	}
}
