package gmm

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestRatRestricted(t *testing.T) {
	newUe := func(rat models.RatType, restrictions ...models.RatType) *context.AmfUe {
		ue := new(context.AmfUe)
		ue.RatType = rat
		if restrictions != nil {
			ue.AccessAndMobilitySubscriptionData = &models.Udm_SDM_AccessAndMobilitySubscriptionData{
				RatRestrictions: restrictions,
			}
		}
		return ue
	}
	tests := []struct {
		name string
		ue   *context.AmfUe
		want bool
	}{
		{"no subscription data", newUe(models.RatType_NR_GEO), false},
		{"no restrictions", newUe(models.RatType_NR_GEO, []models.RatType{}...), false},
		{"GEO restricted, UE on GEO", newUe(models.RatType_NR_GEO, models.RatType_NR_GEO), true},
		{"GEO restricted, UE on LEO", newUe(models.RatType_NR_LEO, models.RatType_NR_GEO), false},
		{"GEO restricted, UE on terrestrial NR", newUe(models.RatType_NR, models.RatType_NR_GEO), false},
		{"NR restricted, UE on terrestrial NR", newUe(models.RatType_NR, models.RatType_NR), true},
		{"NR restricted, UE on GEO", newUe(models.RatType_NR_GEO, models.RatType_NR), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ratRestricted(tt.ue))
		})
	}
}
