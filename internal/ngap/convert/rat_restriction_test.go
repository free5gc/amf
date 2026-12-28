package convert

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

func TestRATRestrictionInformationToNgapBitmap(t *testing.T) {
	for _, tc := range []struct {
		rat  models.RatType
		want byte
	}{
		{models.RatType_EUTRA, 0x80},
		{models.RatType_NR, 0x40},
		{models.RatType_NR_U, 0x20},
	} {
		t.Run(string(tc.rat), func(t *testing.T) {
			got := RATRestrictionInformationToNgap(tc.rat)
			require.EqualValues(t, 8, got.Value.BitLength)
			require.Equal(t, []byte{tc.want}, got.Value.Bytes)
		})
	}
}
