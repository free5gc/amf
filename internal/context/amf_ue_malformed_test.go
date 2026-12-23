package context

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

// A UE context transferred from another AMF may omit nested pointers the copy
// expects. The copy must not dereference them.
func TestCopyDataFromUeContextModelMalformed(t *testing.T) {
	t.Run("seafData without ngKsi", func(t *testing.T) {
		ue := new(AmfUe)
		ue.init()

		require.NotPanics(t, func() {
			ue.CopyDataFromUeContextModel(&models.Amf_Comm_UeContext{
				Supi:     "imsi-208930000009111",
				SeafData: &models.Amf_Comm_SeafData{},
			})
		})
	})

	t.Run("sessionContextList entry without sNssai", func(t *testing.T) {
		ue := new(AmfUe)
		ue.init()

		require.NotPanics(t, func() {
			ue.CopyDataFromUeContextModel(&models.Amf_Comm_UeContext{
				Supi: "imsi-208930000009112",
				SessionContextList: []models.Amf_Comm_PduSessionContext{
					{PduSessionId: 1, SmContextRef: "x"},
				},
			})
		})
		_, ok := ue.SmContextFindByPDUSessionID(1)
		require.False(t, ok, "session context without an SNssai was stored")
	})
}
