package processor

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
)

func TestN1NotifyMissingBinary(t *testing.T) {
	for _, part := range []*multipart.RelatedContent{nil, {}, {Content: []byte{}}} {
		pd := new(Processor).N1MessageNotifyProcedure(models.N1MessageNotifyRequestBody{
			JsonData:            &models.Amf_Comm_N1MessageNotification{},
			BinaryDataN1Message: part,
		})
		require.NotNil(t, pd)
		require.EqualValues(t, http.StatusBadRequest, pd.Status)
		require.Equal(t, "MANDATORY_IE_MISSING", pd.Cause)
		require.Contains(t, pd.Detail, "binaryDataN1Message")
	}
}
