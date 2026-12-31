package consumer

import (
	"net/http"
	"testing"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
)

func TestSDMGetAmDataRefreshesGPSI(t *testing.T) {
	c := newTestConsumer(t, newTestAmfContext())
	openapi.InterceptInnerHttp2Client(t, false)
	t.Cleanup(gock.OffAll)

	const old = "msisdn-111"
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"omitted", http.StatusOK, `{}`, ""},
		{"empty", http.StatusOK, `{"gpsis":[]}`, ""},
		{"updated", http.StatusOK, `{"gpsis":["msisdn-222","msisdn-333"]}`, "msisdn-222"},
		{"failed", http.StatusNotFound, `{"status":404,"cause":"USER_NOT_FOUND"}`, old},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue := &amf_context.AmfUe{
				Supi: "imsi-208930000001688", Gpsi: old, NudmSDMUri: "http://127.0.0.3:8000",
				PlmnId: models.PlmnId{Mcc: "208", Mnc: "93"},
			}
			gock.New(ue.NudmSDMUri).Get("/nudm-sdm/v2/" + ue.Supi + "/am-data").
				Reply(tc.status).JSON(tc.body)
			pd, err := c.SDMGetAmData(ue)
			require.True(t, gock.IsDone())
			if tc.status == http.StatusOK {
				require.NoError(t, err)
				require.Nil(t, pd)
			} else {
				require.True(t, err != nil || pd != nil)
			}
			require.Equal(t, tc.want, ue.Gpsi)
		})
	}
}
