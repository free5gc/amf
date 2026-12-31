package processor

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestCreateUEContextRestrictedRatList(t *testing.T) {
	const supi = "imsi-208930000001676"
	self := context.GetSelf()
	saved := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
	t.Cleanup(func() { self.ServedGuamiList = saved })
	restricted := []models.RatType{models.RatType_WLAN, models.RatType_EUTRA}
	data := &models.Amf_Comm_UeContextCreateData{
		UeContext: &models.Amf_Comm_UeContext{Supi: supi, RestrictedRatList: restricted},
		TargetId: &models.Amf_Comm_NgRanTargetId{
			RanNodeId: &models.GlobalRanNodeId{},
			Tai:       &models.Tai{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}},
		},
		SourceToTargetData: &models.Amf_Comm_N2InfoContent{},
		PduSessionList:     []models.Amf_Comm_N2SmInformation{{PduSessionId: 1}},
		N2NotifyUri:        "http://amf.example.org/notify",
	}
	_, failure := new(Processor).CreateUEContextProcedure(supi, models.CreateUEContextRequestBody{JsonData: data})
	require.Nil(t, failure)
	ue, ok := self.AmfUeFindBySupi(supi)
	require.True(t, ok)
	t.Cleanup(ue.Remove)
	require.Empty(t, ue.RatType)
	require.NotNil(t, ue.AccessAndMobilitySubscriptionData)
	require.Equal(t, restricted, ue.AccessAndMobilitySubscriptionData.RatRestrictions)
}
