package consumer

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestCreateSmContextUsesAccessRat(t *testing.T) {
	self := amf_context.GetSelf()
	saved := self.ServedGuamiList
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}}}
	t.Cleanup(func() { self.ServedGuamiList = saved })

	ue := self.NewAmfUe("imsi-208930000001677")
	t.Cleanup(ue.Remove)
	ue.RatType[models.AccessType_3_GPP_ACCESS] = models.RatType_NR
	ue.RatType[models.AccessType_NON_3_GPP_ACCESS] = models.RatType_VIRTUAL
	sm := amf_context.NewSmContext(1)
	service := new(nsmfService)
	sm.SetAccessType(models.AccessType_3_GPP_ACCESS)
	require.Equal(t, models.RatType_NR, service.buildCreateSmContextRequest(ue, sm, nil).RatType)
	sm.SetAccessType(models.AccessType_NON_3_GPP_ACCESS)
	require.Equal(t, models.RatType_VIRTUAL, service.buildCreateSmContextRequest(ue, sm, nil).RatType)
}
