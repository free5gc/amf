package context

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

func TestCopyDataFromUeContextModelLocationChange(t *testing.T) {
	ue := &AmfUe{}
	ue.CopyDataFromUeContextModel(&models.Amf_Comm_UeContext{
		AmPolicyReqTriggerList: []models.Amf_Comm_PolicyReqTrigger{
			models.Amf_Comm_PolicyReqTrigger_LOCATION_CHANGE,
			models.Amf_Comm_PolicyReqTrigger_PRA_CHANGE,
		},
	})
	require.True(t, ue.RequestTriggerLocationChange)
	require.Contains(t, ue.AmPolicyAssociation.Triggers, models.Pcf_AMPolCtrl_RequestTrigger_LOC_CH)

	ue.CopyDataFromUeContextModel(&models.Amf_Comm_UeContext{
		AmPolicyReqTriggerList: []models.Amf_Comm_PolicyReqTrigger{models.Amf_Comm_PolicyReqTrigger_PRA_CHANGE},
	})
	require.False(t, ue.RequestTriggerLocationChange)
	require.Equal(t, []models.Pcf_AMPolCtrl_RequestTrigger{models.Pcf_AMPolCtrl_RequestTrigger_PRA_CH},
		ue.AmPolicyAssociation.Triggers)
}
