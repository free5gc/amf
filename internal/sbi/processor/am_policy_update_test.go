package processor

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestAMPolicyUpdateTriggers(t *testing.T) {
	const (
		loc = models.Pcf_AMPolCtrl_RequestTrigger_LOC_CH
		pra = models.Pcf_AMPolCtrl_RequestTrigger_PRA_CH
	)
	ue := &context.AmfUe{
		AmPolicyAssociation: &models.Pcf_AMPolCtrl_PolicyAssociation{
			Triggers: []models.Pcf_AMPolCtrl_RequestTrigger{loc, pra},
			Rfsp:     2,
		},
		RequestTriggerLocationChange: true,
	}

	// Partial updates must preserve both the list and the location flag.
	applyAMPolicyUpdate(ue, &models.Pcf_AMPolCtrl_PolicyUpdate{Rfsp: 3}, false)
	require.Equal(t, int32(3), ue.AmPolicyAssociation.Rfsp)
	require.Equal(t, []models.Pcf_AMPolCtrl_RequestTrigger{loc, pra}, ue.AmPolicyAssociation.Triggers)
	require.True(t, ue.RequestTriggerLocationChange)

	area := &models.ServiceAreaRestriction{}
	applyAMPolicyUpdate(ue, &models.Pcf_AMPolCtrl_PolicyUpdate{ServAreaRes: area}, false)
	require.Same(t, area, ue.AmPolicyAssociation.ServAreaRes)
	require.Equal(t, []models.Pcf_AMPolCtrl_RequestTrigger{loc, pra}, ue.AmPolicyAssociation.Triggers)
	require.True(t, ue.RequestTriggerLocationChange)

	// A supplied list replaces all previous triggers.
	applyAMPolicyUpdate(ue, &models.Pcf_AMPolCtrl_PolicyUpdate{
		Triggers: []models.Pcf_AMPolCtrl_RequestTrigger{pra},
	}, true)
	require.Equal(t, []models.Pcf_AMPolCtrl_RequestTrigger{pra}, ue.AmPolicyAssociation.Triggers)
	require.False(t, ue.RequestTriggerLocationChange)

	applyAMPolicyUpdate(ue, &models.Pcf_AMPolCtrl_PolicyUpdate{
		Triggers: []models.Pcf_AMPolCtrl_RequestTrigger{pra, loc},
	}, true)
	require.Equal(t, []models.Pcf_AMPolCtrl_RequestTrigger{pra, loc}, ue.AmPolicyAssociation.Triggers)
	require.True(t, ue.RequestTriggerLocationChange)

	// Explicit null removes all triggers.
	applyAMPolicyUpdate(ue, &models.Pcf_AMPolCtrl_PolicyUpdate{}, true)
	require.Nil(t, ue.AmPolicyAssociation.Triggers)
	require.False(t, ue.RequestTriggerLocationChange)
	require.Equal(t, int32(3), ue.AmPolicyAssociation.Rfsp)
}
