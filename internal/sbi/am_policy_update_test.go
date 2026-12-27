package sbi

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

func TestAMPolicyUpdateTriggerPresence(t *testing.T) {
	const prefix = `{"resourceUri":"https://pcf.example/policies/1",`
	for _, tc := range []struct {
		name    string
		body    string
		present bool
		want    []models.Pcf_AMPolCtrl_RequestTrigger
	}{
		{"omitted", `"rfsp":3}`, false, nil},
		{"explicit null", `"triggers":null}`, true, nil},
		{
			name:    "replacement",
			body:    `"triggers":["LOC_CH"]}`,
			present: true,
			want:    []models.Pcf_AMPolCtrl_RequestTrigger{models.Pcf_AMPolCtrl_RequestTrigger_LOC_CH},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var update models.Pcf_AMPolCtrl_PolicyUpdate
			present, err := decodeAMPolicyUpdate([]byte(prefix+tc.body), &update)
			require.NoError(t, err)
			require.Equal(t, tc.present, present)
			require.Equal(t, tc.want, update.Triggers)
		})
	}
}
