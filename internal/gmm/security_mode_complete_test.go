package gmm

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/nas/ie"
	nasMessage "github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

func TestSecurityModeCompleteInitialNASRetransmission(t *testing.T) {
	for _, tc := range []struct {
		name      string
		requested bool
		attached  bool
		wantFail  bool
	}{
		{name: "missing requested container", requested: true, wantFail: true},
		{name: "requested container received", requested: true, attached: true},
		{name: "no retransmission requested"},
		{name: "unsolicited container received", attached: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ue, _ := registeringUe(t, context.SecurityMode)
			// Stop at ContextSetup entry without starting downstream registration procedures.
			ue.RegistrationType5GS = 0
			ue.RetransmissionOfInitialNASMsg = tc.requested
			ue.T3560, _ = runningTimer(t)
			t.Cleanup(ue.StopT3560)

			original := ue.RegistrationRequest
			complete := &nasMessage.SecModeComplete{}
			if tc.attached {
				contents, err := hex.DecodeString(otherRegistrationRequestByGuti)
				require.NoError(t, err)
				complete.NASMsgCntr = &ie.NASMsgCntr{Contents: contents}
			}

			sendGmmMessage(t, ue, complete)

			state := ue.State[models.AccessType_3_GPP_ACCESS]
			require.Nil(t, ue.T3560)
			if tc.wantFail {
				require.True(t, state.Is(context.Deregistered), "GMM state is %s", state.Current())
				require.Nil(t, ue.RegistrationRequest)
				require.False(t, ue.RetransmissionOfInitialNASMsg)
				return
			}
			require.True(t, state.Is(context.ContextSetup), "GMM state is %s", state.Current())
			if tc.attached {
				require.Equal(t, registrationRequest(t, otherRegistrationRequestByGuti), ue.RegistrationRequest)
			} else {
				require.Same(t, original, ue.RegistrationRequest)
			}
		})
	}
}
