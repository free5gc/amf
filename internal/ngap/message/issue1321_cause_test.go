package message

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
)

// TS 38.413: CN-detected mobility is radioNetwork cause 44, also for N3IWF NGAP.
func TestIssue1321RetirementCauseRoundTrip(t *testing.T) {
	for _, assigned := range []bool{true, false} {
		name := "AMFOnly"
		if assigned {
			name = "AssignedPair"
		}
		t.Run(name, func(t *testing.T) {
			ru := &context.RanUe{AmfUeNgapId: 1321, RanUeNgapId: 42, RanUeNgapIdAssigned: assigned}
			payload, err := BuildUEContextReleaseCommand(
				ru,
				CauseChoiceRadioNetwork,
				ngapType.CauseRadioNetworkPresentReleaseDueToCnDetectedMobility,
			)
			require.NoError(t, err)
			command, ok := decodeMessage(t, payload).(*ngapMessage.UEContextReleaseCommand)
			require.True(t, ok)
			cause, ok := command.Cause.Choice.(*ngapType.CauseRadioNetwork)
			require.True(t, ok)
			require.EqualValues(t, 44, cause.Value)
			if assigned {
				pair, isPair := command.UENGAPIDs.Choice.(*ngapType.UENGAPIDPair)
				require.True(t, isPair)
				require.Equal(t, ru.AmfUeNgapId, pair.AMFUENGAPID.Value)
				require.Equal(t, ru.RanUeNgapId, pair.RANUENGAPID.Value)
			} else {
				id, isID := command.UENGAPIDs.Choice.(*ngapType.AMFUENGAPID)
				require.True(t, isID)
				require.Equal(t, ru.AmfUeNgapId, id.Value)
			}
		})
	}
}
