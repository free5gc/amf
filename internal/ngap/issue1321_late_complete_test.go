package ngap

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	ngap_message "github.com/free5gc/amf/internal/ngap/message"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

// Existing normal-release ownership is a baseline, not a substitute for the
// Phase 4 retired-release action. Invoke the actual NGAP completion dispatcher.
func TestIssue1321LateNormalCompleteKeepsNewRanUe(t *testing.T) {
	for _, access := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(access), func(t *testing.T) {
			self := amf_context.GetSelf()
			NewAmfContext(self)
			ue := self.NewAmfUe("imsi-208930000001322")
			ue.T3512Value = 0
			t.Cleanup(ue.Remove)
			ran := NewAmfRan(&ngaptesting.SctpConnStub{})
			ran.AnType = access
			old, err := ran.NewRanUe(1)
			require.NoError(t, err)
			ue.AttachRanUe(old)
			ue.State[access].Set(amf_context.Registered)
			ngap_message.SendUEContextReleaseCommand(
				old,
				amf_context.UeContextN2NormalRelease,
				ngap_message.CauseChoiceRadioNetwork,
				ngapType.CauseRadioNetworkPresentReleaseDueToCnDetectedMobility,
			)
			replacement, err := ran.NewRanUe(2)
			require.NoError(t, err)
			ue.AttachRanUe(replacement)
			dispatchMain(
				ran,
				&ngapMessage.UEContextReleaseComplete{
					AMFUENGAPID: &ngapType.AMFUENGAPID{Value: old.AmfUeNgapId},
					RANUENGAPID: &ngapType.RANUENGAPID{Value: old.RanUeNgapId},
				},
				nil,
			)
			require.Same(t, replacement, ue.GetRanUe(access))
			require.Same(t, replacement, self.RanUeFindByAmfUeNgapID(replacement.AmfUeNgapId))
			require.Nil(t, self.RanUeFindByAmfUeNgapID(old.AmfUeNgapId))
			pooled, ok := self.AmfUeFindBySupi(ue.Supi)
			require.True(t, ok)
			require.Same(t, ue, pooled)
		})
	}
}
