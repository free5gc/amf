package ngap

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
)

func TestHandoverRequestAcknowledgeRejectsOccupiedRanUeNgapID(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   int64
	}{
		{"occupied", 42},
		{"occupied maximum ID", maxRanUeNgapID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHoTestEnv(t, true)
			owner, err := e.tgtRan.NewRanUe(tc.id)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, owner.Remove()) })
			smfBefore := len(e.smf.requests())

			dispatchMain(e.tgtRan, newHoTestAck(e, tc.id, 5), nil)

			require.Same(t, owner, e.tgtRan.RanUeFindByRanUeNgapID(tc.id))
			require.Same(t, e.src, e.amfUe.GetRanUe(hoTestAnType))
			require.Nil(t, e.src.TargetUe)
			require.False(t, e.tgt.HandoverCommandSent)
			require.Equal(t, amf_context.OnGoingProcedureNothing, e.amfUe.OnGoing(hoTestAnType).Procedure)
			e.smf.requireRequests(t, smfBefore, "SMF preparation not canceled", hoStateCanceled)
			hoRequireSent(t, e.srcConn, "source not informed", "HandoverPreparationFailure")
			hoRequireSent(t, e.tgtConn, "target not released", "HandoverRequest", "UEContextReleaseCommand")
			msg, err := ngapMessage.Parse(e.tgtConn.MsgList[1])
			require.NoError(t, err)
			cmd, ok := msg.(*ngapMessage.UEContextReleaseCommand)
			require.True(t, ok)
			require.NotNil(t, cmd.UENGAPIDs)
			require.Equal(t, &ngapType.UENGAPIDPair{
				AMFUENGAPID: &ngapType.AMFUENGAPID{Value: e.tgt.AmfUeNgapId},
				RANUENGAPID: &ngapType.RANUENGAPID{Value: tc.id},
			}, cmd.UENGAPIDs.Choice)

			dispatchMain(e.tgtRan, newHoTestReleaseComplete(e.tgt, tc.id), nil)
			self := amf_context.GetSelf()
			require.Nil(t, self.RanUeFindByAmfUeNgapID(e.tgt.AmfUeNgapId))
			require.Same(t, owner, self.RanUeFindByAmfUeNgapID(owner.AmfUeNgapId))
			require.Same(t, owner, e.tgtRan.RanUeFindByRanUeNgapID(tc.id))
		})
	}
}

// A repeated HANDOVER REQUEST ACKNOWLEDGE with the same AP IDs must not
// remove the prepared target or run the preparation again; the HANDOVER
// NOTIFY that follows completes the handover.
func TestHandoverRequestAcknowledgeExactDuplicateIgnored(t *testing.T) {
	e := newHoTestEnv(t, true)
	dispatchMain(e.tgtRan, newHoTestAck(e, 7, 5), nil)
	hoRequireSent(t, e.srcConn, "no HANDOVER COMMAND", "HandoverCommand")

	dispatchMain(e.tgtRan, newHoTestAck(e, 7, 5), nil)
	hoRequireSent(t, e.tgtConn, "duplicate answered on the target", "HandoverRequest")
	require.Same(t, e.tgt, amf_context.GetSelf().RanUeFindByAmfUeNgapID(e.tgt.AmfUeNgapId), "target removed")
	hoRequireSent(t, e.srcConn, "second HANDOVER COMMAND", "HandoverCommand")
	e.smf.requireRequests(t, 0, "preparation repeated at the SMF",
		"PREPARING/HANDOVER_REQUIRED", "PREPARED/HANDOVER_REQ_ACK")

	dispatchMain(e.tgtRan, newHoTestNotify(e, 7), nil)
	require.Same(t, e.tgt, e.amfUe.RanUe[hoTestAnType], "handover not completed")
}

// TS 38.413 10.6: a second acknowledge carrying a different RAN-UE-NGAP-ID is
// an inconsistent remote AP ID and is still answered with Error Indication.
func TestHandoverRequestAcknowledgeOtherRanUeNgapIDIsAPIDError(t *testing.T) {
	e := newHoTestEnv(t, true)
	dispatchMain(e.tgtRan, newHoTestAck(e, 7, 5), nil)
	dispatchMain(e.tgtRan, newHoTestAck(e, 8, 5), nil)

	hoRequireSent(t, e.tgtConn, "inconsistent RAN-UE-NGAP-ID not reported", "HandoverRequest", "ErrorIndication")
	m, err := ngapMessage.Parse(e.tgtConn.MsgList[1])
	require.NoError(t, err)
	ei, ok := m.(*ngapMessage.ErrorIndication)
	require.True(t, ok)
	require.Equal(t, &ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
		Value: ngapType.CauseRadioNetworkPresentInconsistentRemoteUENGAPID,
	}}, ei.Cause)
	require.Nil(t, amf_context.GetSelf().RanUeFindByAmfUeNgapID(e.tgt.AmfUeNgapId), "target not released locally")
}
