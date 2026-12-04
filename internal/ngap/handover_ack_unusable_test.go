package ngap

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
)

// A HANDOVER REQUEST ACKNOWLEDGE that leaves no PDU session to hand over cancels the handover: the SMF cancels it,
// the target releases the UE context it prepared, and the source can try again.
func TestUnusableHandoverRequestAcknowledgeReleasesTheTarget(t *testing.T) {
	e := newHoTestEnv(t, true)
	smfBefore := len(e.smf.requests())

	dispatchMain(e.tgtRan, newHoTestAck(e, 7, 9), nil) // PDU session 9 does not exist

	hoRequireSent(t, e.srcConn, "source not answered", "HandoverPreparationFailure")
	require.Equal(t, amf_context.OnGoingProcedureNothing, e.amfUe.OnGoing(hoTestAnType).Procedure)
	e.smf.requireRequests(t, smfBefore, "handover not canceled at the SMF", hoStateCanceled)
	hoRequireSent(t, e.tgtConn, "target not released", "HandoverRequest", "UEContextReleaseCommand")
	m, err := ngapMessage.Parse(e.tgtConn.MsgList[1])
	require.NoError(t, err)
	release, ok := m.(*ngapMessage.UEContextReleaseCommand)
	require.True(t, ok)
	require.Equal(t, &ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
		Value: ngapType.CauseRadioNetworkPresentHandoverCancelled,
	}}, release.Cause)
	require.Nil(t, e.src.TargetUe, "target still linked to the source")
	require.Nil(t, e.tgt.GetAmfUe(), "target still attached to the UE")
	require.Same(t, e.src, e.amfUe.RanUe[hoTestAnType])

	dispatchMain(e.srcRan, newHoTestHandoverRequired(e.src), nil)

	hoRequireSent(t, e.tgtConn, "retried HANDOVER REQUIRED not sent to the target",
		"HandoverRequest", "UEContextReleaseCommand", "HandoverRequest")
	require.NotNil(t, e.src.TargetUe)
	require.NotSame(t, e.tgt, e.src.TargetUe)
}

// A HANDOVER CANCEL that crosses that HANDOVER PREPARATION FAILURE finds the handover already ended: the AMF still
// acknowledges it (TS 23.502 4.11.1.2.3 step 6) and releases nothing twice.
func TestHandoverCancelAfterUnusableHandoverRequestAcknowledge(t *testing.T) {
	e := newHoTestEnv(t, true)
	dispatchMain(e.tgtRan, newHoTestAck(e, 7, 9), nil) // PDU session 9 does not exist

	sendHandoverCancel(e)

	hoRequireSent(t, e.srcConn, "cancel not acknowledged", "HandoverPreparationFailure", "HandoverCancelAcknowledge")
	hoRequireSent(t, e.tgtConn, "target released twice", "HandoverRequest", "UEContextReleaseCommand")
}
