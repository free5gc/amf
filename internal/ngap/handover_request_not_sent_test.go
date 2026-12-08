package ngap

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	"github.com/free5gc/ngap/aper"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
)

// failingConn is an NG association whose every send fails.
type failingConn struct {
	ngaptesting.SctpConnStub
}

func (*failingConn) Write([]byte) (int, error) {
	return 0, errors.New("SCTP send failed")
}

// requireHandoverPreparationFailed checks the answer to a HANDOVER REQUIRED whose HANDOVER REQUEST was not sent
// (TS 38.413 8.4.1.3): a HANDOVER PREPARATION FAILURE to the source, the handover prepared at the SMF canceled, and
// the UE no longer in an N2 handover.
func requireHandoverPreparationFailed(t *testing.T, e *hoTestEnv) {
	t.Helper()
	hoRequireSent(t, e.srcConn, "source not answered", "HandoverPreparationFailure")
	m, err := ngapMessage.Parse(e.srcConn.MsgList[0])
	require.NoError(t, err)
	failure, ok := m.(*ngapMessage.HandoverPreparationFailure)
	require.True(t, ok)
	require.Equal(t, &ngapType.Cause{Choice: &ngapType.CauseRadioNetwork{
		Value: ngapType.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem,
	}}, failure.Cause)
	e.smf.requireRequests(t, 0, "handover preparation not canceled at the SMF",
		"PREPARING/HANDOVER_REQUIRED", hoStateCanceled)
	require.Equal(t, amf_context.OnGoingProcedureNothing, e.amfUe.OnGoing(hoTestAnType).Procedure)
	require.Nil(t, e.src.TargetUe)
}

func ranUePoolSize() int {
	n := 0
	amf_context.GetSelf().RanUePool.Range(func(_, _ any) bool {
		n++
		return true
	})
	return n
}

// The AMF cannot build a HANDOVER REQUEST, before or after it created the target RanUe.
func TestHandoverRequestNotBuiltFailsThePreparation(t *testing.T) {
	for name, spoil := range map[string]func(*hoTestEnv, *ngapMessage.HandoverRequired){
		"empty transparent container, before": func(_ *hoTestEnv, msg *ngapMessage.HandoverRequired) {
			msg.SourceToTargetTransparentContainer.Value = aper.OctetString{}
		},
		"no subscribed UE-AMBR, after": func(e *hoTestEnv, _ *ngapMessage.HandoverRequired) {
			e.amfUe.AccessAndMobilitySubscriptionData.SubscribedUeAmbr = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newHoTestEnv(t, false)
			msg := newHoTestHandoverRequired(e.src)
			spoil(e, msg)
			ranUes := ranUePoolSize()

			dispatchMain(e.srcRan, msg, nil)

			requireHandoverPreparationFailed(t, e)
			hoRequireSent(t, e.tgtConn, "target contacted")
			require.Equal(t, ranUes, ranUePoolSize(), "target RanUe left in the pool")
		})
	}
}

// The HANDOVER REQUEST cannot be sent to the target: the target RanUe the AMF created for it goes too.
func TestHandoverRequestSendFailureFailsThePreparation(t *testing.T) {
	e := newHoTestEnv(t, false)
	e.tgtRan.Conn = &failingConn{}
	ranUes := ranUePoolSize()

	dispatchMain(e.srcRan, newHoTestHandoverRequired(e.src), nil)

	requireHandoverPreparationFailed(t, e)
	require.Equal(t, ranUes, ranUePoolSize(), "target RanUe left in the pool")
}

// A HANDOVER REQUIRED for a UE whose handover is already in preparation does not end that handover.
func TestDuplicateHandoverRequiredKeepsTheHandover(t *testing.T) {
	e := newHoTestEnv(t, true)

	dispatchMain(e.srcRan, newHoTestHandoverRequired(e.src), nil)

	hoRequireSent(t, e.srcConn, "duplicate HANDOVER REQUIRED answered")
	hoRequireSent(t, e.tgtConn, "second HANDOVER REQUEST sent", "HandoverRequest")
	require.Same(t, e.tgt, e.src.TargetUe)
	require.Equal(t, amf_context.OnGoingProcedureN2Handover, e.amfUe.OnGoing(hoTestAnType).Procedure)
}
