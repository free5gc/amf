package message

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/openapi/models"
)

func TestPagingTimeoutPreservesReplacement(t *testing.T) {
	const access = models.AccessType_3_GPP_ACCESS
	self := context.GetSelf()
	prev := self.ServedGuamiList
	defer func() { self.ServedGuamiList = prev }()
	self.ServedGuamiList = []models.Guami{{
		PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"},
		AmfId:  "cafe00",
	}}
	ue := self.NewAmfUe("imsi-208930000007489")
	defer self.UePool.Delete(ue.Supi)

	old := &context.N1N2Message{
		Status:      models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
		ResourceUri: "/messages/A",
	}
	old.Request.JsonData = &models.Amf_Comm_N1N2MessageTransferReqData{
		N1n2FailureTxfNotifURI: "https://smf.example/failure",
	}
	next := &context.N1N2Message{ResourceUri: "/messages/B"}
	ue.N1N2Message = old
	ue.SetOnGoing(access, &context.OnGoing{Procedure: context.OnGoingProcedurePaging, Ppi: 5})

	calls := 0
	notify := func(uri, resource string, cause models.Amf_Comm_N1N2MessageTransferCause) bool {
		calls++
		require.Equal(t, old.Request.JsonData.N1n2FailureTxfNotifURI, uri)
		require.Equal(t, old.ResourceUri, resource)
		require.Equal(t, models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING, cause)
		// Simulate B taking over before the HTTP response for A arrives.
		require.True(t, ue.Lock.TryLock())
		defer ue.Lock.Unlock()
		require.Equal(t, context.OnGoingProcedureNothing, ue.OnGoing(access).Procedure)
		ue.N1N2Message = next
		ue.SetOnGoing(access, &context.OnGoing{Procedure: context.OnGoingProcedurePaging, Ppi: 2})
		return true
	}
	finishPaging(ue, old, notify)
	// A callback that starts after B took over must also do nothing.
	finishPaging(ue, old, notify)
	require.Equal(t, 1, calls)
	require.Same(t, next, ue.N1N2Message)
	require.Equal(t, context.OnGoingProcedurePaging, ue.OnGoing(access).Procedure)
	require.Equal(t, int32(2), ue.OnGoing(access).Ppi)
}
