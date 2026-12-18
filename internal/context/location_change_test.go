package context

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

func TestPendingLocationChange(t *testing.T) {
	ue := new(AmfUe)
	ran := new(RanUe)
	ran.SetAmfUe(ue)
	move := func(tac string) {
		ran.Tai.Tac = tac
		ran.Location.NrLocation = &models.NrLocation{Tai: &ran.Tai}
		ran.syncAmfUeLocation()
	}

	move("000001")
	first, seq := ue.PendingLocationChange()
	require.NotNil(t, first)
	// A failed request has no acknowledgement. The same change is still pending.
	retry, retrySeq := ue.PendingLocationChange()
	require.Equal(t, first, retry)
	require.Equal(t, seq, retrySeq)

	move("000002")
	ue.AcknowledgeLocationChange(retrySeq)
	require.Equal(t, "000001", retry.NrLocation.Tai.Tac)
	next, nextSeq := ue.PendingLocationChange()
	require.NotNil(t, next)
	require.Equal(t, "000002", next.NrLocation.Tai.Tac)

	ue.AcknowledgeLocationChange(nextSeq)
	pending, _ := ue.PendingLocationChange()
	require.Nil(t, pending)
}
