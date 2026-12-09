package message

import (
	"fmt"
	"io"

	"github.com/free5gc/amf/internal/context"
	ngapType "github.com/free5gc/ngap/ie"
)

// SendRetiredUEContextReleaseCommand requires no G/L/R/T. The ticket comes only
// from successful local retirement. The S lease prevents ID reuse during Write;
// a blocked transport never holds the UE gate. No automatic retries are made.
func SendRetiredUEContextReleaseCommand(ticket *context.RetiredRanUe) (out context.RetiredReleaseOutcome, err error) {
	lease, err := ticket.AcquireRelease()
	if err != nil {
		return out, err
	}
	defer lease.Close()
	identity := ticket.Identity()
	// Build against captured old IDs, never the AmfUe's current access slot.
	old := &context.RanUe{AmfUeNgapId: identity.AmfID, RanUeNgapId: identity.RanID, RanUeNgapIdAssigned: identity.Assigned}
	packet, err := BuildUEContextReleaseCommand(
		old,
		CauseChoiceRadioNetwork,
		ngapType.CauseRadioNetworkPresentReleaseDueToCnDetectedMobility,
	)
	if err != nil {
		return lease.RecordSend(false, err.Error()), err
	}
	lease.BeginSend()
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("retired NGAP write panic: %v", recovered)
		}
		failure := ""
		if err != nil {
			failure = err.Error()
		}
		out = lease.RecordSend(err == nil, failure)
	}()
	if identity.Ran.Conn == nil {
		return out, fmt.Errorf("retired NGAP transport missing")
	}
	n, err := identity.Ran.Conn.Write(packet)
	if err == nil && n != len(packet) {
		err = io.ErrShortWrite
	}
	return out, err
}
