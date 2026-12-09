package nas

import (
	"errors"
	"fmt"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/gmm"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

// Dispatch is for callers not already owning G. NAS uses DispatchLocked.
func Dispatch(ue *context.AmfUe, accessType models.AccessType, procedureCode int64, msg message.Message) error {
	if ue == nil {
		return errors.New("nil UE")
	}
	ue.RegistrationMu.Lock()
	defer ue.RegistrationMu.Unlock()
	return DispatchLocked(ue, accessType, procedureCode, msg)
}

// DispatchLocked requires G, no UE Lock. It never bypasses NAS decode/security.
func DispatchLocked(ue *context.AmfUe, accessType models.AccessType, procedureCode int64, msg message.Message) error {
	if !ue.AccessAdmitted(accessType) {
		return errors.New("access admission closed")
	}
	if msg == nil {
		return errors.New("GMM message is nil")
	}
	if msg.ExtendedProtocolDiscriminator() != message.Epd5GSMobilityMgmtMsg {
		return errors.New("GSM Message should include in GMM Message")
	}

	if ue.State[accessType] == nil {
		return fmt.Errorf("UE State is empty (accessType=%q). Can't send GSM Message", accessType)
	}

	return gmm.GmmFSM.SendEvent(ue.State[accessType], gmm.GmmMessageEvent, fsm.ArgsType{
		gmm.ArgAmfUe:              ue,
		gmm.ArgRegistrationLocked: ue,
		gmm.ArgAccessType:         accessType,
		gmm.ArgNASMessage:         msg,
		gmm.ArgProcedureCode:      procedureCode,
	}, logger.GmmLog)
}
