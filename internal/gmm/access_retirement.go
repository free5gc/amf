package gmm

import (
	"fmt"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

const (
	argUdmAccessRetirement   = "UDM access retirement callback"
	argAccessRetirementError = "UDM access retirement error"
)

func isUdmAccessRetirement(args fsm.ArgsType) bool { return args[argUdmAccessRetirement] == true }

// RetireAccessLocked performs LOCAL retirement only. Caller owns G, holds no
// UE Lock/R/T, and has a private/quiescent context or fully integrated admission
// (Phase4D). The callback fence must already be enabled under its own contract.
// Snapshot SM pointers are retained for later conditional remote release; errors
// or LocalComplete=false prohibit any inference that full UE cleanup is safe.
func RetireAccessLocked(ue *context.AmfUe, access models.AccessType) (context.AccessRetirementSnapshot, error) {
	if ue == nil {
		return context.AccessRetirementSnapshot{}, fmt.Errorf("nil UE")
	}
	ue.Lock.Lock()
	defer ue.Lock.Unlock()
	state := ue.State[access]
	if context.AccessMaskFor(access) == 0 || state == nil {
		return context.AccessRetirementSnapshot{}, fmt.Errorf("invalid target access/state")
	}
	switch state.Current() {
	case context.Registered,
		context.Authentication,
		context.SecurityMode,
		context.ContextSetup,
		context.DeregistrationInitiated,
		context.Deregistered:
	default:
		return context.AccessRetirementSnapshot{}, fmt.Errorf("unsupported target state %s", state.Current())
	}
	snapshot, err := ue.BeginAccessRetirementLocked(access)
	if err != nil {
		return snapshot, err
	}
	if !state.Is(context.Deregistered) {
		args := fsm.ArgsType{ArgAmfUe: ue, ArgAccessType: access}
		if err = GmmFSM.SendEvent(state, UdmAccessRetireEvent, args, logger.GmmLog); err != nil {
			return snapshot, err
		}
		if entryErr, ok := args[argAccessRetirementError].(error); ok {
			return snapshot, entryErr
		}
	} else if err = ue.ClearOwnedRegistrationData(access); err != nil {
		return snapshot, err
	}
	if err = ue.FinishAccessRetirementLocked(&snapshot); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}
