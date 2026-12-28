package nas_security

import (
	"errors"
	"fmt"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
)

func Encode(
	ue *context.AmfUe,
	msg message.Message,
	accessType models.AccessType,
	securityHeaderType message.SecHdrType,
) ([]byte, error) {
	return encode(ue, msg, accessType, securityHeaderType, false)
}

// EncodeWithNewSecurityContext protects msg, the initial SECURITY MODE COMMAND, with the new 5G NAS
// security context that it takes into use. Resetting the NAS COUNTs of the new context and taking
// downlink NAS COUNT 0 for msg are one step, so no other message for the UE is protected in between
// under that COUNT (TS 24.501 5.4.2.2).
func EncodeWithNewSecurityContext(
	ue *context.AmfUe,
	msg message.Message,
	accessType models.AccessType,
) ([]byte, error) {
	return encode(ue, msg, accessType, message.SecHdrTypeIntegrityProtectedWithNew5gNasSecCtx, true)
}

func encode(
	ue *context.AmfUe,
	msg message.Message,
	accessType models.AccessType,
	securityHeaderType message.SecHdrType,
	resetCounts bool,
) ([]byte, error) {
	if msg == nil {
		return nil, fmt.Errorf("NAS message is nil")
	}

	if ue == nil || !ue.SecurityContextAvailable {
		if err := validatePlainMessage(msg); err != nil {
			return nil, err
		}
		return message.Marshal(msg, nil, message.SecHdrTypePlainNas)
	}

	if securityHeaderType == message.SecHdrTypePlainNas {
		return nil, fmt.Errorf("NAS message %s cannot be sent plain when security context is available", msg.MsgType())
	}

	switch securityHeaderType {
	case message.SecHdrTypeIntegrityProtected:
		ue.NASLog.Debugln("Security header type: Integrity Protected")
	case message.SecHdrTypeIntegrityProtectedAndCiphered:
		ue.NASLog.Debugln("Security header type: Integrity Protected And Ciphered")
	case message.SecHdrTypeIntegrityProtectedWithNew5gNasSecCtx:
		ue.NASLog.Debugln("Security header type: Integrity Protected With New 5G Security Context")
	case message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx:
		ue.NASLog.Debugln("Security header type: Integrity Protected And Ciphered With New 5G Security Context")
	default:
		return nil, fmt.Errorf("wrong security header type: 0x%0x", securityHeaderType)
	}

	// Taking the downlink COUNT and advancing it is one step, so concurrent encodes for this UE
	// never share a COUNT (TS 24.501 4.4.3.1).
	var payload []byte
	var err error
	ue.WithNASCounts(func(ulCount, dlCount *message.Count) {
		if resetCounts {
			ulCount.Set(0, 0)
			dlCount.Set(0, 0)
		}
		payload, err = message.Marshal(msg, newSecurityContext(ue, accessType), securityHeaderType)
	})
	return payload, err
}

func validatePlainMessage(msg message.Message) error {
	switch msg.MsgType() {
	case message.MsgTypeIdReq:
		identityRequest, ok := msg.(*message.IdReq)
		if !ok || identityRequest.IdType == nil {
			return fmt.Errorf("identity request has no identity type")
		}
		if identityRequest.IdType.IdType != ie.IdType_5GS_SUCI {
			return fmt.Errorf(
				"identity request (%d) requires security, but security context is not available",
				identityRequest.IdType.IdType,
			)
		}
	case message.MsgTypeAuthReq,
		message.MsgTypeAuthResult,
		message.MsgTypeAuthRej,
		message.MsgTypeRegRej,
		message.MsgTypeDeregAcceptUEOrig,
		message.MsgTypeSvcRej:
	default:
		return fmt.Errorf(
			"NAS message type %d requires security, but security context is not available",
			msg.MsgType(),
		)
	}
	return nil
}

/*
Decode accepts either a security-protected 5GS NAS message or a plain 5GS NAS
message as defined by TS 24.501 section 9.1.1. In addition to decoding, it
enforces the AMF-side security-header policy for each uplink procedure.
*/
func Decode(
	ue *context.AmfUe,
	accessType models.AccessType,
	payload []byte,
	initialMessage bool,
) (msg message.Message, integrityProtected bool, err error) {
	if ue == nil {
		return nil, false, fmt.Errorf("amfUe is nil")
	}
	return decode(ue, accessType, payload, initialMessage, true)
}

// VerifyIntegrity runs the checks of Decode against a copy of the uplink NAS COUNT of ue and
// reports whether the message is integrity protected and its MAC verifies. The stored COUNT is
// not changed, so a later Decode of the same message still accepts its COUNT (TS 24.501 4.4.3.2).
func VerifyIntegrity(
	ue *context.AmfUe,
	accessType models.AccessType,
	payload []byte,
	initialMessage bool,
) (bool, error) {
	if ue == nil {
		return false, fmt.Errorf("amfUe is nil")
	}
	_, integrityProtected, err := decode(ue, accessType, payload, initialMessage, false)
	return integrityProtected, err
}

func decode(
	ue *context.AmfUe,
	accessType models.AccessType,
	payload []byte,
	initialMessage bool,
	acceptCount bool,
) (msg message.Message, integrityProtected bool, err error) {
	if len(payload) == 0 {
		return nil, false, fmt.Errorf("NAS payload is empty")
	}
	if len(payload) < 2 {
		return nil, false, fmt.Errorf("NAS payload is too short")
	}

	securityHeaderType := message.GetSecHdrType(payload)
	ue.NASLog.Traceln("securityHeaderType is ", securityHeaderType)

	var parseErr error
	switch {
	case !ue.SecurityContextAvailable:
		msg, parseErr = message.Parse(payload, nil)
	case acceptCount:
		// Estimating the COUNT from the stored one, checking the MAC and storing the accepted
		// COUNT is one step, so a COUNT is not accepted by two concurrent decodes.
		ue.WithNASCounts(func(_, _ *message.Count) {
			msg, parseErr = message.Parse(payload, newSecurityContext(ue, accessType))
		})
	default:
		ulCount, dlCount := ue.NASCounts()
		securityContext := newSecurityContext(ue, accessType)
		securityContext.UplinkCount, securityContext.DownlinkCount = &ulCount, &dlCount
		msg, parseErr = message.Parse(payload, securityContext)
	}
	if parseErr != nil {
		var nasErr *message.Error
		if !errors.As(parseErr, &nasErr) || nasErr.MACFailure == nil || len(nasErr.IEToDoList) != 0 || msg == nil {
			return nil, false, parseErr
		}
		ue.NASLog.Warnf(
			"NAS MAC verification failed(received: 0x%08x, expected: 0x%08x)",
			nasErr.MACFailure.Received,
			nasErr.MACFailure.Expected,
		)
	} else if securityHeaderType != message.SecHdrTypePlainNas {
		integrityProtected = true
	}

	if err = validateUplinkSecurity(
		ue,
		msg,
		securityHeaderType,
		integrityProtected,
		initialMessage,
		secureExchangeEstablished(ue, accessType),
	); err != nil {
		return nil, false, err
	}

	return msg, integrityProtected, nil
}

// secureExchangeEstablished tells whether the secure exchange of NAS messages has been established for the NAS
// signaling connection (TS 24.501 4.4.2.5): it is not while the AMF authenticates the UE or runs the security mode
// control procedure, which the AMF does only when no current 5G NAS security context is in use for the connection.
func secureExchangeEstablished(ue *context.AmfUe, accessType models.AccessType) bool {
	state := ue.State[accessType]
	return state == nil || (!state.Is(context.Authentication) && !state.Is(context.SecurityMode))
}

func validateUplinkSecurity(
	ue *context.AmfUe,
	msg message.Message,
	securityHeaderType message.SecHdrType,
	integrityProtected bool,
	initialMessage bool,
	secureExchange bool,
) error {
	msgTypeText := func() string {
		if msg == nil {
			return "unknown message"
		}
		return fmt.Sprintf("message type %d", msg.MsgType())
	}
	errNoSecurityContext := func() error {
		return fmt.Errorf("UE Security Context is not Available, %s", msgTypeText())
	}
	errWrongSecurityHeader := func() error {
		return fmt.Errorf("wrong security header type: 0x%0x, %s", securityHeaderType, msgTypeText())
	}
	errMacVerificationFailed := func() error {
		return fmt.Errorf("MAC verification failed, %s", msgTypeText())
	}

	if msg == nil {
		return fmt.Errorf("decoded NAS message is nil")
	}

	if msg.ExtendedProtocolDiscriminator() == message.Epd5GSSessMgmtMsg {
		if !ue.SecurityContextAvailable {
			return errNoSecurityContext()
		}
		if securityHeaderType != message.SecHdrTypeIntegrityProtectedAndCiphered {
			return errWrongSecurityHeader()
		}
		if !integrityProtected {
			return errMacVerificationFailed()
		}
		return nil
	}

	// TS 24.501 4.4.4.3: the messages of its list are processed unprotected until the secure exchange is established
	switch msg.MsgType() {
	case message.MsgTypeDeregReqUEOrig, message.MsgTypeRegReq:
		if initialMessage {
			if securityHeaderType == message.SecHdrTypeIntegrityProtectedAndCiphered ||
				securityHeaderType == message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx {
				return errWrongSecurityHeader()
			}
		} else if ue.SecurityContextAvailable && secureExchange {
			if securityHeaderType != message.SecHdrTypeIntegrityProtectedAndCiphered {
				return errWrongSecurityHeader()
			}
			if !integrityProtected {
				return errMacVerificationFailed()
			}
		}
	case message.MsgTypeSvcReq:
		if initialMessage {
			if securityHeaderType != message.SecHdrTypeIntegrityProtected {
				return errWrongSecurityHeader()
			}
		} else {
			if !ue.SecurityContextAvailable {
				return errNoSecurityContext()
			}
			if securityHeaderType != message.SecHdrTypeIntegrityProtectedAndCiphered {
				return errWrongSecurityHeader()
			}
			if !integrityProtected {
				return errMacVerificationFailed()
			}
		}
	case message.MsgTypeIdRsp:
		identityResponse, ok := msg.(*message.IdRsp)
		if !ok || identityResponse.MobileId == nil {
			return fmt.Errorf("identity response has no mobile identity")
		}
		isSUCI := identityResponse.MobileId.TypeOfId == ie.IdType_5GS_SUCI
		if !isSUCI && !ue.SecurityContextAvailable {
			return errNoSecurityContext()
		}
		if ue.SecurityContextAvailable && (!isSUCI || secureExchange) {
			if securityHeaderType != message.SecHdrTypeIntegrityProtectedAndCiphered {
				return errWrongSecurityHeader()
			}
			if !integrityProtected {
				return errMacVerificationFailed()
			}
		}
	case message.MsgTypeAuthRsp,
		message.MsgTypeAuthFailure,
		message.MsgTypeSecModeRej,
		message.MsgTypeDeregAcceptUETerm:
		if ue.SecurityContextAvailable && secureExchange {
			if securityHeaderType != message.SecHdrTypeIntegrityProtectedAndCiphered {
				return errWrongSecurityHeader()
			}
			if !integrityProtected {
				return errMacVerificationFailed()
			}
		}
	case message.MsgTypeSecModeComplete:
		if !ue.SecurityContextAvailable {
			return errNoSecurityContext()
		}
		if securityHeaderType != message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx {
			return errWrongSecurityHeader()
		}
		if !integrityProtected {
			return errMacVerificationFailed()
		}
	default:
		if initialMessage || !secureExchange {
			return fmt.Errorf("%s is not allowed before secure NAS exchange establishment", msgTypeText())
		}
		if !ue.SecurityContextAvailable {
			return errNoSecurityContext()
		}
		if securityHeaderType != message.SecHdrTypeIntegrityProtectedAndCiphered {
			return errWrongSecurityHeader()
		}
		if !integrityProtected {
			return errMacVerificationFailed()
		}
	}

	return nil
}

// DecodePlainNasNoIntegrityCheck decodes a plain or integrity-only NAS message.
// Ciphered messages are rejected because no security context is supplied.
func DecodePlainNasNoIntegrityCheck(payload []byte) (message.Message, error) {
	if len(payload) == 0 {
		return nil, fmt.Errorf("NAS payload is empty")
	}
	if len(payload) < 2 {
		return nil, fmt.Errorf("NAS payload is too short")
	}

	securityHeaderType := message.GetSecHdrType(payload)
	if securityHeaderType == message.SecHdrTypeIntegrityProtectedAndCiphered ||
		securityHeaderType == message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx {
		return nil, fmt.Errorf("NAS payload is ciphered")
	}
	if securityHeaderType != message.SecHdrTypePlainNas {
		if len(payload) < int(message.SecHdrLen) {
			return nil, fmt.Errorf("NAS payload is too short")
		}
		payload = payload[message.SecHdrLen:]
	}

	return message.Parse(payload, nil)
}

// newSecurityContext points at the NAS COUNTs of ue: use it within ue.WithNASCounts.
func newSecurityContext(ue *context.AmfUe, accessType models.AccessType) *message.SecCtx {
	return &message.SecCtx{
		Side:          message.CoreNetworkSide,
		Bearer:        GetBearerType(accessType),
		UplinkCount:   &ue.ULCount,
		DownlinkCount: &ue.DLCount,
		CipheringAlg:  ie.AlgCiphering(ue.CipheringAlg),
		IntegrityAlg:  ie.AlgIntegrity(ue.IntegrityAlg),
		KnasEnc:       ue.KnasEnc,
		KnasInt:       ue.KnasInt,
	}
}

func GetBearerType(accessType models.AccessType) message.BearerType {
	switch accessType {
	case models.AccessType_3_GPP_ACCESS:
		return message.Bearer3GPP
	case models.AccessType_NON_3_GPP_ACCESS:
		return message.BearerNon3GPP
	default:
		return message.OnlyOneBearer
	}
}
