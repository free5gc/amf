package context

import (
	"testing"

	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

func nrNTNTAIInformationExtIEs(plmn aper.OctetString, tac aper.OctetString) ie.UserLocationInformationNRExtIEs {
	return ie.UserLocationInformationNRExtIEs{
		Id:          &ie.ProtocolExtensionID{Value: 287},
		Criticality: &ie.Criticality{Value: aper.Enumerated(0)},
		NRNTNTAIInformation: &ie.NRNTNTAIInformation{
			ServingPLMN:    &ie.PLMNIdentity{Value: plmn},
			TACListInNRNTN: &ie.TACListInNRNTN{List: []ie.TAC{{Value: tac}}},
		},
	}
}

func TestUpdateLocationStoresNRNTNTAIInformation(t *testing.T) {
	ranUe := &RanUe{Log: logger.NgapLog}
	plmn := aper.OctetString{0x02, 0xf8, 0x39}
	tac := aper.OctetString{0x00, 0x00, 0x01}
	location := &ie.UserLocationInformation{Choice: &ie.UserLocationInformationNR{
		NRCGI: &ie.NRCGI{
			PLMNIdentity:   &ie.PLMNIdentity{Value: plmn},
			NRCellIdentity: &ie.NRCellIdentity{Value: aper.BitString{Bytes: []byte{0, 0, 0, 0, 0x10}, BitLength: 36}},
		},
		TAI: &ie.TAI{PLMNIdentity: &ie.PLMNIdentity{Value: plmn}, TAC: &ie.TAC{Value: tac}},
		IEExtensions: &ie.ProtocolExtensionContainerUserLocationInformationNRExtIEs{
			List: []ie.UserLocationInformationNRExtIEs{nrNTNTAIInformationExtIEs(plmn, tac)},
		},
	}}

	ranUe.UpdateLocation(location)

	if ranUe.NRNTNTAIInformation == nil {
		t.Fatal("NRNTNTAIInformation not stored on RanUe")
	}
	if len(ranUe.NRNTNTAIInformation.TACListInNRNTN.List) != 1 ||
		string(ranUe.NRNTNTAIInformation.TACListInNRNTN.List[0].Value) != string(tac) {
		t.Fatalf("unexpected TACListInNRNTN: %+v", ranUe.NRNTNTAIInformation.TACListInNRNTN)
	}
}

func TestUpdateLocationWithoutNRNTNTAIInformationLeavesItNil(t *testing.T) {
	ranUe := &RanUe{Log: logger.NgapLog}
	plmn := aper.OctetString{0x02, 0xf8, 0x39}
	location := &ie.UserLocationInformation{Choice: &ie.UserLocationInformationNR{
		NRCGI: &ie.NRCGI{
			PLMNIdentity:   &ie.PLMNIdentity{Value: plmn},
			NRCellIdentity: &ie.NRCellIdentity{Value: aper.BitString{Bytes: []byte{0, 0, 0, 0, 0x10}, BitLength: 36}},
		},
		TAI: &ie.TAI{PLMNIdentity: &ie.PLMNIdentity{Value: plmn}, TAC: &ie.TAC{Value: aper.OctetString{0, 0, 1}}},
	}}

	ranUe.UpdateLocation(location)

	if ranUe.NRNTNTAIInformation != nil {
		t.Fatalf("expected no NRNTNTAIInformation, got %+v", ranUe.NRNTNTAIInformation)
	}
}

// TestUpdateLocationDecodesNRNTNTAIInformationFromWireBytes proves AMF's decode path
// receives the extension from a real marshaled InitialUEMessage, not just a hand-built
// struct: it round-trips an InitialUEMessage containing the extension through ngap's own
// MarshalBinary and message.Parse (the NGAP-PDU-level decode, matching how AMF receives
// messages off the wire) before handing the result to UpdateLocation.
func TestUpdateLocationDecodesNRNTNTAIInformationFromWireBytes(t *testing.T) {
	plmn := aper.OctetString{0x02, 0xf8, 0x39}
	tac := aper.OctetString{0x00, 0x00, 0x01}
	original := &message.InitialUEMessage{
		RANUENGAPID: &ie.RANUENGAPID{Value: 1},
		NASPDU:      &ie.NASPDU{Value: aper.OctetString{0x7e, 0x00, 0x41}},
		UserLocationInformation: &ie.UserLocationInformation{
			Choice: &ie.UserLocationInformationNR{
				NRCGI: &ie.NRCGI{
					PLMNIdentity:   &ie.PLMNIdentity{Value: plmn},
					NRCellIdentity: &ie.NRCellIdentity{Value: aper.BitString{Bytes: []byte{0, 0, 0, 0, 0x10}, BitLength: 36}},
				},
				TAI: &ie.TAI{PLMNIdentity: &ie.PLMNIdentity{Value: plmn}, TAC: &ie.TAC{Value: tac}},
				IEExtensions: &ie.ProtocolExtensionContainerUserLocationInformationNRExtIEs{
					List: []ie.UserLocationInformationNRExtIEs{nrNTNTAIInformationExtIEs(plmn, tac)},
				},
			},
		},
		RRCEstablishmentCause: &ie.RRCEstablishmentCause{Value: aper.Enumerated(3)},
	}

	encoded, err := original.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary failed: %v", err)
	}

	parsed, err := message.Parse(encoded)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	decoded, ok := parsed.(*message.InitialUEMessage)
	if !ok {
		t.Fatalf("Parse returned %T, want *message.InitialUEMessage", parsed)
	}

	ranUe := &RanUe{Log: logger.NgapLog}
	ranUe.UpdateLocation(decoded.UserLocationInformation)

	if ranUe.NRNTNTAIInformation == nil {
		t.Fatal("NRNTNTAIInformation not recovered from wire bytes")
	}
	if len(ranUe.NRNTNTAIInformation.TACListInNRNTN.List) != 1 ||
		string(ranUe.NRNTNTAIInformation.TACListInNRNTN.List[0].Value) != string(tac) {
		t.Fatalf("unexpected TACListInNRNTN after round-trip: %+v", ranUe.NRNTNTAIInformation.TACListInNRNTN)
	}
}

// NR-NTN TAI information describes the location it came with: a later location without it does not keep it.
func TestUpdateLocationClearsStaleNRNTNTAIInformation(t *testing.T) {
	ranUe := &RanUe{Log: logger.NgapLog}
	plmn := aper.OctetString{0x02, 0xf8, 0x39}
	tac := aper.OctetString{0x00, 0x00, 0x01}
	nr := &ie.UserLocationInformationNR{
		NRCGI: &ie.NRCGI{
			PLMNIdentity:   &ie.PLMNIdentity{Value: plmn},
			NRCellIdentity: &ie.NRCellIdentity{Value: aper.BitString{Bytes: []byte{0, 0, 0, 0, 0x10}, BitLength: 36}},
		},
		TAI: &ie.TAI{PLMNIdentity: &ie.PLMNIdentity{Value: plmn}, TAC: &ie.TAC{Value: tac}},
		IEExtensions: &ie.ProtocolExtensionContainerUserLocationInformationNRExtIEs{
			List: []ie.UserLocationInformationNRExtIEs{nrNTNTAIInformationExtIEs(plmn, tac)},
		},
	}
	ranUe.UpdateLocation(&ie.UserLocationInformation{Choice: nr})
	if ranUe.NRNTNTAIInformation == nil {
		t.Fatal("NRNTNTAIInformation not stored on RanUe")
	}

	nr.IEExtensions = nil
	ranUe.UpdateLocation(&ie.UserLocationInformation{Choice: nr})
	if ranUe.NRNTNTAIInformation != nil {
		t.Errorf("NRNTNTAIInformation = %+v, want it cleared", ranUe.NRNTNTAIInformation)
	}
}
