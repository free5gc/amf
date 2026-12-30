package convert

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

func TestPLMNIdentityRoundTrip(t *testing.T) {
	for _, plmn := range []models.PlmnId{
		{Mcc: "208", Mnc: "93"},
		{Mcc: "310", Mnc: "260"},
	} {
		t.Run(plmn.Mcc+"-"+plmn.Mnc, func(t *testing.T) {
			require.Equal(t, plmn, PlmnIdToModels(PlmnIdToNgap(plmn)))
		})
	}
}

func TestAMFIDRoundTrip(t *testing.T) {
	region, set, pointer := AmfIdToNgap("cafe00")
	require.Equal(t, "cafe00", AmfIdToModels(region, set, pointer))
}

func TestIPAddressRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		ipv4 string
		ipv6 string
	}{
		{name: "IPv4", ipv4: "192.0.2.1"},
		{name: "IPv6", ipv6: "2001:db8::1"},
		{name: "IPv4 and IPv6", ipv4: "192.0.2.1", ipv6: "2001:db8::1"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotIPv4, gotIPv6 := IPAddressToString(IPAddressToNgap(test.ipv4, test.ipv6))
			require.Equal(t, test.ipv4, gotIPv4)
			require.Equal(t, test.ipv6, gotIPv6)
		})
	}
}

func TestGlobalGNBIDRoundTrip(t *testing.T) {
	ranID := models.GlobalRanNodeId{
		PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"},
		GNbId:  &models.GNbId{BitLength: 24, GNBValue: "000102"},
	}
	encoded, err := RanIDToNgap(ranID)
	require.NoError(t, err)
	require.Equal(t, ranID, RanIdToModels(encoded))
}

func TestTraceDataToNgap(t *testing.T) {
	trace := TraceDataToNgap(models.TraceData{
		TraceRef:                 "20893-010203",
		TraceDepth:               models.TraceDepth_MEDIUM,
		InterfaceList:            "80",
		CollectionEntityIpv4Addr: "192.0.2.1",
		CollectionEntityIpv6Addr: "",
	}, "0405")

	require.NotNil(t, trace.NGRANTraceID)
	require.Equal(t, []byte{0x02, 0xf8, 0x39, 1, 2, 3, 4, 5}, []byte(trace.NGRANTraceID.Value))
	require.NotNil(t, trace.InterfacesToTrace)
	require.NotNil(t, trace.TraceDepth)
	require.NotNil(t, trace.TraceCollectionEntityIPAddress)
}

func satelliteTAItem(rat ...aper.Enumerated) *ie.SupportedTAItem {
	item := &ie.SupportedTAItem{
		TAC: &ie.TAC{Value: aper.OctetString{0x00, 0x00, 0x02}},
		BroadcastPLMNList: &ie.BroadcastPLMNList{List: []ie.BroadcastPLMNItem{{
			PLMNIdentity: &ie.PLMNIdentity{Value: aper.OctetString{0x02, 0xf8, 0x39}},
			TAISliceSupportList: &ie.SliceSupportList{List: []ie.SliceSupportItem{{
				SNSSAI: &ie.SNSSAI{SST: &ie.SST{Value: aper.OctetString{0x01}}},
			}}},
		}}},
	}
	if len(rat) > 0 {
		item.IEExtensions = &ie.ProtocolExtensionContainerSupportedTAItemExtIEs{}
		for _, r := range rat {
			item.IEExtensions.List = append(item.IEExtensions.List, ie.SupportedTAItemExtIEs{
				Id:             &ie.ProtocolExtensionID{Value: ie.ProtocolIEIDRATInformation},
				Criticality:    &ie.Criticality{Value: ie.CriticalityPresentIgnore},
				RATInformation: &ie.RATInformation{Value: r},
			})
		}
	}
	return item
}

func TestSupportedTAItemRatType(t *testing.T) {
	tests := []struct {
		name string
		item *ie.SupportedTAItem
		want models.RatType
	}{
		{"no extensions", satelliteTAItem(), ""},
		{"unlicensed is not a satellite RAT", satelliteTAItem(ie.RATInformationPresentUnlicensed), ""},
		{"NB-IoT is not an NR satellite RAT", satelliteTAItem(ie.RATInformationPresentNbIoT), ""},
		{"LEO", satelliteTAItem(ie.RATInformationPresentNRLEO), models.RatType_NR_LEO},
		{"MEO", satelliteTAItem(ie.RATInformationPresentNRMEO), models.RatType_NR_MEO},
		{"GEO", satelliteTAItem(ie.RATInformationPresentNRGEO), models.RatType_NR_GEO},
		{"other satellite", satelliteTAItem(ie.RATInformationPresentNROTHERSAT), models.RatType_NR_OTHER_SAT},
		{"satellite after another indication", satelliteTAItem(ie.RATInformationPresentUnlicensed,
			ie.RATInformationPresentNRGEO), models.RatType_NR_GEO},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, SupportedTAItemRatType(tt.item))
		})
	}
}

// The RAT Information of an NG SETUP REQUEST decoded from the wire reaches SupportedTAItemRatType.
func TestSupportedTAItemRatTypeFromNGSetupRequest(t *testing.T) {
	request := &message.NGSetupRequest{
		GlobalRANNodeID: &ie.GlobalRANNodeID{Choice: &ie.GlobalGNBID{
			PLMNIdentity: &ie.PLMNIdentity{Value: aper.OctetString{0x02, 0xf8, 0x39}},
			GNBID: &ie.GNBID{Choice: &ie.GNBIDForGNBID{
				Value: aper.BitString{Bytes: []byte{0x00, 0x01, 0x02}, BitLength: 24},
			}},
		}},
		SupportedTAList:  &ie.SupportedTAList{List: []ie.SupportedTAItem{*satelliteTAItem(ie.RATInformationPresentNRGEO)}},
		DefaultPagingDRX: &ie.PagingDRX{Value: ie.PagingDRXPresentV128},
	}
	encoded, err := request.MarshalBinary()
	require.NoError(t, err)
	parsed, err := message.Parse(encoded)
	require.NoError(t, err)
	got, ok := parsed.(*message.NGSetupRequest)
	require.True(t, ok)
	require.Len(t, got.SupportedTAList.List, 1)
	require.Equal(t, models.RatType_NR_GEO, SupportedTAItemRatType(&got.SupportedTAList.List[0]))
}

// The bit of each RAT in TS 38.413 9.3.3.5: e-UTRA 0, nR 1, nR-unlicensed 2, nR-LEO 3, nR-MEO 4, nR-GEO 5,
// nR-OTHERSAT 6; bit 7 is reserved.
func TestRATRestrictionInformationToNgap(t *testing.T) {
	tests := []struct {
		name string
		rats []models.RatType
		want byte
	}{
		{"none", nil, 0x00},
		{"E-UTRA", []models.RatType{models.RatType_EUTRA}, 0x80},
		{"NR", []models.RatType{models.RatType_NR}, 0x40},
		{"NR unlicensed", []models.RatType{models.RatType_NR_U}, 0x20},
		{"LEO", []models.RatType{models.RatType_NR_LEO}, 0x10},
		{"MEO", []models.RatType{models.RatType_NR_MEO}, 0x08},
		{"GEO", []models.RatType{models.RatType_NR_GEO}, 0x04},
		{"other satellite", []models.RatType{models.RatType_NR_OTHER_SAT}, 0x02},
		{"several", []models.RatType{models.RatType_NR, models.RatType_NR_GEO, models.RatType_NR_LEO}, 0x54},
		{"a RAT without a bit is ignored", []models.RatType{models.RatType_NR_GEO, models.RatType_UTRA}, 0x04},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := RATRestrictionInformationToNgap(tt.rats...)
			require.Equal(t, []byte{tt.want}, got.Value.Bytes)
			require.Equal(t, uint64(8), got.Value.BitLength)
		})
	}
}
