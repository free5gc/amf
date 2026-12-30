package ngap

import (
	"testing"

	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	ngaptesting "github.com/free5gc/amf/internal/ngap/testing"
	ngapType "github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi/models"
)

// satelliteTAList is supportedTAList with the RAT Information of the TA (TS 38.413 9.3.1.17).
func satelliteTAList(plmn []byte, rat ngapType.RATInformation) *ngapType.SupportedTAList {
	list := supportedTAList(plmn)
	list.List[0].IEExtensions = &ngapType.ProtocolExtensionContainerSupportedTAItemExtIEs{
		List: []ngapType.SupportedTAItemExtIEs{{
			Id:             &ngapType.ProtocolExtensionID{Value: ngapType.ProtocolIEIDRATInformation},
			Criticality:    &ngapType.Criticality{Value: ngapType.CriticalityPresentIgnore},
			RATInformation: &rat,
		}},
	}
	return list
}

// TS 23.501 5.4.10: the AMF determines the NR satellite RAT type from the RAT Information that the gNB gives for the
// TA, in an NG SETUP REQUEST and in a RAN CONFIGURATION UPDATE.
func TestSatelliteRatTypeOfSupportedTA(t *testing.T) {
	amfSelf := amf_context.GetSelf()
	savedTais := amfSelf.SupportTaiLists
	amfSelf.SupportTaiLists = []models.Tai{{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, Tac: "000001"}}
	t.Cleanup(func() { amfSelf.SupportTaiLists = savedTais })
	tai := models.Tai{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, Tac: "000001"}
	conn := new(ngaptesting.SctpConnStub)
	ran := NewAmfRan(conn)

	handleNGSetupRequestMain(ran, nil, nil, satelliteTAList(servedPLMN,
		ngapType.RATInformation{Value: ngapType.RATInformationPresentNRGEO}), nil, nil)
	require.Len(t, ran.SupportedTAList, 1)
	require.Equal(t, models.RatType_NR_GEO, ran.SupportedTAList[0].RatType)
	require.Equal(t, models.RatType_NR_GEO, ran.UeRatType(tai))

	handleRANConfigurationUpdateMain(ran, satelliteTAList(servedPLMN,
		ngapType.RATInformation{Value: ngapType.RATInformationPresentNRLEO}), nil)
	require.Equal(t, models.RatType_NR_LEO, ran.UeRatType(tai))

	handleRANConfigurationUpdateMain(ran, supportedTAList(servedPLMN), nil)
	require.Equal(t, models.RatType_NR, ran.UeRatType(tai), "a TA without RAT Information is still NR")
}
