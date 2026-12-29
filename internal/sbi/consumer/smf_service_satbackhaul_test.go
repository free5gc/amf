package consumer

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	Nsmf_PDUSession "github.com/free5gc/openapi/smf/PDUSess"
)

const testAmfID = "cafe00"

func TestBuildCreateSmContextRequestSatelliteBackhaulCategory(t *testing.T) {
	// Do not run in parallel: AMFContext is shared by the package.
	self := amf_context.GetSelf()
	oldGuamiList := self.ServedGuamiList
	oldPool := self.SatelliteBackhaulPool
	t.Cleanup(func() {
		self.ServedGuamiList = oldGuamiList
		self.SatelliteBackhaulPool = oldPool
	})
	plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: testAmfID}}
	self.SatelliteBackhaulPool = make(map[string]models.SatelliteBackhaulCategory)
	self.LoadSatelliteBackhaul([]factory.SatelliteBackhaul{
		{Category: models.SatelliteBackhaulCategory_GEO, PlmnId: plmn, GnbIds: []string{"000102"}},
	})

	testCases := []struct {
		name string
		ran  *amf_context.AmfRan
		want models.SatelliteBackhaulCategory
	}{
		{
			"gNB with a configured category", &amf_context.AmfRan{RanId: &models.GlobalRanNodeId{
				PlmnId: plmn, GNbId: &models.GNbId{BitLength: 24, GNBValue: "000102"},
			}},
			models.SatelliteBackhaulCategory_GEO,
		},
		{"gNB without a configured category", &amf_context.AmfRan{RanId: &models.GlobalRanNodeId{
			PlmnId: plmn, GNbId: &models.GNbId{BitLength: 24, GNBValue: "ffffff"},
		}}, ""},
		{"RAN node without an ID", &amf_context.AmfRan{}, ""},
		{"no RAN", nil, ""},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ue := &amf_context.AmfUe{RanUe: map[models.AccessType]*amf_context.RanUe{
				models.AccessType_3_GPP_ACCESS: {Ran: tc.ran},
			}}
			smContext := amf_context.NewSmContext(5)
			smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)

			data := (&nsmfService{}).buildCreateSmContextRequest(ue, smContext, nil)
			require.Equal(t, tc.want, data.SatelliteBackhaulCat)
		})
	}

	t.Run("UE without a RAN UE", func(t *testing.T) {
		smContext := amf_context.NewSmContext(5)
		smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
		data := (&nsmfService{}).buildCreateSmContextRequest(&amf_context.AmfUe{}, smContext, nil)
		require.Empty(t, data.SatelliteBackhaulCat)
	})
}

// satBackhaulSmfMock answers the SM context updates of the test SMF, recording their bodies.
func satBackhaulSmfMock(t *testing.T, status int) *[]string {
	t.Helper()
	bodies := new([]string)
	gock.New("http://smf.example:8000").Post("/nsmf-pdusession/v1/sm-contexts/.*/modify").
		Persist().
		AddMatcher(func(req *http.Request, _ *gock.Request) (bool, error) {
			raw, err := io.ReadAll(req.Body)
			*bodies = append(*bodies, string(raw))
			return true, err
		}).
		Reply(status)
	return bodies
}

func TestSendUpdateSmContextRequestSatelliteBackhaulCategory(t *testing.T) {
	// Do not run in parallel: AMFContext is shared by the package.
	self := amf_context.GetSelf()
	oldPool := self.SatelliteBackhaulPool
	t.Cleanup(func() { self.SatelliteBackhaulPool = oldPool })
	plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
	self.SatelliteBackhaulPool = make(map[string]models.SatelliteBackhaulCategory)
	self.LoadSatelliteBackhaul([]factory.SatelliteBackhaul{
		{Category: models.SatelliteBackhaulCategory_GEO, PlmnId: plmn, GnbIds: []string{"000102"}},
	})
	ranAt := func(gnbID string) *amf_context.AmfRan {
		return &amf_context.AmfRan{RanId: &models.GlobalRanNodeId{
			PlmnId: plmn, GNbId: &models.GNbId{BitLength: 24, GNBValue: gnbID},
		}}
	}
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.OffAll)

	s := &nsmfService{PDUSessionClients: make(map[string]*Nsmf_PDUSession.APIClient)}
	smContext := amf_context.NewSmContext(5)
	smContext.SetSmContextRef("urn:uuid:5b3a8d58-79e6-4f1a-9bd5-4a6e0c9c6e33")
	smContext.SetSmfUri("http://smf.example:8000")
	activate := func(ran *amf_context.AmfRan) {
		smContext.ActivateUpCnx(ran, &amf_context.RanUe{}, func() bool {
			_, _, _, err := s.SendUpdateSmContextRequest(smContext,
				&models.Smf_PDUSess_SmContextUpdateData{UpCnxState: models.Smf_PDUSess_UpCnxState_ACTIVATING}, nil, nil)
			return err == nil
		})
	}
	reported := func(bodies *[]string, i int, category string) bool {
		return strings.Contains((*bodies)[i], `"satelliteBackhaulCat":"`+category+`"`)
	}

	bodies := satBackhaulSmfMock(t, http.StatusNoContent)
	activate(ranAt("000102")) // satellite backhaul, none signaled
	activate(ranAt("000102")) // unchanged
	activate(ranAt("ffffff")) // terrestrial after a satellite backhaul
	activate(ranAt("ffffff")) // unchanged

	require.Len(t, *bodies, 4)
	require.True(t, reported(bodies, 0, "GEO"), (*bodies)[0])
	require.NotContains(t, (*bodies)[1], "satelliteBackhaulCat")
	require.True(t, reported(bodies, 2, "NON_SATELLITE"), (*bodies)[2])
	require.NotContains(t, (*bodies)[3], "satelliteBackhaulCat")
}

// A category the SMF did not accept is reported again with the next request.
func TestSendUpdateSmContextRequestSatelliteBackhaulCategoryRetriedAfterFailure(t *testing.T) {
	self := amf_context.GetSelf()
	oldPool := self.SatelliteBackhaulPool
	t.Cleanup(func() { self.SatelliteBackhaulPool = oldPool })
	plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
	self.SatelliteBackhaulPool = make(map[string]models.SatelliteBackhaulCategory)
	self.LoadSatelliteBackhaul([]factory.SatelliteBackhaul{
		{Category: models.SatelliteBackhaulCategory_GEO, PlmnId: plmn, GnbIds: []string{"000102"}},
	})
	ran := &amf_context.AmfRan{RanId: &models.GlobalRanNodeId{
		PlmnId: plmn, GNbId: &models.GNbId{BitLength: 24, GNBValue: "000102"},
	}}
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.OffAll)

	s := &nsmfService{PDUSessionClients: make(map[string]*Nsmf_PDUSession.APIClient)}
	smContext := amf_context.NewSmContext(5)
	smContext.SetSmContextRef("urn:uuid:5b3a8d58-79e6-4f1a-9bd5-4a6e0c9c6e33")
	smContext.SetSmfUri("http://smf.example:8000")
	send := func() {
		smContext.ActivateUpCnx(ran, &amf_context.RanUe{}, func() bool {
			_, errorResponse, problem, err := s.SendUpdateSmContextRequest(smContext,
				&models.Smf_PDUSess_SmContextUpdateData{UpCnxState: models.Smf_PDUSess_UpCnxState_ACTIVATING}, nil, nil)
			return err == nil && errorResponse == nil && problem == nil
		})
	}

	bodies := satBackhaulSmfMock(t, http.StatusInternalServerError)
	send()
	gock.Flush()
	bodies2 := satBackhaulSmfMock(t, http.StatusNoContent)
	send()

	require.Len(t, *bodies, 1)
	require.Contains(t, (*bodies)[0], `"satelliteBackhaulCat":"GEO"`)
	require.Len(t, *bodies2, 1)
	require.Contains(t, (*bodies2)[0], `"satelliteBackhaulCat":"GEO"`, "not accepted by the SMF the first time")
}

// The category reported at the PDU session establishment is what the SMF was told: it is not reported again
// by the first activation at a RAN node of the same category.
func TestSendCreateSmContextRequestRecordsSatelliteBackhaulCategory(t *testing.T) {
	self := amf_context.GetSelf()
	oldPool, oldGuamiList := self.SatelliteBackhaulPool, self.ServedGuamiList
	t.Cleanup(func() { self.SatelliteBackhaulPool, self.ServedGuamiList = oldPool, oldGuamiList })
	plmn := &models.PlmnId{Mcc: "208", Mnc: "93"}
	self.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: testAmfID}}
	self.SatelliteBackhaulPool = make(map[string]models.SatelliteBackhaulCategory)
	self.LoadSatelliteBackhaul([]factory.SatelliteBackhaul{
		{Category: models.SatelliteBackhaulCategory_GEO, PlmnId: plmn, GnbIds: []string{"000102"}},
	})
	ran := &amf_context.AmfRan{RanId: &models.GlobalRanNodeId{
		PlmnId: plmn, GNbId: &models.GNbId{BitLength: 24, GNBValue: "000102"},
	}}
	openapi.InterceptInnerHttp2Client(t, false)
	gock.Flush()
	t.Cleanup(gock.OffAll)
	gock.New("http://smf.example:8000").Post("/nsmf-pdusession/v1/sm-contexts").
		Reply(http.StatusCreated).JSON(map[string]any{}).
		SetHeader("Location", "http://smf.example:8000/nsmf-pdusession/v1/sm-contexts/5b3a8d58-79e6-4f1a-9bd5-4a6e0c9c6e33")

	s := &nsmfService{PDUSessionClients: make(map[string]*Nsmf_PDUSession.APIClient)}
	ue := &amf_context.AmfUe{RanUe: map[models.AccessType]*amf_context.RanUe{
		models.AccessType_3_GPP_ACCESS: {Ran: ran},
	}}
	smContext := amf_context.NewSmContext(5)
	smContext.SetAccessType(models.AccessType_3_GPP_ACCESS)
	smContext.SetSmfUri("http://smf.example:8000")
	resp, _, _, err := s.SendCreateSmContextRequest(ue, smContext, nil, nil)
	require.NoError(t, err)
	require.NotEmpty(t, resp)

	smContext.ActivateUpCnx(ran, &amf_context.RanUe{}, func() bool {
		require.Empty(t, smContext.SatelliteBackhaulChange())
		return true
	})
}
