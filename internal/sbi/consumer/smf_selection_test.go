package consumer

import (
	"errors"
	"net/http"
	"testing"

	"github.com/h2non/gock"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi/models"
)

func TestSelectSmf(t *testing.T) {
	const anType = models.AccessType_3_GPP_ACCESS
	snssai := models.Snssai{Sst: 1, Sd: "010203"}
	valid := models.Nrf_NFDisc_NFProfile{
		NfInstanceId: "smf-valid",
		NfType:       models.Nrf_NFMgmt_NFType_SMF,
		NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
		NfServices: []models.Nrf_NFDisc_NFService{{
			ServiceName:     models.Nrf_NFMgmt_ServiceName_NSMF_PDUSESSION,
			NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
			Scheme:          models.UriScheme_HTTP,
			Priority:        2,
			IpEndPoints:     []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: "10.0.0.1", Port: 8000}},
		}},
	}
	// Give every case its own service slice so changing one fixture cannot change another.
	profileWith := func(change func(*models.Nrf_NFDisc_NFProfile)) models.Nrf_NFDisc_NFProfile {
		p := valid
		p.NfServices = append([]models.Nrf_NFDisc_NFService(nil), valid.NfServices...)
		change(&p)
		return p
	}
	noService := profileWith(func(p *models.Nrf_NFDisc_NFProfile) { p.NfServices = nil })
	unregistered := profileWith(func(p *models.Nrf_NFDisc_NFProfile) {
		p.NfServices[0].NfServiceStatus = models.Nrf_NFMgmt_NFServiceStatus_SUSPENDED
	})
	noAddress := profileWith(func(p *models.Nrf_NFDisc_NFProfile) { p.NfServices[0].IpEndPoints = nil })
	invalidURI := profileWith(func(p *models.Nrf_NFDisc_NFProfile) {
		p.NfInstanceId = "smf-invalid"
		p.NfServices[0].Scheme = "ftp"
		p.NfServices[0].Priority = 1 // Must be tried before the usable candidate.
	})
	emptyID := profileWith(func(p *models.Nrf_NFDisc_NFProfile) { p.NfInstanceId = "" })
	withPrefix := profileWith(func(p *models.Nrf_NFDisc_NFProfile) { p.NfServices[0].ApiPrefix = "/smf" })
	asServiceList := func(p models.Nrf_NFDisc_NFProfile) models.Nrf_NFDisc_NFProfile {
		p.NfServiceList = map[string]models.Nrf_NFDisc_NFService{"1": p.NfServices[0]}
		p.NfServices = nil // Exercise the map format without the deprecated array as a fallback.
		return p
	}
	tests := []struct {
		name      string
		instances []models.Nrf_NFDisc_NFProfile
		wantCause uint8
		wantURI   string
	}{
		{"no_candidates", nil, ie.Cause5GMM_DNNNotSupportedOrNotSubscribedInTheSlice, ""},
		{"missing_service", []models.Nrf_NFDisc_NFProfile{noService}, ie.Cause5GMM_PayloadWasNotForwarded, ""},
		{"unregistered_service", []models.Nrf_NFDisc_NFProfile{unregistered}, ie.Cause5GMM_PayloadWasNotForwarded, ""},
		{"no_address", []models.Nrf_NFDisc_NFProfile{noAddress}, ie.Cause5GMM_PayloadWasNotForwarded, ""},
		{"invalid_scheme", []models.Nrf_NFDisc_NFProfile{invalidURI}, ie.Cause5GMM_PayloadWasNotForwarded, ""},
		{"empty_instance_id", []models.Nrf_NFDisc_NFProfile{emptyID}, ie.Cause5GMM_PayloadWasNotForwarded, ""},
		{"invalid_then_valid", []models.Nrf_NFDisc_NFProfile{invalidURI, valid}, 0, "http://10.0.0.1:8000"},
		{"normal_selection", []models.Nrf_NFDisc_NFProfile{withPrefix}, 0, "http://10.0.0.1:8000/smf"},
		{"empty_api_prefix", []models.Nrf_NFDisc_NFProfile{valid}, 0, "http://10.0.0.1:8000"},
		{
			name: "service_list_valid", instances: []models.Nrf_NFDisc_NFProfile{asServiceList(valid)},
			wantURI: "http://10.0.0.1:8000",
		},
		{
			name: "service_list_unregistered", instances: []models.Nrf_NFDisc_NFProfile{asServiceList(unregistered)},
			wantCause: ie.Cause5GMM_PayloadWasNotForwarded,
		},
		{
			name: "service_list_invalid_uri", instances: []models.Nrf_NFDisc_NFProfile{asServiceList(invalidURI)},
			wantCause: ie.Cause5GMM_PayloadWasNotForwarded,
		},
	}
	self := amf_context.GetSelf()
	oldOAuth := self.OAuth2Required.Load()
	self.OAuth2Required.Store(false)
	t.Cleanup(func() { self.OAuth2Required.Store(oldOAuth) })

	// The HTTP interceptor and AMF context are shared; these cases must run serially.
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldConsumer := consumer
			t.Cleanup(func() { consumer = oldConsumer })
			c := newNrfTestConsumer(t)
			ue := newTestAmfContext().NewAmfUe("")
			t.Cleanup(ue.Remove)
			ue.AllowedNssai[anType] = []models.Nssf_NSSel_AllowedSnssai{{
				AllowedSnssai: &snssai,
				NsiInformationList: []models.Nssf_NSSel_NsiInformation{{
					NrfId: testNrfUri, NsiId: "test-nsi",
				}},
			}}
			gock.New(testNrfUri).
				Get("/nnrf-disc/v1/nf-instances").
				MatchParam("target-nf-type", "SMF").
				MatchParam("requester-nf-type", "AMF").
				MatchParam("service-names", "nsmf-pdusession").
				MatchParam("dnn", "internet").
				Reply(http.StatusOK).
				JSON(models.Nrf_NFDisc_SearchResult{NfInstances: tt.instances})

			sm, cause, err := c.SelectSmf(ue, anType, 5, snssai, "internet")
			require.True(t, gock.IsDone(), "SMF discovery must have been performed")
			require.Equal(t, tt.wantCause, cause)
			if tt.wantCause != 0 {
				require.Error(t, err)
				require.Nil(t, sm)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, sm)
			require.Equal(t, valid.NfInstanceId, sm.SmfID())
			require.Equal(t, tt.wantURI, sm.SmfUri())
			require.Equal(t, int32(5), sm.PduSessionID())
			require.Equal(t, snssai, sm.Snssai())
			require.Equal(t, "internet", sm.Dnn())
			require.Equal(t, anType, sm.AccessType())
			require.Equal(t, "test-nsi", sm.NsInstance())
		})
	}
}

func TestSelectSmfRediscoversNssfAfterConnectionFailure(t *testing.T) {
	const (
		anType         = models.AccessType_3_GPP_ACCESS
		deadNssfID     = "dead-nssf"
		deadNssfUri    = "http://127.0.0.11:8000"
		healthyNssfID  = "healthy-nssf"
		healthyNssfUri = "http://127.0.0.12:8000"
	)
	snssai := models.Snssai{Sst: 1, Sd: "010203"}

	self := amf_context.GetSelf()
	oldOAuth := self.OAuth2Required.Load()
	oldNrfUri := self.NrfUri
	self.OAuth2Required.Store(false)
	self.NrfUri = testNrfUri
	t.Cleanup(func() {
		self.OAuth2Required.Store(oldOAuth)
		self.NrfUri = oldNrfUri
	})

	oldConsumer := consumer
	t.Cleanup(func() { consumer = oldConsumer })
	c := newNrfTestConsumer(t)
	ue := newTestAmfContext().NewAmfUe("")
	t.Cleanup(ue.Remove)
	ue.NssfId = deadNssfID
	ue.NssfUri = deadNssfUri

	gock.New("http://127.0.0.11:8000").
		Get("/nnssf-nsselection/v2/network-slice-information").
		ReplyError(errors.New("connection refused"))

	sm, cause, err := c.SelectSmf(ue, anType, 5, snssai, "internet")
	require.True(t, gock.IsDone(), "the cached NSSF must have been called")
	require.Nil(t, sm)
	require.Equal(t, ie.Cause5GMM_PayloadWasNotForwarded, cause)
	require.Error(t, err)
	require.Empty(t, ue.NssfId)
	require.Empty(t, ue.NssfUri)

	gock.New(testNrfUri).
		Get("/nnrf-disc/v1/nf-instances").
		MatchParam("target-nf-type", "NSSF").
		MatchParam("requester-nf-type", "AMF").
		Reply(http.StatusOK).
		JSON(models.Nrf_NFDisc_SearchResult{NfInstances: []models.Nrf_NFDisc_NFProfile{{
			NfInstanceId: healthyNssfID,
			NfType:       models.Nrf_NFMgmt_NFType_NSSF,
			NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
			NfServices: []models.Nrf_NFDisc_NFService{{
				ServiceName:     models.Nrf_NFMgmt_ServiceName_NNSSF_NSSELECTION,
				NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
				Scheme:          models.UriScheme_HTTP,
				IpEndPoints:     []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: "127.0.0.12", Port: 8000}},
			}},
		}}})
	gock.New("http://127.0.0.12:8000").
		Get("/nnssf-nsselection/v2/network-slice-information").
		Reply(http.StatusOK).
		JSON(models.Nssf_NSSel_AuthorizedNetworkSliceInfo{
			NsiInformation: &models.Nssf_NSSel_NsiInformation{NrfId: testNrfUri, NsiId: "test-nsi"},
		})
	gock.New(testNrfUri).
		Get("/nnrf-disc/v1/nf-instances").
		MatchParam("target-nf-type", "SMF").
		MatchParam("requester-nf-type", "AMF").
		MatchParam("service-names", "nsmf-pdusession").
		MatchParam("dnn", "internet").
		Reply(http.StatusOK).
		JSON(models.Nrf_NFDisc_SearchResult{NfInstances: []models.Nrf_NFDisc_NFProfile{{
			NfInstanceId: "smf-valid",
			NfType:       models.Nrf_NFMgmt_NFType_SMF,
			NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
			NfServices: []models.Nrf_NFDisc_NFService{{
				ServiceName:     models.Nrf_NFMgmt_ServiceName_NSMF_PDUSESSION,
				NfServiceStatus: models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
				Scheme:          models.UriScheme_HTTP,
				IpEndPoints:     []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: "10.0.0.1", Port: 8000}},
			}},
		}}})

	sm, cause, err = c.SelectSmf(ue, anType, 5, snssai, "internet")
	require.True(t, gock.IsDone(), "the second attempt must rediscover the NSSF through the NRF")
	require.NoError(t, err)
	require.Zero(t, cause)
	require.NotNil(t, sm)
	require.Equal(t, "smf-valid", sm.SmfID())
	require.Equal(t, "test-nsi", sm.NsInstance())
	require.Equal(t, healthyNssfID, ue.NssfId)
	require.Equal(t, healthyNssfUri, ue.NssfUri)
}
