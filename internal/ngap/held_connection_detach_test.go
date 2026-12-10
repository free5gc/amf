package ngap

import (
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	gmm_common "github.com/free5gc/amf/internal/gmm/common"
	business_metrics "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	nas_message "github.com/free5gc/nas/message"
	ngapType "github.com/free5gc/ngap/ie"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
	metrics_utils "github.com/free5gc/util/metrics/utils"
)

// A UE registers on a new N2 connection while the AMF still holds its old one, and the AMF releases the old
// connection once the UE is authenticated. When the registration then does not continue on the stored UE context,
// because that context is busy (5GMM cause 22) or because the UE's SUCI does not name it, the stored UE context must
// not keep the released connection: it is CM-IDLE over 3GPP access and its mobile reachable timer runs.
func TestHeldConnectionNotKeptWithoutRegistration(t *testing.T) {
	for _, tc := range []struct {
		name string
		busy bool
	}{{"stored context busy", true}, {"SUCI names no stored context", false}} {
		t.Run(tc.name, func(t *testing.T) {
			previousConfig := factory.AmfConfig
			factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
			t.Cleanup(func() { factory.AmfConfig = previousConfig })
			_, err := consumer.NewConsumer(nil)
			require.NoError(t, err)
			peers := newCorePeers(t, victimSupi)
			NewAmfContext(amf_context.GetSelf())
			amf_context.GetSelf().NrfUri = peers.URL
			connected := ueConnectivityGauge(t, models.AccessType_3_GPP_ACCESS)
			stored := bindingVictim(t, true)
			t.Cleanup(stored.Remove)
			// A UE given no T3512 value has no mobile reachable timer.
			stored.T3512Value = amf_context.DefaultT3512
			old := newAir(t, models.AccessType_3_GPP_ACCESS)
			oldRanUe, err := old.ran.NewRanUe(1)
			require.NoError(t, err)
			gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(stored, oldRanUe)
			connectedBefore := connected()
			if tc.busy {
				stored.State[models.AccessType_3_GPP_ACCESS].Set(amf_context.Authentication)
			} else {
				// As after a registration with a SUCI concealed by a protection scheme: it differs at each use.
				stored.SetSuci("suci-0-208-93-0000-1-1-0123456789abcdef")
			}

			a := newAir(t, models.AccessType_3_GPP_ACCESS)
			request := bindingRegistrationRequest(ie.RegType_InitialReg, bindingGuti)
			a.initialUEMessage(bindingNas(t, request, "protected"), bindingFiveGSTmsi, false)
			require.Same(t, stored, a.ranUe.GetHoldingAmfUe(), "old connection not held")
			newUe := a.ranUe.GetAmfUe()
			require.NotSame(t, stored, newUe)
			t.Cleanup(newUe.Remove)
			require.NotNil(t, a.authenticate(akaResStar))
			a.ueSec.UplinkCount.Set(0, 0)
			a.uplink(a.protected(&nas_message.SecModeComplete{
				NASMsgCntr: &ie.NASMsgCntr{Contents: plainNas(t, request)},
			}, nas_message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx))
			if tc.busy {
				_, nasMessages := a.sent()
				require.Len(t, nasMessages, 1)
				reject, ok := nasMessages[0].(*nas_message.RegRej)
				require.True(t, ok, "expected REGISTRATION REJECT, got %T", nasMessages[0])
				require.Equal(t, ie.Cause5GMM_Congestion, reject.Cause5GMM.Value)
			}
			procedures, _ := old.sent()
			require.Equal(t, []string{sentRelease}, procedures, "old connection")
			dispatchMain(old.ran, &ngapMessage.UEContextReleaseComplete{
				AMFUENGAPID: &ngapType.AMFUENGAPID{Value: oldRanUe.AmfUeNgapId},
				RANUENGAPID: &ngapType.RANUENGAPID{Value: oldRanUe.RanUeNgapId},
			}, nil)

			require.True(t, stored.CmIdle(models.AccessType_3_GPP_ACCESS), "released connection kept")
			stored.RanUeMu.RLock()
			mobileReachable := stored.MobileReachableTimer != nil
			stored.RanUeMu.RUnlock()
			require.True(t, mobileReachable, "mobile reachable timer not started")
			if !tc.busy {
				// The busy case sets the state directly, which the gauge does not follow.
				require.Equal(t, connectedBefore-1, connected(), "UE connectivity gauge")
			}
		})
	}
}

// A UE that sends another REGISTRATION REQUEST instead of the SECURITY MODE COMPLETE has its held connection
// released on that message, so the stored UE context no longer has it when the registration later continues there.
// The procedures of the stored UE context must be aborted all the same: its T3555 no longer runs.
func TestStoredContextProceduresAbortedAfterHeldConnectionDetach(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	_, err := consumer.NewConsumer(nil)
	require.NoError(t, err)
	peers := newCorePeers(t, victimSupi)
	NewAmfContext(amf_context.GetSelf())
	amf_context.GetSelf().NrfUri = peers.URL
	stored := bindingVictim(t, true)
	t.Cleanup(stored.Remove)
	old := newAir(t, models.AccessType_3_GPP_ACCESS)
	oldRanUe, err := old.ran.NewRanUe(1)
	require.NoError(t, err)
	gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(stored, oldRanUe)
	// A generic UE configuration update procedure runs over the old connection.
	stored.T3555 = amf_context.NewTimer(time.Hour, 1, func(int32) {}, func() {})
	t.Cleanup(stored.StopT3555)

	a := newAir(t, models.AccessType_3_GPP_ACCESS)
	request := bindingRegistrationRequest(ie.RegType_InitialReg, bindingGuti)
	a.initialUEMessage(bindingNas(t, request, "protected"), bindingFiveGSTmsi, false)
	require.Same(t, stored, a.ranUe.GetHoldingAmfUe(), "old connection not held")
	newUe := a.ranUe.GetAmfUe()
	t.Cleanup(newUe.Remove)
	require.NotNil(t, a.authenticate(akaResStar))
	other := bindingRegistrationRequest(ie.RegType_InitialReg, bindingGuti).(*nas_message.RegReq)
	other.Capability5GMM = &ie.Capability5GMM{Length: 1}
	a.ueSec.UplinkCount.Set(0, 0)
	a.uplink(a.protected(other, nas_message.SecHdrTypeIntegrityProtectedAndCiphered))
	require.True(t, stored.CmIdle(models.AccessType_3_GPP_ACCESS), "held connection not detached")

	require.NotNil(t, a.authenticate(akaResStar))
	a.ueSec.UplinkCount.Set(0, 0)
	a.uplink(a.protected(&nas_message.SecModeComplete{
		NASMsgCntr: &ie.NASMsgCntr{Contents: plainNas(t, other)},
	}, nas_message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx))
	require.Same(t, a.ranUe, stored.GetRanUe(models.AccessType_3_GPP_ACCESS), "registration not continued")
	require.Nil(t, stored.T3555, "T3555 of the stored UE context still running")
}

// The stored UE context can be removed (T3560 or T3570 expiry) while HandleNAS handles the message that released
// its held connection. The deferred DetachRanUe then comes after the removal, and must not start a mobile reachable
// timer, which would de-register the removed UE context a second time.
func TestHeldConnectionDetachAfterRemoval(t *testing.T) {
	previousConfig := factory.AmfConfig
	factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
	t.Cleanup(func() { factory.AmfConfig = previousConfig })
	NewAmfContext(amf_context.GetSelf())
	stored := bindingVictim(t, true)
	stored.T3512Value = amf_context.DefaultT3512
	old := newAir(t, models.AccessType_3_GPP_ACCESS)
	oldRanUe, err := old.ran.NewRanUe(1)
	require.NoError(t, err)
	gmm_common.AttachRanUeToAmfUeAndReleaseOldIfAny(stored, oldRanUe)

	gmm_common.ClearHoldingRanUe(oldRanUe)
	stored.Remove()
	stored.DetachRanUe(models.AccessType_3_GPP_ACCESS, oldRanUe)

	require.True(t, stored.CmIdle(models.AccessType_3_GPP_ACCESS), "removed UE context keeps the released connection")
	stored.RanUeMu.RLock()
	mobileReachable := stored.MobileReachableTimer != nil
	stored.RanUeMu.RUnlock()
	require.False(t, mobileReachable, "mobile reachable timer started on a removed UE context")
}

// ueConnectivityGauge enables the UE connectivity metrics and returns a reader of the gauge over anType.
func ueConnectivityGauge(t *testing.T, anType models.AccessType) func() float64 {
	t.Helper()
	metrics_utils.EnableBusinessMetrics()
	business_metrics.EnableUeConnectivityMetrics()
	registry := prometheus.NewRegistry()
	registry.MustRegister(business_metrics.GetUEHandlerMetrics("test")...)
	return func() float64 {
		families, err := registry.Gather()
		require.NoError(t, err)
		for _, family := range families {
			if !strings.HasSuffix(family.GetName(), business_metrics.UE_CONNECTIVITY_GAUGE_NAME) {
				continue
			}
			for _, metric := range family.GetMetric() {
				for _, label := range metric.GetLabel() {
					if label.GetName() == business_metrics.UE_CONNECTIVITY_ACCESS_TYPE_LABEL &&
						label.GetValue() == string(anType) {
						return metric.GetGauge().GetValue()
					}
				}
			}
		}
		return 0
	}
}
