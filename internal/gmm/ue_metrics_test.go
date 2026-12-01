package gmm

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	business_metrics "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
	"github.com/free5gc/util/metrics/utils"
)

const (
	threeGpp    = models.AccessType_3_GPP_ACCESS
	nonThreeGpp = models.AccessType_NON_3_GPP_ACCESS
)

// newGauges enables the business metrics on new collectors and returns a reader of their gauges: the value of the
// first series of name whose labels include labels, or 0.
func newGauges(t *testing.T) func(name string, labels map[string]string) float64 {
	t.Helper()
	utils.EnableBusinessMetrics()
	business_metrics.EnableGmmStateMetrics()
	business_metrics.EnableUeCmMetrics()
	business_metrics.EnableUeConnectivityMetrics()
	business_metrics.EnablePduMetrics()
	business_metrics.EnableHandoverMetrics()
	reg := prometheus.NewRegistry()
	reg.MustRegister(business_metrics.GetGMMStatesHandlerMetrics("test")...)
	reg.MustRegister(business_metrics.GetUECMHandlerMetrics("test")...)
	reg.MustRegister(business_metrics.GetUEHandlerMetrics("test")...)
	reg.MustRegister(business_metrics.GetPDUHandlerMetrics("test")...)
	reg.MustRegister(business_metrics.GetHandoverHandlerMetrics("test")...)

	return func(name string, labels map[string]string) float64 {
		families, err := reg.Gather()
		require.NoError(t, err)
		for _, family := range families {
			if family.GetName() != "test_"+business_metrics.SUBSYSTEM_NAME+"_"+name {
				continue
			}
		series:
			for _, metric := range family.GetMetric() {
				for _, label := range metric.GetLabel() {
					if want, ok := labels[label.GetName()]; ok && want != label.GetValue() {
						continue series
					}
				}
				return metric.GetGauge().GetValue()
			}
		}
		return 0
	}
}

func gmmState(state fsm.StateType) map[string]string {
	return map[string]string{"access_type": string(threeGpp), "gmm_state": string(state)}
}

func cmState(state string) map[string]string {
	return map[string]string{"access_type": string(threeGpp), "state": state}
}

func accessType(anType models.AccessType) map[string]string {
	return map[string]string{"access_type": string(anType)}
}

func newMetricsTestUe(t *testing.T) *context.AmfUe {
	t.Helper()
	amfSelf := context.GetSelf()
	if len(amfSelf.ServedGuamiList) == 0 {
		amfSelf.ServedGuamiList = []models.Guami{{PlmnId: &models.PlmnIdNid{Mcc: "208", Mnc: "93"}, AmfId: "cafe00"}}
		t.Cleanup(func() { amfSelf.ServedGuamiList = nil })
	}
	if factory.AmfConfig == nil {
		factory.AmfConfig = &factory.Config{Configuration: &factory.Configuration{}}
		t.Cleanup(func() { factory.AmfConfig = nil })
	}
	ue := amfSelf.NewAmfUe("")
	t.Cleanup(ue.Remove)
	return ue
}

// newMetricsTestRanUe allocates a RanUe of the AMF's pool, removed after the test unless a UE context removal did it.
func newMetricsTestRanUe(t *testing.T) *context.RanUe {
	t.Helper()
	ran := &context.AmfRan{AnType: threeGpp, Log: logger.NgapLog}
	ranUe, err := ran.NewRanUe(1)
	require.NoError(t, err)
	t.Cleanup(func() {
		if pooled, ok := context.GetSelf().RanUePool.Load(ranUe.AmfUeNgapId); ok && pooled == ranUe {
			require.NoError(t, ranUe.Remove())
		}
	})
	return ranUe
}

// A UE put in Registered outside the state machine, as on T3550 expiry (TS 24.501 5.5.1.2.8 case c), leaves the
// Registered gauge when it then deregisters through the state machine.
func TestRegisteredGaugeAfterT3550Expiry(t *testing.T) {
	gauge := newGauges(t)
	ue := newMetricsTestUe(t)
	ue.SetGmmState(threeGpp, context.ContextSetup)

	ue.SetGmmState(threeGpp, context.Registered)
	require.Equal(t, 0.0, gauge(business_metrics.GMM_STATE_GAUGE_NAME, gmmState(context.ContextSetup)))
	require.Equal(t, 1.0, gauge(business_metrics.GMM_STATE_GAUGE_NAME, gmmState(context.Registered)))

	for _, event := range []fsm.EventType{InitDeregistrationEvent, DeregistrationAcceptEvent} {
		require.NoError(t, GmmFSM.SendEvent(ue.State[threeGpp], event,
			fsm.ArgsType{ArgAmfUe: ue, ArgAccessType: threeGpp}, logger.GmmLog))
	}
	require.Equal(t, 0.0, gauge(business_metrics.GMM_STATE_GAUGE_NAME, gmmState(context.Registered)))
	require.Equal(t, 0.0, gauge(business_metrics.GMM_STATE_GAUGE_NAME, gmmState(context.DeregistrationInitiated)))
}

// The CM state, connectivity and N2 handover gauges follow the UE context.
func TestGaugesFollowTheUeContext(t *testing.T) {
	gauge := newGauges(t)
	ue := newMetricsTestUe(t)
	ranUe := newMetricsTestRanUe(t)

	ue.AttachRanUe(ranUe)
	ue.SetGmmState(threeGpp, context.Registered)
	require.Equal(t, 1.0, gauge(business_metrics.UE_CM_STATE_GAUGE_NAME, cmState(business_metrics.UE_CM_CONNECTED_VALUE)))
	require.Equal(t, 1.0, gauge(business_metrics.UE_CONNECTIVITY_GAUGE_NAME, accessType(threeGpp)))

	ue.DetachRanUe(threeGpp, ranUe)
	require.Equal(t, 0.0, gauge(business_metrics.UE_CM_STATE_GAUGE_NAME, cmState(business_metrics.UE_CM_CONNECTED_VALUE)))
	require.Equal(t, 1.0, gauge(business_metrics.UE_CM_STATE_GAUGE_NAME, cmState(business_metrics.UE_CM_IDLE_VALUE)))
	require.Equal(t, 0.0, gauge(business_metrics.UE_CONNECTIVITY_GAUGE_NAME, accessType(threeGpp)))

	handover := map[string]string{"type": business_metrics.HANDOVER_TYPE_NGAP_VALUE}
	ue.SetOnGoing(threeGpp, &context.OnGoing{Procedure: context.OnGoingProcedureN2Handover})
	require.Equal(t, 1.0, gauge(business_metrics.HANDOVER_IN_PROGRESS_GAUGE_NAME, handover))
	ue.SetOnGoing(threeGpp, &context.OnGoing{Procedure: context.OnGoingProcedureNothing})
	require.Equal(t, 0.0, gauge(business_metrics.HANDOVER_IN_PROGRESS_GAUGE_NAME, handover))
}

// A PDU session is counted once, under its current access type, whatever the store and delete calls.
func TestPduSessionCountedOnce(t *testing.T) {
	gauge := newGauges(t)
	ue := newMetricsTestUe(t)
	first, second := context.NewSmContext(5), context.NewSmContext(5)
	first.SetAccessType(nonThreeGpp)
	second.SetAccessType(nonThreeGpp)

	ue.StoreSmContext(5, first)
	ue.StoreSmContext(5, second)
	require.Equal(t, 1.0, gauge(business_metrics.PDU_SESSION_ACTIVE_GAUGE_NAME, accessType(nonThreeGpp)))

	// TS 24.501 5.6.1.4.1: a session over non-3GPP access is re-established over 3GPP access
	second.SetAccessType(threeGpp)
	require.Equal(t, 0.0, gauge(business_metrics.PDU_SESSION_ACTIVE_GAUGE_NAME, accessType(nonThreeGpp)))
	require.Equal(t, 1.0, gauge(business_metrics.PDU_SESSION_ACTIVE_GAUGE_NAME, accessType(threeGpp)))

	// The SMF's release notification and the AMF's own release can both delete it
	ue.DeleteSmContext(5)
	ue.DeleteSmContext(5)
	require.Equal(t, 0.0, gauge(business_metrics.PDU_SESSION_ACTIVE_GAUGE_NAME, accessType(threeGpp)))
}

// newCountedTestUe is a UE context counted in every gauge: Registered, CM-CONNECTED, one PDU session, and in an N2
// handover.
func newCountedTestUe(t *testing.T, gauge func(string, map[string]string) float64) *context.AmfUe {
	t.Helper()
	ue := newMetricsTestUe(t)
	ue.AttachRanUe(newMetricsTestRanUe(t))
	ue.SetGmmState(threeGpp, context.Registered)
	smContext := context.NewSmContext(5)
	smContext.SetAccessType(threeGpp)
	ue.StoreSmContext(5, smContext)
	ue.SetOnGoing(threeGpp, &context.OnGoing{Procedure: context.OnGoingProcedureN2Handover})
	// The series the zero checks of the callers read must exist: a wrong name or label would read 0 too.
	require.Equal(t, 1.0, gauge(business_metrics.GMM_STATE_GAUGE_NAME, gmmState(context.Registered)))
	require.Equal(t, 1.0, gauge(business_metrics.UE_CM_STATE_GAUGE_NAME, cmState(business_metrics.UE_CM_CONNECTED_VALUE)))
	require.Equal(t, 1.0, gauge(business_metrics.UE_CONNECTIVITY_GAUGE_NAME, accessType(threeGpp)))
	require.Equal(t, 1.0, gauge(business_metrics.PDU_SESSION_ACTIVE_GAUGE_NAME, accessType(threeGpp)))
	require.Equal(t, 1.0, gauge(business_metrics.HANDOVER_IN_PROGRESS_GAUGE_NAME,
		map[string]string{"type": business_metrics.HANDOVER_TYPE_NGAP_VALUE}))
	return ue
}

// requireNothingCounted checks that no UE is counted in the gauges newCountedTestUe fills.
func requireNothingCounted(t *testing.T, gauge func(string, map[string]string) float64) {
	t.Helper()
	require.Equal(t, 0.0, gauge(business_metrics.GMM_STATE_GAUGE_NAME, gmmState(context.Registered)))
	require.Equal(t, 0.0, gauge(business_metrics.GMM_STATE_GAUGE_NAME, gmmState(context.Authentication)))
	require.Equal(t, 0.0, gauge(business_metrics.UE_CM_STATE_GAUGE_NAME, cmState(business_metrics.UE_CM_CONNECTED_VALUE)))
	require.Equal(t, 0.0, gauge(business_metrics.UE_CM_STATE_GAUGE_NAME, cmState(business_metrics.UE_CM_IDLE_VALUE)))
	require.Equal(t, 0.0, gauge(business_metrics.UE_CONNECTIVITY_GAUGE_NAME, accessType(threeGpp)))
	require.Equal(t, 0.0, gauge(business_metrics.PDU_SESSION_ACTIVE_GAUGE_NAME, accessType(threeGpp)))
	require.Equal(t, 0.0, gauge(business_metrics.HANDOVER_IN_PROGRESS_GAUGE_NAME,
		map[string]string{"type": business_metrics.HANDOVER_TYPE_NGAP_VALUE}))
}

// A UE context removed in any state gives back what it counted, and is not counted again.
func TestRemoveGivesBackWhatTheUeCounted(t *testing.T) {
	gauge := newGauges(t)
	ue := newCountedTestUe(t, gauge)
	smContext, ok := ue.SmContextFindByPDUSessionID(5)
	require.True(t, ok)

	ue.Remove()
	// Handlers still running on the removed context, such as a PDU session establishment answered by the SMF
	ue.SetGmmState(threeGpp, context.Authentication)
	ue.StoreSmContext(6, smContext)

	requireNothingCounted(t, gauge)
}

// A UE context replaced in the pool by another one for the same SUPI, as when the UE registers again with its SUCI,
// gives back what it counted: nothing removes it.
func TestReplacedUeContextGivesBackWhatItCounted(t *testing.T) {
	gauge := newGauges(t)
	amfSelf := context.GetSelf()
	replaced := newCountedTestUe(t, gauge)
	amfSelf.AddAmfUeToUePool(replaced, "imsi-208930000000099")

	amfSelf.AddAmfUeToUePool(newMetricsTestUe(t), replaced.Supi)
	// Handlers still running on the replaced context
	replaced.SetGmmState(threeGpp, context.Authentication)

	requireNothingCounted(t, gauge)
}
