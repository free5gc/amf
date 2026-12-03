package ngap

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	business_metrics "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/util/metrics/utils"
)

// A completed N2 handover is observed in the handover duration histogram.
func TestN2HandoverDurationObserved(t *testing.T) {
	utils.EnableBusinessMetrics()
	business_metrics.EnableHandoverMetrics()
	reg := prometheus.NewRegistry()
	reg.MustRegister(business_metrics.GetHandoverHandlerMetrics("test")...)
	e := newHoTestEnv(t, true)

	dispatchMain(e.tgtRan, newHoTestAck(e, 7, 5), nil)
	dispatchMain(e.tgtRan, newHoTestNotify(e, 7), nil)

	require.Same(t, e.tgt, e.amfUe.RanUe[hoTestAnType], "handover not completed")
	families, err := reg.Gather()
	require.NoError(t, err)
	var observed uint64
	for _, family := range families {
		if family.GetName() != "test_"+business_metrics.SUBSYSTEM_NAME+"_"+
			business_metrics.HANDOVER_DURATION_HISTOGRAM_NAME {
			continue
		}
		for _, metric := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			if labels[business_metrics.HANDOVER_TYPE_LABEL] == business_metrics.HANDOVER_TYPE_NGAP_VALUE &&
				labels[business_metrics.HANDOVER_EVENT_LABEL] == utils.SuccessMetric {
				observed += metric.GetHistogram().GetSampleCount()
			}
		}
	}
	require.Equal(t, uint64(1), observed, "N2 handover duration not observed")
}
