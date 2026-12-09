package sbi

import (
	"os"
	"os/exec"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	amf_context "github.com/free5gc/amf/internal/context"
	business "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/metrics/utils"
)

// Metrics enable switches have no reset API. Run the enabled fixture in a child
// test process so it cannot change metrics behavior of unrelated existing tests.
func TestIssue1321AccessPDUMetrics(t *testing.T) {
	const marker = "AMF_ISSUE1321_METRICS_CHILD"
	if os.Getenv(marker) != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestIssue1321AccessPDUMetrics$", "-test.v")
		cmd.Env = append(os.Environ(), marker+"=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("metrics fixture: %v\n%s", err, output)
		}
		return
	}
	collectors := business.GetPDUHandlerMetrics("issue1321")
	gauge := collectors[0].(*prometheus.GaugeVec)
	events := collectors[1].(*prometheus.CounterVec)
	utils.EnableBusinessMetrics()
	business.EnablePduMetrics()
	value := func(access models.AccessType) float64 {
		metric := &dto.Metric{}
		require.NoError(t, gauge.WithLabelValues(string(access)).Write(metric))
		return metric.GetGauge().GetValue()
	}
	releases := func(access models.AccessType) float64 {
		metric := &dto.Metric{}
		require.NoError(t, events.WithLabelValues(string(access), business.PDU_SESSION_RELEASE_EVENT).Write(metric))
		return metric.GetCounter().GetValue()
	}
	for _, target := range []models.AccessType{models.AccessType_3_GPP_ACCESS, models.AccessType_NON_3_GPP_ACCESS} {
		t.Run(string(target), func(t *testing.T) {
			f := newIssue1321Fixture(t)
			other := issue1321Other(target)
			f.ue.State[target].Set(amf_context.Registered)
			f.ue.State[other].Set(amf_context.Registered)
			beforeTarget, beforeOther := value(target), value(other)
			targetReleased, otherReleased := releases(target), releases(other)
			f.session(1, target)
			f.session(2, other)
			f.notify(t, target, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION)
			assert.Equal(t, beforeTarget, value(target))
			assert.Equal(t, beforeOther+1, value(other), "Other active PDU gauge is preserved")
			assert.Equal(t, targetReleased+1, releases(target))
			assert.Equal(t, otherReleased, releases(other), "no release event for Other")
			f.notify(t, target, models.Udm_UECM_DeregistrationReason_UE_INITIAL_REGISTRATION)
			assert.Equal(t, targetReleased+1, releases(target), "duplicate notification must not count another deletion")
		})
	}
}
