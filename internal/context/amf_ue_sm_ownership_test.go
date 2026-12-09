package context

import (
	"os"
	"os/exec"
	"regexp"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/metrics/utils"
)

// The enable switches have no reset. Keep enabled collectors in a child process
// so these tests cannot change unrelated context tests' metrics behavior.
func smOwnershipMetricsChild(t *testing.T) bool {
	t.Helper()
	const marker = "AMF_SM_OWNERSHIP_METRICS_TEST"
	if os.Getenv(marker) == t.Name() {
		return true
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v")
	cmd.Env = append(os.Environ(), marker+"="+t.Name())
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("metrics child: %v\n%s", err, output)
	}
	return false
}

type smOwnershipMetrics struct {
	active *prometheus.GaugeVec
	events *prometheus.CounterVec
}

func newSMOwnershipMetrics() smOwnershipMetrics {
	c := business.GetPDUHandlerMetrics("ownership")
	utils.EnableBusinessMetrics()
	business.EnablePduMetrics()
	return smOwnershipMetrics{c[0].(*prometheus.GaugeVec), c[1].(*prometheus.CounterVec)}
}

func (m smOwnershipMetrics) assert(t *testing.T, access models.AccessType, active, released float64) {
	t.Helper()
	metric := &dto.Metric{}
	require.NoError(t, m.active.WithLabelValues(string(access)).Write(metric))
	assert.Equal(t, active, metric.GetGauge().GetValue(), "active: %s", access)
	metric = &dto.Metric{}
	require.NoError(t, m.events.WithLabelValues(string(access), business.PDU_SESSION_RELEASE_EVENT).Write(metric))
	assert.Equal(t, released, metric.GetCounter().GetValue(), "released: %s", access)
}

func newOwnershipSM(id int32, access models.AccessType) *SmContext {
	sm := NewSmContext(id)
	sm.SetAccessType(access)
	return sm
}

func TestCompareAndDeleteSmContextReplacement(t *testing.T) {
	if !smOwnershipMetricsChild(t) {
		return
	}
	m := newSMOwnershipMetrics()
	ue := &AmfUe{}
	old := newOwnershipSM(1, models.AccessType_3_GPP_ACCESS)
	ue.StoreSmContext(1, old)
	captured, replaceDone := make(chan struct{}), make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		expected, ok := ue.SmContextFindByPDUSessionID(1)
		if !ok {
			result <- true
			return
		}
		close(captured)
		<-replaceDone
		result <- ue.CompareAndDeleteSmContext(1, expected)
	}()
	<-captured
	replacement := newOwnershipSM(1, models.AccessType_NON_3_GPP_ACCESS)
	ue.StoreSmContext(1, replacement)
	close(replaceDone)
	assert.False(t, <-result)
	actual, ok := ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	assert.Same(t, replacement, actual)
	// Store's existing replacement-creation accounting is outside this delete
	// contract: a lost CAS must change neither label, regardless of that baseline.
	m.assert(t, models.AccessType_3_GPP_ACCESS, 1, 0)
	m.assert(t, models.AccessType_NON_3_GPP_ACCESS, 1, 0)
	require.True(t, ue.CompareAndDeleteSmContext(1, replacement))
	m.assert(t, models.AccessType_NON_3_GPP_ACCESS, 0, 1)
}

func TestCompareAndDeleteSmContextDuplicate(t *testing.T) {
	if !smOwnershipMetricsChild(t) {
		return
	}
	m := newSMOwnershipMetrics()
	ue := &AmfUe{}
	sm := newOwnershipSM(1, models.AccessType_NON_3_GPP_ACCESS)
	ue.StoreSmContext(1, sm)
	const workers = 32
	start := make(chan struct{})
	results := make(chan bool, workers)
	for range workers {
		go func() { <-start; results <- ue.CompareAndDeleteSmContext(1, sm) }()
	}
	close(start)
	successes := 0
	for range workers {
		if <-results {
			successes++
		}
	}
	assert.Equal(t, 1, successes)
	_, ok := ue.SmContextFindByPDUSessionID(1)
	assert.False(t, ok)
	assert.False(t, ue.CompareAndDeleteSmContext(1, sm))
	m.assert(t, models.AccessType_NON_3_GPP_ACCESS, 0, 1)
	m.assert(t, models.AccessType_3_GPP_ACCESS, 0, 0)
}

func TestDeleteSmContextOwnershipAndMetrics(t *testing.T) {
	if !smOwnershipMetricsChild(t) {
		return
	}
	m := newSMOwnershipMetrics()
	ue := &AmfUe{}
	sm := newOwnershipSM(1, models.AccessType_NON_3_GPP_ACCESS)
	ue.StoreSmContext(1, sm)
	ue.DeleteSmContext(1, models.AccessType_3_GPP_ACCESS) // stale access must not relabel or delete
	actual, ok := ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	assert.Same(t, sm, actual)
	m.assert(t, models.AccessType_NON_3_GPP_ACCESS, 1, 0)
	m.assert(t, models.AccessType_3_GPP_ACCESS, 0, 0)
	ue.DeleteSmContext(1, models.AccessType_NON_3_GPP_ACCESS)
	ue.DeleteSmContext(1, models.AccessType_NON_3_GPP_ACCESS)
	ue.DeleteSmContext(99, models.AccessType_3_GPP_ACCESS)
	m.assert(t, models.AccessType_NON_3_GPP_ACCESS, 0, 1)
	m.assert(t, models.AccessType_3_GPP_ACCESS, 0, 0)
	// A newer context of the other access survives a stale access-specific delete.
	replacement := newOwnershipSM(1, models.AccessType_3_GPP_ACCESS)
	ue.StoreSmContext(1, replacement)
	ue.DeleteSmContext(1, models.AccessType_NON_3_GPP_ACCESS)
	actual, ok = ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	assert.Same(t, replacement, actual)
	m.assert(t, models.AccessType_3_GPP_ACCESS, 1, 0)
	ue.DeleteAllSmContexts()
	m.assert(t, models.AccessType_3_GPP_ACCESS, 0, 1)
}

func TestCompareAndDeleteSmContextInvalidExpected(t *testing.T) {
	if !smOwnershipMetricsChild(t) {
		return
	}
	m := newSMOwnershipMetrics()
	ue := &AmfUe{}
	sm := newOwnershipSM(1, models.AccessType_3_GPP_ACCESS)
	ue.StoreSmContext(1, sm)
	assert.False(t, ue.CompareAndDeleteSmContext(1, nil))
	assert.False(t, ue.CompareAndDeleteSmContext(1, newOwnershipSM(1, models.AccessType_3_GPP_ACCESS)))
	// Even a pool alias must not permit an ID that differs from expected's ID.
	ue.SmContextList.Store(int32(2), sm)
	assert.False(t, ue.CompareAndDeleteSmContext(2, sm))
	ue.SmContextList.Delete(int32(2))
	actual, ok := ue.SmContextFindByPDUSessionID(1)
	require.True(t, ok)
	assert.Same(t, sm, actual)
	m.assert(t, models.AccessType_3_GPP_ACCESS, 1, 0)
	ue.SmContextList.Store(int32(3), (*SmContext)(nil))
	ue.DeleteSmContext(3, models.AccessType_3_GPP_ACCESS)
	ue.DeleteAllSmContexts()
	m.assert(t, models.AccessType_3_GPP_ACCESS, 0, 1)
}

func TestDeleteAllSmContextsConcurrentMetrics(t *testing.T) {
	if !smOwnershipMetricsChild(t) {
		return
	}
	m := newSMOwnershipMetrics()
	ue := &AmfUe{}
	for id := int32(1); id <= 32; id++ {
		access := models.AccessType_3_GPP_ACCESS
		if id%2 == 0 {
			access = models.AccessType_NON_3_GPP_ACCESS
		}
		ue.StoreSmContext(id, newOwnershipSM(id, access))
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 16 {
		wg.Go(func() { <-start; ue.DeleteAllSmContexts() })
	}
	close(start)
	wg.Wait()
	ue.DeleteAllSmContexts()
	count := 0
	ue.SmContextList.Range(func(_, _ interface{}) bool { count++; return true })
	assert.Zero(t, count)
	m.assert(t, models.AccessType_3_GPP_ACCESS, 0, 16)
	m.assert(t, models.AccessType_NON_3_GPP_ACCESS, 0, 16)
}
