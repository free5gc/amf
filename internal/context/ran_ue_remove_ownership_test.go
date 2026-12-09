package context

import (
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/amf/internal/logger"
	business "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/idgenerator"
	"github.com/free5gc/util/metrics/utils"
)

func ownershipSingleRanID(t *testing.T) (*AmfRan, int64) {
	t.Helper()
	previous := amfUeNGAPIDGenerator
	id := MaxValueOfAmfUeNgapId - 1
	_, occupied := GetSelf().RanUePool.Load(id)
	require.False(t, occupied)
	amfUeNGAPIDGenerator = idgenerator.NewGenerator(id, id)
	t.Cleanup(func() { GetSelf().RanUePool.Delete(id); amfUeNGAPIDGenerator = previous })
	return &AmfRan{AnType: models.AccessType_3_GPP_ACCESS, Log: logger.NgapLog}, id
}

func TestConcurrentRanUeRemove(t *testing.T) {
	if !smOwnershipMetricsChild(t) {
		return
	}
	cm := business.GetUECMHandlerMetrics("ownership")[0].(*prometheus.GaugeVec)
	utils.EnableBusinessMetrics()
	business.EnableUeCmMetrics()
	ran, id := ownershipSingleRanID(t)
	assertCM := func(connected, idle float64) {
		metric := &dto.Metric{}
		require.NoError(t, cm.WithLabelValues(string(ran.AnType), business.UE_CM_CONNECTED_VALUE).Write(metric))
		assert.Equal(t, connected, metric.GetGauge().GetValue())
		metric = &dto.Metric{}
		require.NoError(t, cm.WithLabelValues(string(ran.AnType), business.UE_CM_IDLE_VALUE).Write(metric))
		assert.Equal(t, idle, metric.GetGauge().GetValue())
	}
	old, err := ran.NewRanUe(1)
	require.NoError(t, err)
	ue := &AmfUe{}
	ue.init()
	ue.AttachRanUe(old)
	// The low-level AttachRanUe only sets links; seed its connected accounting.
	business.IncrUeCmConnectedStateGauge(ran.AnType)
	// Same-instance concurrent Remove must also serialize plain handover unlink,
	// not just make the final global pool CAS safe.
	peer := &RanUe{SourceUe: old}
	old.TargetUe = peer
	const workers = 32
	start := make(chan struct{})
	results := make(chan error, workers)
	for range workers {
		go func() { <-start; results <- old.Remove() }()
	}
	close(start)
	for range workers {
		require.NoError(t, <-results)
	}
	assert.Nil(t, ue.GetRanUe(ran.AnType))
	assert.Nil(t, old.GetAmfUe())
	assert.Nil(t, old.TargetUe)
	assert.Nil(t, peer.SourceUe)
	assert.Nil(t, ran.RanUeFindByRanUeNgapID(1))
	assert.Nil(t, GetSelf().RanUeFindByAmfUeNgapID(id))
	assertCM(0, 1)
	replacement, err := ran.NewRanUe(2)
	require.NoError(t, err)
	ue.AttachRanUe(replacement)
	business.DecrUeCmIdleStateGauge(ran.AnType)
	business.IncrUeCmConnectedStateGauge(ran.AnType)
	// The same old instance stays terminal after its ID has been reused.
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			if removeErr := old.Remove(); removeErr != nil {
				t.Error(removeErr)
			}
		})
	}
	wg.Wait()
	assert.Same(t, replacement, ue.GetRanUe(ran.AnType))
	assert.Same(t, replacement, GetSelf().RanUeFindByAmfUeNgapID(id))
	assertCM(1, 0)
	_, err = ran.NewRanUe(3)
	assert.Error(t, err, "replacement's ID remains allocated")
	require.NoError(t, replacement.Remove())
	assertCM(0, 1)
}

func TestRanUeRemoveGlobalReplacementOwnership(t *testing.T) {
	ran, id := ownershipSingleRanID(t)
	old, err := ran.NewRanUe(1)
	require.NoError(t, err)
	// Replace global ownership BEFORE old's first Remove: this tests CAS failure,
	// independently of the completed-removal flag suppressing a second call.
	replacement := &RanUe{Ran: ran, AmfUeNgapId: id, RanUeNgapId: 2, Log: logger.NgapLog}
	GetSelf().RanUePool.Store(id, replacement)
	ran.RanUeList.Store(int64(2), replacement)
	require.NoError(t, old.Remove())
	assert.Same(t, replacement, GetSelf().RanUeFindByAmfUeNgapID(id))
	assert.Same(t, replacement, ran.RanUeFindByRanUeNgapID(2))
	_, err = ran.NewRanUe(3)
	assert.Error(t, err, "a failed global CAS cannot free replacement's lease")
	require.NoError(t, replacement.Remove())
}
