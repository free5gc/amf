package context

import (
	"time"

	business_metrics "github.com/free5gc/amf/internal/metrics/business"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
	"github.com/free5gc/util/metrics/utils"
)

// ueMetrics remembers how the business gauges count a UE on one access type. Each sync compares it with the UE's
// real state and moves the gauges by the difference, so a state change the gauges did not see cannot leave them
// wrong, and Remove takes back exactly what was counted.
type ueMetrics struct {
	gmmState  fsm.StateType // "" when not counted: Deregistered
	enterTime time.Time     // when gmmState was entered
	cmState   string        // "" before the first RanUe on this access type
}

func (m *ueMetrics) connected() bool {
	return m.gmmState == Registered && m.cmState == business_metrics.UE_CM_CONNECTED_VALUE
}

// moveTo moves the gauges from what m counts to what to counts.
func (m *ueMetrics) moveTo(anType models.AccessType, to ueMetrics) {
	if was, is := m.connected(), to.connected(); was && !is {
		business_metrics.DecrUeConnectivityGauge(anType)
	} else if !was && is {
		business_metrics.IncrUeConnectivityGauge(anType)
	}
	if to.gmmState != m.gmmState {
		if m.gmmState != "" {
			business_metrics.DecrGmmStateGauge(string(anType), string(m.gmmState), m.enterTime)
		}
		if to.gmmState != "" {
			business_metrics.IncrGmmStateGauge(string(anType), string(to.gmmState))
		}
		m.gmmState, m.enterTime = to.gmmState, time.Now()
	}
	if to.cmState != m.cmState {
		if m.cmState != "" {
			business_metrics.DecrUeCmStateGauge(anType, m.cmState)
		}
		if to.cmState != "" {
			business_metrics.IncrUeCmStateGauge(anType, to.cmState)
		}
		m.cmState = to.cmState
	}
}

// SetGmmState puts the UE in a 5GMM state outside the GMM state machine (a timer expiry, a replaced RanUe) and
// counts it.  Code outside the state machine uses it, never State[anType].Set.
func (ue *AmfUe) SetGmmState(anType models.AccessType, state fsm.StateType) {
	ue.RanUeMu.Lock()
	defer ue.RanUeMu.Unlock()
	ue.SetGmmStateLocked(anType, state)
}

// SetGmmStateLocked is SetGmmState for a caller that holds ue.RanUeMu.
func (ue *AmfUe) SetGmmStateLocked(anType models.AccessType, state fsm.StateType) {
	if from := ue.State[anType].Current(); from != state {
		ue.State[anType].Set(state)
		business_metrics.IncrGmmTransitionCounter(string(from), string(state))
	}
	ue.syncMetricsLocked()
}

// SyncMetrics moves the gauges to the UE's real state.  The GMM state machine calls it on each state entry.
func (ue *AmfUe) SyncMetrics() {
	if !utils.IsBusinessMetricsEnabled() {
		return
	}
	ue.RanUeMu.Lock()
	defer ue.RanUeMu.Unlock()
	ue.syncMetricsLocked()
}

// syncMetricsLocked syncs both access types: a GMM event can name another access type than the state it moves.
// The business metrics are enabled at start, before any UE context exists, or never: when they are off, no UE is
// counted and there is nothing to sync.
func (ue *AmfUe) syncMetricsLocked() {
	if !utils.IsBusinessMetricsEnabled() {
		return
	}
	for anType, m := range ue.countedAs {
		to := ueMetrics{gmmState: ue.State[anType].Current(), cmState: m.cmState}
		if to.gmmState == Deregistered {
			to.gmmState = ""
		}
		if ue.RanUe[anType] != nil {
			to.cmState = business_metrics.UE_CM_CONNECTED_VALUE
		} else if m.cmState != "" {
			to.cmState = business_metrics.UE_CM_IDLE_VALUE
		}
		m.moveTo(anType, to)
	}
}

// syncN2HandoverMetricLocked counts the UE in the N2 handovers in progress while its ongoing procedure on anType is
// an N2 handover.
func (ue *AmfUe) syncN2HandoverMetricLocked(anType models.AccessType) {
	if !utils.IsBusinessMetricsEnabled() {
		return
	}
	onGoing := ue.onGoing[anType]
	inHandover := onGoing != nil && onGoing.Procedure == OnGoingProcedureN2Handover
	if ue.n2HandoverCounted == nil || inHandover == ue.n2HandoverCounted[anType] {
		return
	}
	if inHandover {
		business_metrics.IncrHoInProgressGauge(business_metrics.HANDOVER_TYPE_NGAP_VALUE)
	} else {
		business_metrics.DecrHoInProgressGauge(business_metrics.HANDOVER_TYPE_NGAP_VALUE)
	}
	ue.n2HandoverCounted[anType] = inHandover
}

// releaseMetrics takes the UE out of every gauge, its PDU sessions included, for good.
func (ue *AmfUe) releaseMetrics() {
	ue.RanUeMu.Lock()
	for anType, m := range ue.countedAs {
		m.moveTo(anType, ueMetrics{})
	}
	ue.countedAs = nil
	// Under RanUeMu, which StoreSmContext holds while it counts a session: none is counted after this.
	ue.SmContextList.Range(func(_, value any) bool {
		if smContext, ok := value.(*SmContext); ok {
			smContext.uncountPduSession()
		}
		return true
	})
	ue.RanUeMu.Unlock()

	ue.onGoingMu.Lock()
	for _, counted := range ue.n2HandoverCounted {
		if counted {
			business_metrics.DecrHoInProgressGauge(business_metrics.HANDOVER_TYPE_NGAP_VALUE)
		}
	}
	ue.n2HandoverCounted = nil
	ue.onGoingMu.Unlock()
}
