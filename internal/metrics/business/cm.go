package business

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/metrics/utils"
)

// ueCmStateGauge Connection Management different state (either cm-idle or cm-connected) Gauge
var (
	ueCmStateGauge *prometheus.GaugeVec
)

func GetUECMHandlerMetrics(namespace string) []prometheus.Collector {
	var collectors []prometheus.Collector

	ueCmStateGauge = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Subsystem: SUBSYSTEM_NAME,
			Name:      UE_CM_STATE_GAUGE_NAME,
			Help:      UE_CM_STATE_GAUGE_DESC,
		},
		[]string{UE_CM_ACCESS_TYPE_LABEL, UE_CM_STATE_LABEL},
	)

	initCmStateGauge()

	collectors = append(collectors, ueCmStateGauge)

	return collectors
}

func initCmStateGauge() {
	states := []string{UE_CM_CONNECTED_VALUE, UE_CM_IDLE_VALUE}

	for _, accessType := range AccessTypes {
		for _, state := range states {
			ueCmStateGauge.With(prometheus.Labels{
				UE_CM_ACCESS_TYPE_LABEL: accessType,
				UE_CM_STATE_LABEL:       state,
			}).Set(0)
		}
	}
}

func IncrUeCmStateGauge(accessType models.AccessType, state string) {
	if utils.IsBusinessMetricsEnabled() && IsUeCmMetricsEnabled() {
		ueCmStateGauge.With(prometheus.Labels{
			UE_CM_ACCESS_TYPE_LABEL: string(accessType),
			UE_CM_STATE_LABEL:       state,
		}).Inc()
	}
}

func DecrUeCmStateGauge(accessType models.AccessType, state string) {
	if utils.IsBusinessMetricsEnabled() && IsUeCmMetricsEnabled() {
		ueCmStateGauge.With(prometheus.Labels{
			UE_CM_ACCESS_TYPE_LABEL: string(accessType),
			UE_CM_STATE_LABEL:       state,
		}).Dec()
	}
}
