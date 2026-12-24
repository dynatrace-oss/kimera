package runreconcile

import "github.com/prometheus/client_golang/prometheus"

type Metrics struct {
	ReconcileTotal   *prometheus.CounterVec
	PhaseTransitions *prometheus.CounterVec
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	metrics := &Metrics{
		ReconcileTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kimera",
			Subsystem: "validationrun",
			Name:      "reconciles_total",
			Help:      "ValidationRun reconcile results.",
		}, []string{"result"}),
		PhaseTransitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "kimera",
			Subsystem: "validationrun",
			Name:      "phase_transitions_total",
			Help:      "ValidationRun phase transitions.",
		}, []string{"from", "to"}),
	}
	metrics.ReconcileTotal = registerCounterVec(reg, metrics.ReconcileTotal)
	metrics.PhaseTransitions = registerCounterVec(reg, metrics.PhaseTransitions)
	return metrics
}

func registerCounterVec(reg prometheus.Registerer, counter *prometheus.CounterVec) *prometheus.CounterVec {
	if err := reg.Register(counter); err != nil {
		if already, ok := err.(prometheus.AlreadyRegisteredError); ok {
			if existing, ok := already.ExistingCollector.(*prometheus.CounterVec); ok {
				return existing
			}
		}
		panic(err)
	}
	return counter
}

func (m *Metrics) observeReconcile(err error) {
	if m == nil {
		return
	}
	result := "success"
	if err != nil {
		result = "error"
	}
	m.ReconcileTotal.WithLabelValues(result).Inc()
}

func (m *Metrics) observeTransition(from, to string) {
	if m == nil || from == to {
		return
	}
	m.PhaseTransitions.WithLabelValues(from, to).Inc()
}
