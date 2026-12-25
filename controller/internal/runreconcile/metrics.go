package runreconcile

import (
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

type Metrics struct {
	ReconcileTotal   *prometheus.CounterVec
	PhaseTransitions *prometheus.CounterVec
}

// NewMetrics registers both collectors and returns the registration error rather than
// panicking. An already-registered matching collector is reused; every other registration
// failure is an error the operator startup surfaces.
func NewMetrics(reg prometheus.Registerer) (*Metrics, error) {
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
	reconciles, err := registerCounterVec(reg, metrics.ReconcileTotal)
	if err != nil {
		return nil, fmt.Errorf("register reconcile metrics: %w", err)
	}
	metrics.ReconcileTotal = reconciles
	transitions, err := registerCounterVec(reg, metrics.PhaseTransitions)
	if err != nil {
		return nil, fmt.Errorf("register phase transition metrics: %w", err)
	}
	metrics.PhaseTransitions = transitions
	return metrics, nil
}

func registerCounterVec(reg prometheus.Registerer, counter *prometheus.CounterVec) (*prometheus.CounterVec, error) {
	if err := reg.Register(counter); err != nil {
		if already, ok := err.(prometheus.AlreadyRegisteredError); ok {
			if existing, ok := already.ExistingCollector.(*prometheus.CounterVec); ok {
				return existing, nil
			}
		}
		return nil, err
	}
	return counter, nil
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
