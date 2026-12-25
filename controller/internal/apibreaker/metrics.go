package apibreaker

import "github.com/prometheus/client_golang/prometheus"

type Metrics struct {
	State *prometheus.GaugeVec
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	gauge := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "kimera",
		Subsystem: "dependency_breaker",
		Name:      "state",
		Help:      "Dependency circuit breaker state: 0 closed, 0.5 half-open, 1 open.",
	}, []string{"breaker"})
	if err := reg.Register(gauge); err != nil {
		if already, ok := err.(prometheus.AlreadyRegisteredError); ok {
			if existing, ok := already.ExistingCollector.(*prometheus.GaugeVec); ok {
				gauge = existing
			}
		}
	}
	return &Metrics{State: gauge}
}

func (m *Metrics) Observe(name string, state State) {
	if m == nil {
		return
	}
	m.State.WithLabelValues(name).Set(stateValue(state))
}

func stateValue(state State) float64 {
	switch state {
	case StateOpen:
		return 1
	case StateHalfOpen:
		return 0.5
	default:
		return 0
	}
}
