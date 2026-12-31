package runreconcile

import (
	"errors"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// failingRegisterer rejects every registration with a nonduplicate error.
type failingRegisterer struct{ err error }

func (f failingRegisterer) Register(prometheus.Collector) error  { return f.err }
func (f failingRegisterer) MustRegister(...prometheus.Collector) {}
func (f failingRegisterer) Unregister(prometheus.Collector) bool { return false }

func TestMetricsRegistrationFailureReturnsError(t *testing.T) {
	injected := errors.New("injected registration failure")
	metrics, err := NewMetrics(failingRegisterer{err: injected})
	if err == nil {
		t.Fatal("registration failure did not return an error")
	}
	if metrics != nil {
		t.Fatal("registration failure returned a metrics instance")
	}
	if !errors.Is(err, injected) {
		t.Fatalf("registration error does not preserve the cause: %v", err)
	}
}

func TestMetricsDuplicateRegistrationReusesCollector(t *testing.T) {
	registry := prometheus.NewRegistry()
	first, err := NewMetrics(registry)
	if err != nil {
		t.Fatalf("first registration: %v", err)
	}
	second, err := NewMetrics(registry)
	if err != nil {
		t.Fatalf("duplicate registration must reuse the collector, not fail: %v", err)
	}
	if first.ReconcileTotal != second.ReconcileTotal {
		t.Fatal("duplicate registration did not reuse the existing collector")
	}
}
