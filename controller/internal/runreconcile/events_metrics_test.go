package runreconcile

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	prometheusmodel "github.com/prometheus/client_model/go"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

func TestTransitionEmitsEventAndMetrics(t *testing.T) {
	h := newReconcileHarness(t, "", "op_a")
	events := events.NewFakeRecorder(4)
	registry := prometheus.NewRegistry()
	metrics := NewMetrics(registry)
	h.reconciler.events = events
	h.reconciler.metrics = metrics
	reconcileOnce(t, h)
	select {
	case event := <-events.Events:
		if !strings.Contains(event, "ValidationRunPhase") || !strings.Contains(event, "Accepted") {
			t.Fatalf("unexpected transition event %q", event)
		}
	default:
		t.Fatal("phase transition emitted no event")
	}
	counter, err := metrics.PhaseTransitions.GetMetricWithLabelValues("", "Accepted")
	if err != nil {
		t.Fatal(err)
	}
	if got := counterValue(counter); got != 1 {
		t.Fatalf("phase transition counter %v, want 1", got)
	}
	counter, err = metrics.ReconcileTotal.GetMetricWithLabelValues("success")
	if err != nil {
		t.Fatal(err)
	}
	if got := counterValue(counter); got != 1 {
		t.Fatalf("reconcile counter %v, want 1", got)
	}
}

func TestValidationDenialEmitsWarningEvent(t *testing.T) {
	h := newReconcileHarness(t, "Accepted", "op_a")
	events := events.NewFakeRecorder(4)
	h.reconciler.events = events
	h.run.Spec.RecipeDigest = strings.Repeat("0", 64)
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	for range 2 {
		select {
		case event := <-events.Events:
			if strings.Contains(event, "Warning") && strings.Contains(event, "RecipeDigestMismatch") {
				return
			}
		default:
			t.Fatal("validation denial emitted no warning event")
		}
	}
	t.Fatal("validation denial emitted no warning event")
}

func counterValue(counter prometheus.Counter) float64 {
	metric := &prometheusmodel.Metric{}
	if err := counter.Write(metric); err != nil {
		return -1
	}
	return metric.GetCounter().GetValue()
}

type denyAllPreflight struct{}

func (denyAllPreflight) Check(context.Context, []AccessRequirement) error { return ErrPreflightDenied }

func TestPermissionPreflightDenialUsesBoundedLongRequeue(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseAwaitingApproval, "op_a")
	deny := denyAllPreflight{}
	h.reconciler.preflight = deny
	h.reconciler.approval.preflight = deny
	h.run.CreationTimestamp = metav1.NewTime(approvalTestNow.Add(-time.Minute))
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	result, err := h.reconciler.Reconcile(context.Background(), h.key)
	if err != nil {
		t.Fatalf("permission denial returned hot error: %v", err)
	}
	if result.RequeueAfter != permdeny.DefaultRequeueAfter {
		t.Fatalf("requeue %v, want bounded long requeue %v", result.RequeueAfter, permdeny.DefaultRequeueAfter)
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionPermissionsVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != permdeny.Reason {
		t.Fatalf("permission condition %+v", run.Status.Conditions)
	}
}
