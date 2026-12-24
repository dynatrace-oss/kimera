package runreconcile

import (
	"context"
	"testing"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestControllerAdapterTranslatesResult(t *testing.T) {
	h := newReconcileHarness(t, "", "op_a")
	controller := NewController(h.reconciler)
	result, err := controller.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(h.run)})
	if err != nil {
		t.Fatalf("adapter reconcile: %v", err)
	}
	if result.RequeueAfter != phaseProgressRequeue {
		t.Fatalf("adapter dropped requeue result: %+v", result)
	}
}
