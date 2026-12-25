package runreconcile

import (
	"context"
	"errors"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

// replaceStoredRecipe swaps in a valid read-only recipe under the pinned name.
func replaceStoredRecipe(t *testing.T, h *reconcileHarness) {
	t.Helper()
	current := &validationv1alpha1.ValidationRecipe{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Name: h.recipe.Name}, current); err != nil {
		t.Fatalf("read recipe: %v", err)
	}
	current.Spec.Risk = "read_only"
	current.Spec.Operations = append(current.Spec.Operations, current.Spec.Operations[0])
	if err := h.client.Update(context.Background(), current); err != nil {
		t.Fatalf("replace recipe: %v", err)
	}
}

func requireDigestMismatch(t *testing.T, err error) {
	t.Helper()
	var validation *validationFailure
	if !errors.As(err, &validation) || validation.Reason != "RecipeDigestMismatch" || validation.Message != "The resolved recipe does not match the pinned digest." {
		t.Fatalf("error %v, want exact RecipeDigestMismatch validation failure", err)
	}
}

func TestCleaningReplacedRecipeNeverCleansOrVerifies(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	replaceStoredRecipe(t, h)
	_, err := h.reconciler.cleanupPlans(context.Background(), storedRun(t, h))
	requireDigestMismatch(t, err)
	now := approvalTestNow
	h.reconciler.clock = func() time.Time { return now }
	reconcileOnce(t, h)
	now = now.Add(60 * time.Millisecond)
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || run.Status.Outcome != "" {
		t.Fatalf("replaced recipe cleanup state %+v, want ManualRecoveryRequired", run.Status)
	}
	if _, _, _, cleanups := h.executor.counts(); cleanups != 0 {
		t.Fatalf("replaced recipe drove %d cleanups", cleanups)
	}
}

func TestPostCleanupReplacedRecipeNeverCompletes(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateCleanupVerified, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	replaceStoredRecipe(t, h)
	_, err := h.reconciler.scanPostCleanupResidue(context.Background(), storedRun(t, h))
	requireDigestMismatch(t, err)
	now := approvalTestNow
	h.reconciler.clock = func() time.Time { return now }
	for range 3 {
		reconcileOnce(t, h)
		now = now.Add(60 * time.Millisecond)
	}
	run := storedRun(t, h)
	if run.Status.Phase == validationv1alpha1.PhaseCompleted || run.Status.Outcome != "" {
		t.Fatalf("replaced recipe completed: %+v", run.Status)
	}
}

func TestPostCleanupFallbackScanPropagatesListError(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
	replaceStoredRecipe(t, h)
	listErr := errors.New("job list unavailable")
	h.reconciler.reader = interceptor.NewClient(h.client.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if isUnstructuredJobList(list) {
				return listErr
			}
			return c.List(ctx, list, opts...)
		},
	})
	if _, err := h.reconciler.scanPostCleanupResidue(context.Background(), storedRun(t, h)); !errors.Is(err, listErr) {
		t.Fatalf("error %v, want the scanner list error", err)
	}
}

func TestManualRecoveryReplacedRecipeNeverResumes(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedMRRRun(t, h, retryExhaustedFact())
	replaceStoredRecipe(t, h)
	// The first pass is consumed by the terminal-evidence migration.
	reconcileOnce(t, h)
	_, err := h.reconciler.Reconcile(context.Background(), h.key)
	requireDigestMismatch(t, err)
	if run := storedRun(t, h); run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("replaced recipe resumed into %s", run.Status.Phase)
	}
}

func TestReadOnlyReplacementCannotDisableEmergencyControl(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	replaceStoredRecipe(t, h)
	if !emergencySuspendActive(h.reconciler.withEmergencyControlFact(context.Background(), storedRun(t, h))) {
		t.Fatal("read-only replacement bypassed the unreadable EmergencyControl denial")
	}
}
