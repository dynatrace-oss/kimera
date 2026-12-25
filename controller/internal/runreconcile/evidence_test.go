package runreconcile

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	apicommon "github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/operations/opoutwrite"
)

func observingHarness(t *testing.T, operationTypes ...string) *reconcileHarness {
	t.Helper()
	h := newReconcileHarness(t, validationv1alpha1.PhaseObserving, operationTypes...)
	now := h.reconciler.clock()
	setCondition(&h.run.Status, h.run.Generation, ConditionExecutionComplete, apicommon.ConditionTrue, "ExecutionFinished", "Every planned operation finished.", now)
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	return h
}

// seedOutputEvidence writes a valid output object and applied receipt for the first plan step.
func seedOutputEvidence(t *testing.T, h *reconcileHarness, operationType, operationID string) {
	t.Helper()
	plans := bindFixturePlanFor(t, h)
	var plan runplan.BoundInvocation
	found := false
	for _, candidate := range plans {
		if candidate.OperationType == operationType {
			plan = candidate
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("operation type %s missing from plan", operationType)
	}
	inputs := []operations.FactInput{{Key: "observed", State: "observed", Value: true, Source: "derived", EvidenceRefs: []string{"probe:test-evidence"}}}
	built, err := operations.BuildOutput(plan.Entry, plan.InvocationDigest, inputs)
	if err != nil {
		t.Fatal(err)
	}
	controller := true
	noBlock := false
	object := &validationv1alpha1.OperationOutput{
		ObjectMeta: metav1.ObjectMeta{
			Name:      opoutwrite.Name(operationID),
			Namespace: "kimera-system",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         "validation.kimera.dev/v1alpha1",
				Kind:               "ValidationRun",
				Name:               h.run.Name,
				UID:                types.UID(approvalTestRunUID),
				Controller:         &controller,
				BlockOwnerDeletion: &noBlock,
			}},
		},
		Spec: validationv1alpha1.OperationOutputSpec{
			RunUID:       approvalTestRunUID,
			OperationID:  operationID,
			OutputDigest: built.Digest,
			Output:       string(built.Canonical),
		},
	}
	if err := h.client.Create(context.Background(), object); err != nil {
		t.Fatal(err)
	}
	seedReceipt(h, operationID, plan.PlanStepDigest, validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	for i := range h.run.Status.Receipts {
		if h.run.Status.Receipts[i].OperationID == operationID {
			h.run.Status.Receipts[i].Result = outputHandlePrefix + built.Digest
		}
	}
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
}

// staleObservingEntry backdates the ExecutionComplete transition proof so the evidence window
// boundary is already passed. upsertCondition preserves first-written transition times, so the
// test rewrites the stored array entry directly.
func staleObservingEntry(t *testing.T, h *reconcileHarness) {
	t.Helper()
	run := storedRun(t, h)
	stale := apicommon.Timestamp(h.reconciler.clock().Add(-time.Hour).UTC().Format(time.RFC3339))
	for i := range run.Status.Conditions {
		if run.Status.Conditions[i].Type == ConditionExecutionComplete {
			run.Status.Conditions[i].LastTransitionTime = stale
		}
	}
	if err := h.client.Status().Update(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	syncHarnessRun(t, h)
}

func bindFixturePlanFor(t *testing.T, h *reconcileHarness) []runplan.BoundInvocation {
	t.Helper()
	sequence, err := validateRecipePure(h.recipe.Spec, h.catalog)
	if err != nil {
		t.Fatal(err)
	}
	plans, err := bindValidatedOperations(h.run, sequence, configuredIdentities(h.reconciler.config))
	if err != nil {
		t.Fatal(err)
	}
	return plans
}

func TestObservingCompletesEarlyWithValidatedEvidence(t *testing.T) {
	h := observingHarness(t, "op_a")
	seedOutputEvidence(t, h, "op_a", reconcilerOpUID1)
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("validated evidence did not finish observing: %+v", run.Status)
	}
	condition, ok := getCondition(&run.Status, ConditionEvidenceComplete)
	if !ok || condition.Status != apicommon.ConditionTrue {
		t.Fatalf("evidence-complete condition missing: %+v", run.Status.Conditions)
	}
	if run.Status.TerminalCause != "" {
		t.Fatalf("evidence completion wrote a terminal cause: %q", run.Status.TerminalCause)
	}
}

func TestObservingIncompleteBeforeWindowKeepsPending(t *testing.T) {
	h := observingHarness(t, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	result := reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseObserving {
		t.Fatalf("incomplete evidence left observing early: %+v", run.Status)
	}
	condition, ok := getCondition(&run.Status, ConditionEvidenceComplete)
	if !ok || condition.Status != apicommon.ConditionUnknown || condition.Reason != "EvidencePending" {
		t.Fatalf("pending condition %+v", condition)
	}
	if result.RequeueAfter <= 0 || result.RequeueAfter > cleanupObserveRequeue {
		t.Fatalf("requeue %v outside the bounded evidence cadence", result.RequeueAfter)
	}
}

func TestObservingIncompleteAtBoundaryWritesInconclusive(t *testing.T) {
	h := observingHarness(t, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	staleObservingEntry(t, h)
	reconcileOnce(t, h)
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionEvidenceComplete)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "EvidenceIncomplete" {
		t.Fatalf("boundary evidence condition %+v", condition)
	}
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("boundary incomplete did not finish observing: %+v", run.Status)
	}
	if run.Status.TerminalCause != "" {
		t.Fatalf("inconclusive evidence wrote a terminal cause: %q", run.Status.TerminalCause)
	}
}

func TestObservingCompleteAtBoundaryStillAccepted(t *testing.T) {
	h := observingHarness(t, "op_a")
	seedOutputEvidence(t, h, "op_a", reconcilerOpUID1)
	staleObservingEntry(t, h)
	reconcileOnce(t, h)
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionEvidenceComplete)
	if !ok || condition.Status != apicommon.ConditionTrue {
		t.Fatalf("complete-at-boundary evidence rejected: %+v", run.Status.Conditions)
	}
}

func TestEvidenceEvaluatorRejectsForeignSubstitution(t *testing.T) {
	h := observingHarness(t, "op_a")
	seedOutputEvidence(t, h, "op_a", reconcilerOpUID1)
	stored := &validationv1alpha1.OperationOutput{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: opoutwrite.Name(reconcilerOpUID1)}, stored); err != nil {
		t.Fatal(err)
	}
	stored.Spec.Output = strings.Replace(stored.Spec.Output, "\"assertions\":[]", "\"assertions\":[] ", 1)
	if err := h.client.Update(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	plans := bindFixturePlanFor(t, h)
	verdict := evaluateEvidence(context.Background(), h.client, storedRun(t, h), h.recipe.Spec.EvidenceRequirements, plans, "kimera-system")
	if verdict != evidenceIncomplete {
		t.Fatalf("substituted output evaluated %v, want incomplete", verdict)
	}
}

func TestEvidenceEvaluatorVocabulary(t *testing.T) {
	h := observingHarness(t, "op_a")
	plans := bindFixturePlanFor(t, h)
	run := storedRun(t, h)
	for _, tc := range []struct {
		name         string
		requirements []string
		want         evidenceVerdict
	}{
		{name: "empty set never vacuously complete", requirements: nil, want: evidenceIncomplete},
		{name: "unknown token", requirements: []string{"unknown_requirement"}, want: evidenceIncomplete},
		{name: "bundle reference never completes", requirements: []string{"observation_reference", "bundle_reference"}, want: evidenceIncomplete},
		{name: "missing receipts incomplete", requirements: []string{"observation_reference"}, want: evidenceIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verdict := evaluateEvidence(context.Background(), h.client, run, tc.requirements, plans, "kimera-system")
			if verdict != tc.want {
				t.Fatalf("verdict %v, want %v", verdict, tc.want)
			}
		})
	}
}

func TestEvidenceEvaluatorZeroPlanStepsIncomplete(t *testing.T) {
	h := observingHarness(t, "op_a")
	run := storedRun(t, h)
	verdict := evaluateEvidence(context.Background(), h.client, run, []string{"observation_reference"}, nil, "kimera-system")
	if verdict != evidenceIncomplete {
		t.Fatalf("zero-step execution evaluated %v, want incomplete", verdict)
	}
}

// syncHarnessRun refreshes the in-memory harness run after direct client writes, so later
// seedReceipt-style mutations apply to the current resource version.
func syncHarnessRun(t *testing.T, h *reconcileHarness) {
	t.Helper()
	fresh := storedRun(t, h)
	h.run.Status = *fresh.Status.DeepCopy()
	h.run.Spec = *fresh.Spec.DeepCopy()
	h.run.ResourceVersion = fresh.ResourceVersion
}

// pinRecipeWindow rewrites the harness recipe observation window and re-pins the run digest,
// exactly as a distinct recipe object would shape one run.
func pinRecipeWindow(t *testing.T, h *reconcileHarness, window time.Duration) {
	t.Helper()
	recipe := &validationv1alpha1.ValidationRecipe{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Name: h.recipe.Name}, recipe); err != nil {
		t.Fatal(err)
	}
	recipe.Spec.ObservationWindow = &metav1.Duration{Duration: window}
	if err := h.client.Update(context.Background(), recipe); err != nil {
		t.Fatal(err)
	}
	digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		t.Fatal(err)
	}
	run := storedRun(t, h)
	run.Spec.RecipeDigest = digest
	if err := h.client.Update(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	h.recipe = recipe
	syncHarnessRun(t, h)
}

func TestEvidenceWindowIsRecipeOwned(t *testing.T) {
	t.Run("long recipe window keeps pending past the operator default", func(t *testing.T) {
		h := observingHarness(t, "op_a")
		pinRecipeWindow(t, h, time.Hour)
		seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
		if err := h.client.Status().Update(context.Background(), h.run); err != nil {
			t.Fatal(err)
		}
		// The operator default is 20ms; the run is 40ms past entry, beyond the default but
		// inside the recipe window.
		run := storedRun(t, h)
		entry := apicommon.Timestamp(h.reconciler.clock().Add(-40 * time.Millisecond).UTC().Format(time.RFC3339))
		for i := range run.Status.Conditions {
			if run.Status.Conditions[i].Type == ConditionExecutionComplete {
				run.Status.Conditions[i].LastTransitionTime = entry
			}
		}
		if err := h.client.Status().Update(context.Background(), run); err != nil {
			t.Fatal(err)
		}
		reconcileOnce(t, h)
		run = storedRun(t, h)
		condition, ok := getCondition(&run.Status, ConditionEvidenceComplete)
		if !ok || condition.Status != apicommon.ConditionUnknown || condition.Reason != "EvidencePending" {
			t.Fatalf("recipe-owned long window did not keep pending: %+v", condition)
		}
	})
	t.Run("short recipe window finishes before the operator default", func(t *testing.T) {
		h := observingHarness(t, "op_a")
		pinRecipeWindow(t, h, time.Millisecond)
		seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
		if err := h.client.Status().Update(context.Background(), h.run); err != nil {
			t.Fatal(err)
		}
		run := storedRun(t, h)
		entry := apicommon.Timestamp(h.reconciler.clock().Add(-5 * time.Millisecond).UTC().Format(time.RFC3339))
		for i := range run.Status.Conditions {
			if run.Status.Conditions[i].Type == ConditionExecutionComplete {
				run.Status.Conditions[i].LastTransitionTime = entry
			}
		}
		if err := h.client.Status().Update(context.Background(), run); err != nil {
			t.Fatal(err)
		}
		reconcileOnce(t, h)
		run = storedRun(t, h)
		condition, ok := getCondition(&run.Status, ConditionEvidenceComplete)
		if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "EvidenceIncomplete" {
			t.Fatalf("recipe-owned short window did not finish incomplete: %+v", condition)
		}
	})
}
