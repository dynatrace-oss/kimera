package planresume_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/planresume"
)

func receipt(runID, digest string, state validationv1alpha1.ReceiptState) validationv1alpha1.OperationReceipt {
	return validationv1alpha1.OperationReceipt{OperationID: operationID, RunID: runID, State: state, Digest: digest}
}

func TestResumeNeverReplaysCompletedOperation(t *testing.T) {
	t.Parallel()
	graph := build(t, "unguard", "namespace_assessed")
	applied := []validationv1alpha1.OperationReceipt{
		receipt(runA, graph.Steps[0].PlanStepDigest, validationv1alpha1.ReceiptStateApplied),
	}
	next, err := planresume.Resume(graph, runA, applied)
	if err != nil {
		t.Fatal(err)
	}
	if len(next) != 1 || next[0].Ordinal != 2 {
		t.Fatalf("next %+v, want only step 2 after applied step 1", next)
	}

	done := append(applied, receipt(runA, graph.Steps[1].PlanStepDigest, validationv1alpha1.ReceiptStateCleanupVerified))
	next, err = planresume.Resume(graph, runA, done)
	if err != nil {
		t.Fatal(err)
	}
	if len(next) != 0 {
		t.Fatalf("next %+v, want none once every step is complete", next)
	}

	intent := []validationv1alpha1.OperationReceipt{
		receipt(runA, graph.Steps[0].PlanStepDigest, validationv1alpha1.ReceiptStateIntentRecorded),
	}
	next, err = planresume.Resume(graph, runA, intent)
	if !errors.Is(err, planresume.ErrIndeterminate) || len(next) != 0 {
		t.Fatalf("intent-recorded step: next %+v err %v, want ErrIndeterminate and no step", next, err)
	}
}

func TestResumeAfterDisconnectUsesOnlyRunIDAndReceipts(t *testing.T) {
	t.Parallel()
	original := build(t, "unguard", "namespace_assessed")
	encoded, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var restored planresume.Graph
	if err := json.Unmarshal(encoded, &restored); err != nil {
		t.Fatal(err)
	}
	receipts := []validationv1alpha1.OperationReceipt{
		receipt(runA, restored.Steps[0].PlanStepDigest, validationv1alpha1.ReceiptStateApplied),
		receipt(runB, restored.Steps[1].PlanStepDigest, validationv1alpha1.ReceiptStateApplied),
	}
	next, err := planresume.Resume(restored, runA, receipts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(next, []planresume.Step{restored.Steps[1]}) {
		t.Fatalf("next %+v, want step 2 because run B receipts must not count for run A", next)
	}
}

func TestChangedTargetInvalidatesApproval(t *testing.T) {
	t.Parallel()
	approved := build(t, "unguard", "namespace_assessed")
	if planresume.InvalidatesApproval(approved, build(t, "unguard", "namespace_assessed")) {
		t.Fatal("identical graph invalidated approval")
	}
	if !planresume.InvalidatesApproval(approved, build(t, "other", "namespace_assessed")) {
		t.Fatal("changed target namespace kept approval")
	}
}

func TestChangedRecipeDigestInvalidatesApproval(t *testing.T) {
	t.Parallel()
	approved := build(t, "unguard", "namespace_assessed")
	changed := build(t, "unguard", "workload_observed")
	if approved.RecipeDigest == changed.RecipeDigest {
		t.Fatal("recipe digest unchanged for changed recipe")
	}
	if !planresume.InvalidatesApproval(approved, changed) {
		t.Fatal("changed recipe digest kept approval")
	}
}

func TestFailedStepRoutesToCleanupSteps(t *testing.T) {
	t.Parallel()
	graph := build(t, "unguard", "namespace_assessed")
	failed := []validationv1alpha1.OperationReceipt{
		receipt(runA, graph.Steps[0].PlanStepDigest, validationv1alpha1.ReceiptStateFailed),
	}
	next, err := planresume.Resume(graph, runA, failed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(next, []planresume.Step{graph.Steps[1]}) {
		t.Fatalf("next %+v, want the rollback step 2 after failed step 1", next)
	}

	rolled := append(failed, receipt(runA, graph.Steps[1].PlanStepDigest, validationv1alpha1.ReceiptStateCleanupVerified))
	next, err = planresume.Resume(graph, runA, rolled)
	if err != nil {
		t.Fatal(err)
	}
	if len(next) != 0 {
		t.Fatalf("next %+v, want none after cleanup verified", next)
	}
}
