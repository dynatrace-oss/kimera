package runreconcile

import (
	"context"
	"errors"
	"fmt"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

// unjournaledAdapterError mimics the exact adapter-generated carrier chain.
func unjournaledAdapterError() error {
	return runexec.Definite("operation-output-unjournaled", &operations.UnjournaledOutcomeError{
		Err: fmt.Errorf("output object absent under persisted intent"),
	})
}

func seedIntentReceipt(t *testing.T, h *reconcileHarness, operationType string) {
	t.Helper()
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, operationType), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
}

func storedReceipt(t *testing.T, h *reconcileHarness, operationID string) validationv1alpha1.OperationReceipt {
	t.Helper()
	for _, receipt := range storedRun(t, h).Status.Receipts {
		if receipt.OperationID == operationID {
			return receipt
		}
	}
	t.Fatalf("receipt %s missing", operationID)
	return validationv1alpha1.OperationReceipt{}
}

func TestInitialExecutionWithoutReceiptStillExecutes(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	reconcileOnce(t, h)
	_, _, executes, _ := h.executor.counts()
	if executes != 1 {
		t.Fatalf("initial no-receipt path executed %d times, want exactly 1", executes)
	}
}

func TestPersistedIntentAbsentObservationNeverReexecutes(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedIntentReceipt(t, h, "op_a")
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationAbsent}, nil
	}
	reconcileOnce(t, h)
	_, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatalf("persisted intent re-executed %d times under absence; re-execution is forbidden in every case", executes)
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Status != apicommon.ConditionFalse {
		t.Fatalf("absent-under-intent did not fail closed: %+v", run.Status.Conditions)
	}
}

func TestUnjournaledForwardClassificationAtomic(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedIntentReceipt(t, h, "op_a")
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, unjournaledAdapterError()
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.State != validationv1alpha1.ReceiptStateIntentRecorded {
		t.Fatalf("unjournaled classification moved the receipt to %s; it must stay intent-recorded", receipt.State)
	}
	if receipt.Result != "operation-output-unjournaled" {
		t.Fatalf("receipt result %q, want the exact unjournaled token", receipt.Result)
	}
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "OperationOutputUnjournaled" {
		t.Fatalf("forward unjournaled evidence missing: %+v", run.Status.Conditions)
	}
	if run.Status.TerminalCause != validationv1alpha1.TerminalCauseExecutionFailure {
		t.Fatalf("terminal cause %q, want execution-failure", run.Status.TerminalCause)
	}
	_, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatalf("unjournaled intent re-executed %d times", executes)
	}
}

func TestUnjournaledForwardPreservesNonemptyResult(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedIntentReceipt(t, h, "op_a")
	h.run.Status.Receipts[0].Result = "opout-sha256:preserved"
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, unjournaledAdapterError()
	}
	reconcileOnce(t, h)
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.Result != "opout-sha256:preserved" {
		t.Fatalf("nonempty receipt result rewritten to %q; it must be preserved byte-for-byte", receipt.Result)
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Reason != "OperationOutputUnjournaled" {
		t.Fatalf("classification evidence missing despite preserved result: %+v", run.Status.Conditions)
	}
}

func TestUnjournaledCleanupDirectionClassification(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedIntentReceipt(t, h, "op_a")
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, unjournaledAdapterError()
	}
	for range 4 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.State != validationv1alpha1.ReceiptStateIntentRecorded {
		t.Fatalf("cleanup-direction classification moved the receipt to %s", receipt.State)
	}
	if receipt.Result != "operation-output-unjournaled" {
		t.Fatalf("receipt result %q, want the exact unjournaled token", receipt.Result)
	}
	if run.Status.CleanupFailure == nil {
		t.Fatalf("cleanup failure fact missing: %+v", run.Status)
	}
	if run.Status.CleanupFailure.Class != "observation-undetermined" || run.Status.CleanupFailure.Reason != validationv1alpha1.CleanupFailureOperationOutputUnjournaled {
		t.Fatalf("cleanup failure fact %+v, want observation-undetermined/operation-output-unjournaled", run.Status.CleanupFailure)
	}
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("run phase %s, want ManualRecoveryRequired", run.Status.Phase)
	}
}

func TestUnjournaledCleanupPreservesFirstPassageFact(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedIntentReceipt(t, h, "op_a")
	existing := &validationv1alpha1.CleanupFailureFact{Class: "foreign-replacement", Reason: validationv1alpha1.CleanupFailureForeignObjectResidual}
	h.run.Status.CleanupFailure = existing
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, unjournaledAdapterError()
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.CleanupFailure == nil || run.Status.CleanupFailure.Reason != validationv1alpha1.CleanupFailureForeignObjectResidual {
		t.Fatalf("first-passage cleanup fact overwritten: %+v", run.Status.CleanupFailure)
	}
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.Result != "operation-output-unjournaled" {
		t.Fatalf("receipt token %q missing despite preserved first-passage fact", receipt.Result)
	}
}

func TestTokenBearingIntentNeverVerifiedThroughAbsence(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedIntentReceipt(t, h, "op_a")
	h.run.Status.Receipts[0].Result = "operation-output-unjournaled"
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationAbsent}, nil
	}
	for range 4 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.State == validationv1alpha1.ReceiptStateCleanupVerified {
		t.Fatal("token-bearing intent became cleanup-verified through absence")
	}
	if receipt.State != validationv1alpha1.ReceiptStateIntentRecorded {
		t.Fatalf("token-bearing receipt moved to %s", receipt.State)
	}
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("token-bearing intent did not route to manual recovery: phase %s", run.Status.Phase)
	}
	_, observes, _, _ := h.executor.counts()
	if observes != 0 {
		t.Fatalf("token-bearing receipt re-entered observation %d times; the token check must precede prepare and observation", observes)
	}
}

func TestExactOutputAdoptionBeforeClassificationWithoutReexecution(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedIntentReceipt(t, h, "op_a")
	handle := "opout-sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationOwned, Complete: true, Result: handle}, nil
	}
	reconcileOnce(t, h)
	_, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatalf("exact-output adoption re-executed %d times", executes)
	}
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.State != validationv1alpha1.ReceiptStateApplied || receipt.Result != handle {
		t.Fatalf("adopted receipt %+v, want applied with the exact output handle", receipt)
	}
}

func TestExactOutputAppearanceAfterClassificationDoesNotAdopt(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedIntentReceipt(t, h, "op_a")
	h.run.Status.Receipts[0].Result = "operation-output-unjournaled"
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	handle := "opout-sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationOwned, Complete: true, Result: handle}, nil
	}
	for range 4 {
		reconcileOnce(t, h)
	}
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.State == validationv1alpha1.ReceiptStateApplied {
		t.Fatal("post-classification exact output adopted the receipt")
	}
	if receipt.Result != "operation-output-unjournaled" {
		t.Fatalf("post-classification adoption rewrote the outcome token to %q", receipt.Result)
	}
}

func TestDirectReadFailureRemainsBoundedUncertainty(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedIntentReceipt(t, h, "op_a")
	unavailable := apierrors.NewServiceUnavailable("apiserver overloaded")
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, unavailable
	}
	reconcileOnce(t, h)
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.Result == "operation-output-unjournaled" {
		t.Fatal("direct-read API failure classified as unjournaled; only proven absence qualifies")
	}
	if receipt.State != validationv1alpha1.ReceiptStateIntentRecorded {
		t.Fatalf("undetermined receipt moved to %s", receipt.State)
	}
	run := storedRun(t, h)
	if run.Status.CleanupFailure != nil && run.Status.CleanupFailure.Reason == validationv1alpha1.CleanupFailureOperationOutputUnjournaled {
		t.Fatal("direct-read API failure wrote the unjournaled cleanup fact")
	}
}

func TestForwardUnjournaledIsNotRetriedInWindow(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedIntentReceipt(t, h, "op_a")
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, unjournaledAdapterError()
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if ok && condition.Reason == "ObservationUndetermined" {
		t.Fatal("unjournaled outcome entered the bounded observation window; proven absence does not wait")
	}
	if !ok || condition.Reason != "OperationOutputUnjournaled" {
		t.Fatalf("forward unjournaled classification missing: %+v", run.Status.Conditions)
	}
}

func TestUnjournaledRoutingPrecedesDefinitePrepareClass(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedIntentReceipt(t, h, "op_a")
	// The carrier chain is definite-class evidence; routing it to the unjournaled
	// classification before generic definite-prepare classification is the contract.
	h.executor.prepareFunc = func(runexec.OperationInput) (runexec.PreparedOperation, error) {
		return runexec.PreparedOperation{}, unjournaledAdapterError()
	}
	reconcileOnce(t, h)
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.Result != "operation-output-unjournaled" {
		t.Fatalf("carrying prepare failure routed to generic definite class; receipt result %q", receipt.Result)
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Reason != "OperationOutputUnjournaled" {
		t.Fatalf("unjournaled classification evidence missing: %+v", run.Status.Conditions)
	}
}

func TestPlainPrepareFailureIsNotUnjournaled(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedIntentReceipt(t, h, "op_a")
	h.executor.prepareFunc = func(runexec.OperationInput) (runexec.PreparedOperation, error) {
		return runexec.PreparedOperation{}, errors.New("transient unrelated failure")
	}
	// The bounded uncertainty path returns the observe error for retry; only the
	// classification outcome is under test.
	_, _ = h.reconciler.Reconcile(context.Background(), h.key)
	receipt := storedReceipt(t, h, reconcilerOpUID1)
	if receipt.Result == "operation-output-unjournaled" {
		t.Fatal("plain prepare failure misclassified as unjournaled")
	}
}
