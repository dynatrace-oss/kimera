package runreconcile

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/approval/approvaltest"
	"github.com/dynatrace-oss/kimera/controller/internal/kubeerr"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/internal/sandbox"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

const (
	reconcilerOpUID1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	reconcilerOpUID2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

type allowAllPreflight struct{}

func (allowAllPreflight) Check(context.Context, []AccessRequirement) error { return nil }

type scriptedExecutor struct {
	mu           sync.Mutex
	planCalls    []runexec.OperationInput
	observeCalls []string
	executeCalls []string
	cleanupCalls []string
	prepareFunc  func(runexec.OperationInput) (runexec.PreparedOperation, error)
	observeFunc  func(runexec.OperationInput) (runexec.Observation, error)
	executeFunc  func(runexec.OperationInput) (runexec.ExecutionResult, error)
	cleanupFunc  func(runexec.OperationInput, runexec.ReceiptFacts) (runexec.CleanupResult, error)
}

func (e *scriptedExecutor) Prepare(_ context.Context, input runexec.OperationInput) (runexec.PreparedOperation, error) {
	e.mu.Lock()
	e.planCalls = append(e.planCalls, input)
	prepare := e.prepareFunc
	e.mu.Unlock()
	if prepare != nil {
		return prepare(input)
	}
	return runexec.PreparedOperation{Input: input}, nil
}

func (e *scriptedExecutor) Observe(_ context.Context, operation runexec.PreparedOperation, _ runexec.ReceiptFacts) (runexec.Observation, error) {
	e.mu.Lock()
	e.observeCalls = append(e.observeCalls, operation.Input.OperationID)
	e.mu.Unlock()
	if e.observeFunc != nil {
		return e.observeFunc(operation.Input)
	}
	return runexec.Observation{Disposition: runexec.ObservationOwned, TargetUID: "33333333-3333-4333-8333-333333333333", Complete: true, Result: "operation-complete"}, nil
}

func (e *scriptedExecutor) Execute(_ context.Context, operation runexec.PreparedOperation) (runexec.ExecutionResult, error) {
	e.mu.Lock()
	e.executeCalls = append(e.executeCalls, operation.Input.OperationID)
	e.mu.Unlock()
	if e.executeFunc != nil {
		return e.executeFunc(operation.Input)
	}
	return runexec.ExecutionResult{TargetUID: "33333333-3333-4333-8333-333333333333", Result: "object-created"}, nil
}

func (e *scriptedExecutor) Cleanup(_ context.Context, operation runexec.PreparedOperation, receipt runexec.ReceiptFacts) (runexec.CleanupResult, error) {
	e.mu.Lock()
	e.cleanupCalls = append(e.cleanupCalls, operation.Input.OperationID)
	e.mu.Unlock()
	if e.cleanupFunc != nil {
		return e.cleanupFunc(operation.Input, receipt)
	}
	return runexec.CleanupResult{Absent: true}, nil
}

func (e *scriptedExecutor) counts() (plans, observes, executes, cleanups int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.planCalls), len(e.observeCalls), len(e.executeCalls), len(e.cleanupCalls)
}

type reconcileHarness struct {
	client      client.Client
	reconciler  *Reconciler
	executor    *scriptedExecutor
	run         *validationv1alpha1.ValidationRun
	recipe      *validationv1alpha1.ValidationRecipe
	key         client.ObjectKey
	approvalKey ed25519.PrivateKey
	catalog     *operations.Document
}

func newReconcileHarness(t *testing.T, phase validationv1alpha1.RunPhase, operationTypes ...string) *reconcileHarness {
	t.Helper()
	scheme := testScheme(t)
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := batchv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	recipe := recipeV1()
	recipe.Spec.Version = "validation-recipe/v2"
	recipe.Spec.TrustedOperation = ""
	recipe.Spec.Operations = nil
	for _, operationType := range operationTypes {
		recipe.Spec.Operations = append(recipe.Spec.Operations, validationv1alpha1.RecipeOperation{Type: operationType})
	}
	budgetOperations := int32(8)
	if int32(len(recipe.Spec.Operations)) > budgetOperations {
		budgetOperations = int32(len(recipe.Spec.Operations))
	}
	recipe.Spec.Budgets = &validationv1alpha1.RecipeBudgets{Operations: budgetOperations, Mutations: 8, WallClockSeconds: 3600, Concurrency: 1}
	digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		t.Fatal(err)
	}
	run := testRun("run")
	run.UID = types.UID(approvalTestRunUID)
	run.CreationTimestamp = metav1.NewTime(approvalTestNow.Add(-time.Hour))
	run.Spec.RecipeDigest = digest
	run.Spec.Deadline = "2026-12-23T13:00:00Z"
	run.Status.Phase = phase
	run.Status.ObservedGeneration = run.Generation
	if phase == validationv1alpha1.PhaseCleanupVerified {
		run.Status.FixedCompletionOutcome = validationv1alpha1.OutcomeSucceeded
	}
	objects := []client.Object{
		run,
		recipe,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID(approvalTestClusterUID)}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "unguard", UID: types.UID(approvalTestNamespaceUID)}},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithStatusSubresource(&validationv1alpha1.ValidationRun{}, &validationv1alpha1.ValidationApproval{}, &validationv1alpha1.ApprovalNonce{}).Build()
	executor := &scriptedExecutor{}
	entries := map[string]runexec.Executor{}
	for _, operationType := range operationTypes {
		entries[operationType] = executor
	}
	registry, err := runexec.NewRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	key := approvaltest.GenerateKey(t)
	bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: key, Issuer: approvalTestIssuer}}, nil)
	verifier, err := approval.NewVerifier(bundle, NewClusterNonceLookup(c), func() time.Time { return approvalTestNow })
	if err != nil {
		t.Fatal(err)
	}
	config := preparationConfig()
	config.ObservationWindow = 20 * time.Millisecond
	config.CleanupRetryWindow = 50 * time.Millisecond
	config.ApprovalAwaitTimeout = 15 * time.Minute
	reconciler := NewReconciler(ReconcilerDependencies{
		Reader: c, Writer: c, Config: config, Registry: registry, Catalog: fixtureCatalog(t, operationTypes...), Preflight: allowAllPreflight{}, Verifier: verifier,
		Clock: func() time.Time { return approvalTestNow },
		NewOperationID: sequenceUUIDs(
			"cccccccc-cccc-4ccc-8ccc-cccccccccccc",
			"dddddddd-dddd-4ddd-8ddd-dddddddddddd",
		),
	})
	return &reconcileHarness{client: c, reconciler: reconciler, executor: executor, run: run, recipe: recipe, key: client.ObjectKeyFromObject(run), approvalKey: key, catalog: fixtureCatalog(t, operationTypes...)}
}

func sequenceUUIDs(values ...string) func() (string, error) {
	var mu sync.Mutex
	index := 0
	return func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if index >= len(values) {
			return "", errors.New("operation UUID sequence exhausted")
		}
		value := values[index]
		index++
		return value, nil
	}
}

func storedRun(t *testing.T, h *reconcileHarness) *validationv1alpha1.ValidationRun {
	t.Helper()
	run := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), h.key, run); err != nil {
		t.Fatal(err)
	}
	return run
}

func operationDigestFor(t *testing.T, h *reconcileHarness, operationType string) string {
	t.Helper()
	for _, invocation := range bindFixturePlan(t, h.catalog, h.reconciler.config, h.run, h.recipe) {
		if invocation.OperationType == operationType {
			return invocation.PlanStepDigest
		}
	}
	t.Fatalf("operation type %s missing", operationType)
	return ""
}

func reconcileOnce(t *testing.T, h *reconcileHarness) reconcileResult {
	t.Helper()
	result, err := h.reconciler.Reconcile(context.Background(), h.key)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return result
}

func seedReceipt(h *reconcileHarness, operationID, digest string, state validationv1alpha1.ReceiptState, targetUID string) {
	receipt := validationv1alpha1.OperationReceipt{OperationID: operationID, RunID: approvalTestRunUID, State: state, Digest: digest, TargetUID: targetUID}
	h.run.Status.Receipts = append(h.run.Status.Receipts, receipt)
}

func TestPermissionEvidenceUsesBlockedRequeueForward(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	forbidden := apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "job-x", errors.New("denied"))
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, runexec.Permission(permdeny.Operation{Verb: "get", Group: "batch", Resource: "jobs", Namespace: "unguard", Name: "job-x"}, forbidden)
	}
	result := reconcileOnce(t, h)
	if result.RequeueAfter != permdeny.DefaultRequeueAfter {
		t.Fatalf("requeue %v, want the bounded blocked requeue %v", result.RequeueAfter, permdeny.DefaultRequeueAfter)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseExecuting {
		t.Fatalf("blocked permission failure moved phase to %s", run.Status.Phase)
	}
	condition, ok := getCondition(&run.Status, ConditionPermissionsVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "RBACDenied" {
		t.Fatalf("blocked condition missing: %+v", run.Status.Conditions)
	}
}

func TestPermissionWithoutEvidenceFailsClosedForward(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	forbidden := apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "job-x", errors.New("denied"))
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, runexec.Classified(runexec.ErrorPermission, forbidden)
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "ExecutorContractViolation" {
		t.Fatalf("contract violation evidence missing: %+v", run.Status.Conditions)
	}
	if _, ok := getCondition(&run.Status, ConditionPermissionsVerified); ok {
		t.Fatal("evidence-less permission failure wrote the blocked condition")
	}
	// Terminal validation evidence routes through cleanup to completion, never into a hot retry.
	for range 6 {
		reconcileOnce(t, h)
	}
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeFailed {
		t.Fatalf("evidence-less permission failure did not fail closed: %+v", run.Status)
	}
}

func TestPermissionEvidenceUsesBlockedRequeueCleanup(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	forbidden := apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "job-x", errors.New("denied"))
	h.executor.cleanupFunc = func(runexec.OperationInput, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
		return runexec.CleanupResult{}, runexec.Permission(permdeny.Operation{Verb: "delete", Group: "batch", Resource: "jobs", Namespace: "unguard", Name: "job-x"}, forbidden)
	}
	result := reconcileOnce(t, h)
	if result.RequeueAfter != permdeny.DefaultRequeueAfter {
		t.Fatalf("requeue %v, want the bounded blocked requeue %v", result.RequeueAfter, permdeny.DefaultRequeueAfter)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("blocked cleanup permission failure moved phase to %s", run.Status.Phase)
	}
	condition, ok := getCondition(&run.Status, ConditionPermissionsVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "RBACDenied" {
		t.Fatalf("blocked condition missing: %+v", run.Status.Conditions)
	}
}

func TestPermissionWithoutEvidenceFailsClosedCleanup(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	forbidden := apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "job-x", errors.New("denied"))
	h.executor.cleanupFunc = func(runexec.OperationInput, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
		return runexec.CleanupResult{}, runexec.Classified(runexec.ErrorPermission, forbidden)
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "CleanupExecutorContractViolation" {
		t.Fatalf("structural contract violation evidence missing: %+v", run.Status.Conditions)
	}
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("evidence-less cleanup permission failure did not fail closed to manual recovery: %s", run.Status.Phase)
	}
	if _, ok := getCondition(&run.Status, ConditionPermissionsVerified); ok {
		t.Fatal("evidence-less permission failure wrote the blocked condition")
	}
	// Structural evidence never hot-loops: manual recovery is a terminal no-op.
	reconcileOnce(t, h)
	if after := storedRun(t, h); after.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("manual recovery state mutated: %+v", after.Status)
	}
}

func TestReconcilerDuplicateReconcileCreatesOneIntentAndExecutesOnce(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	reconcileOnce(t, h)
	reconcileOnce(t, h)
	_, _, executes, _ := h.executor.counts()
	if executes != 1 {
		t.Fatalf("executor called %d times", executes)
	}
	run := storedRun(t, h)
	if len(run.Status.Receipts) != 1 || run.Status.Receipts[0].State != validationv1alpha1.ReceiptStateApplied {
		t.Fatalf("receipts after duplicate reconcile: %+v", run.Status.Receipts)
	}
}

func TestReconcilerCrashAfterIntentNeverReexecutes(t *testing.T) {
	// Output-channel contract: a crash after the intent write leaves a persisted intent, and
	// re-execution of a persisted intent is forbidden in every case. Bare absence evidence is
	// a seam violation failing closed; the realistic adapter evidence is the unjournaled
	// carrier pinned in unjournaled_test.go.
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationAbsent}, nil
	}
	reconcileOnce(t, h)
	_, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatalf("persisted intent re-executed %d times", executes)
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "ExecutorContractViolation" {
		t.Fatalf("bare absence under persisted intent did not fail closed: %+v", run.Status.Conditions)
	}
}

func TestReconcilerAdoptsOwnedObjectAfterCreateAmbiguity(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationOwned, TargetUID: "33333333-3333-4333-8333-333333333333", Result: "object-present"}, nil
	}
	reconcileOnce(t, h)
	_, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatal("owned object was re-created")
	}
	receipt, _ := receiptByOperationID(&storedRun(t, h).Status, reconcilerOpUID1)
	if receipt.State != validationv1alpha1.ReceiptStateApplied || receipt.TargetUID != "33333333-3333-4333-8333-333333333333" {
		t.Fatalf("adoption receipt %+v", receipt)
	}
}

func TestReconcilerForeignObjectFailsWithoutDelete(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationForeign}, nil
	}
	reconcileOnce(t, h)
	_, _, executes, cleanups := h.executor.counts()
	if executes != 0 || cleanups != 0 {
		t.Fatalf("foreign object touched: executes %d cleanups %d", executes, cleanups)
	}
	run := storedRun(t, h)
	receipt, _ := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if receipt.State != validationv1alpha1.ReceiptStateFailed || run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("foreign failure state phase=%s receipt=%+v", run.Status.Phase, receipt)
	}
}

func TestCleanupRunsReverseOrderAndCompletes(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a", "op_b")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	seedReceipt(h, reconcilerOpUID2, operationDigestFor(t, h, "op_b"), validationv1alpha1.ReceiptStateApplied, "44444444-4444-4444-8444-444444444444")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	if len(h.executor.cleanupCalls) != 2 || h.executor.cleanupCalls[0] != reconcilerOpUID2 || h.executor.cleanupCalls[1] != reconcilerOpUID1 {
		t.Fatalf("cleanup order %v", h.executor.cleanupCalls)
	}
	run := storedRun(t, h)
	for _, receipt := range run.Status.Receipts {
		if receipt.State != validationv1alpha1.ReceiptStateCleanupVerified {
			t.Fatalf("receipt not cleanup verified: %+v", receipt)
		}
	}
	if run.Status.Phase != validationv1alpha1.PhaseCleanupVerified {
		t.Fatalf("phase %s, want CleanupVerified", run.Status.Phase)
	}
}

func TestTerminalCompletionWritesOutcomeOnceAndReplayDoesNothing(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeSucceeded {
		t.Fatalf("terminal state %+v", run.Status)
	}
	before := fmt.Sprintf("%+v", run.Status)
	reconcileOnce(t, h)
	after := fmt.Sprintf("%+v", storedRun(t, h).Status)
	if after != before {
		t.Fatal("terminal replay mutated status")
	}
}

func TestCancelPassesThroughCleaningToCancelledOutcome(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.run.Spec.Cancel = true
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeCancelled {
		t.Fatalf("cancel terminal state %+v", run.Status)
	}
}

// Corrected oracle: the pre-correction version reported foreign evidence without the typed
// foreign-object reference the seam contract requires, and treated the preservation of the
// original target UID as sufficient residual evidence. The contract now requires the reference,
// and the foreign UID must be durable in a representative residual receipt before the
// manual-recovery transition. The original receipt keeps its recorded target UID and its
// execution-time result: the upsert discipline never rewrites either.
func TestCleanupForeignObjectEntersManualRecoveryWithResidualEvidence(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	h.run.Status.Receipts[0].Result = "object-created"
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	foreign := &runexec.ForeignObjectRef{Kind: "Job", Namespace: "unguard", Name: "run-op_a", UID: "99999999-9999-4999-8999-999999999999", OperationLabel: reconcilerOpUID1}
	h.executor.cleanupFunc = func(runexec.OperationInput, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
		return runexec.CleanupResult{Foreign: true, ForeignObject: foreign}, runexec.ErrForeignObject
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || run.Status.Outcome != "" {
		t.Fatalf("manual recovery state %+v", run.Status)
	}
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if !found || receipt.State != validationv1alpha1.ReceiptStateFailed {
		t.Fatalf("original receipt not marked failed: %+v", receipt)
	}
	// Production applied receipts always carry the execution-time result handle, and the upsert
	// discipline never rewrites it; the foreign-object outcome evidence lives in the residual
	// receipt and the blocking condition.
	if receipt.Result != "object-created" {
		t.Fatalf("original receipt result rewritten: %+v", receipt)
	}
	if receipt.TargetUID != "33333333-3333-4333-8333-333333333333" {
		t.Fatalf("original receipt target UID rewritten: %+v", receipt)
	}
	// The foreign UID is durable in a representative residual receipt after the first reconcile,
	// while the run never entered post-cleanup verification: the scanner cannot be its source.
	residual := false
	for _, candidate := range run.Status.Receipts {
		if candidate.Digest == "" && candidate.TargetUID == foreign.UID && candidate.State == validationv1alpha1.ReceiptStateFailed {
			residual = true
		}
	}
	if !residual {
		t.Fatalf("foreign UID %s missing from durable residual evidence: %+v", foreign.UID, run.Status.Receipts)
	}
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "CleanupForeignObjectResidual" {
		t.Fatalf("foreign residual blocking condition missing: %+v", run.Status.Conditions)
	}
}

func TestCleanupForeignWithoutReferenceIsContractViolation(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.cleanupFunc = func(runexec.OperationInput, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
		return runexec.CleanupResult{Foreign: true}, runexec.ErrForeignObject
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "CleanupExecutorContractViolation" {
		t.Fatalf("reference-less foreign evidence did not fail closed as a contract violation: %+v", run.Status.Conditions)
	}
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("contract violation did not fail closed to manual recovery: %s", run.Status.Phase)
	}
}

func TestDanglingIntentForeignObjectPersistsResidualEvidence(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	foreign := &runexec.ForeignObjectRef{Kind: "Job", Namespace: "unguard", Name: "run-op_a", UID: "99999999-9999-4999-8999-999999999999", OperationLabel: "untrusted-label"}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationForeign, ForeignObject: foreign}, nil
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("dangling foreign object did not enter manual recovery: %+v", run.Status)
	}
	receipt, _ := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if receipt.State != validationv1alpha1.ReceiptStateFailed || receipt.Result != "foreign-object" {
		t.Fatalf("original receipt not marked failed: %+v", receipt)
	}
	if receipt.TargetUID != "" {
		t.Fatalf("dangling receipt gained a fabricated target UID: %+v", receipt)
	}
	residual := false
	for _, candidate := range run.Status.Receipts {
		if candidate.Digest == "" && candidate.TargetUID == foreign.UID {
			residual = true
		}
	}
	if !residual {
		t.Fatalf("foreign UID %s missing from durable residual evidence: %+v", foreign.UID, run.Status.Receipts)
	}
}

func TestCleanupForeignResidualCapacityExhaustedReportsCounts(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	for index := range residualReceiptReserve {
		h.run.Status.Receipts = append(h.run.Status.Receipts, validationv1alpha1.OperationReceipt{
			OperationID: fmt.Sprintf("dddddddd-dddd-4ddd-8ddd-%012d", index),
			RunID:       approvalTestRunUID,
			State:       validationv1alpha1.ReceiptStateFailed,
			TargetUID:   fmt.Sprintf("eeeeeeee-eeee-4eee-8eee-%012d", index),
			Result:      "foreign-run-labeled-object",
		})
	}
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	foreign := &runexec.ForeignObjectRef{Kind: "Job", Namespace: "unguard", Name: "run-op_a", UID: "99999999-9999-4999-8999-999999999999", OperationLabel: reconcilerOpUID1}
	h.executor.cleanupFunc = func(runexec.OperationInput, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
		return runexec.CleanupResult{Foreign: true, ForeignObject: foreign}, runexec.ErrForeignObject
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok {
		t.Fatalf("blocking condition missing: %+v", run.Status.Conditions)
	}
	if !strings.Contains(condition.Message, "observed 1 ") || !strings.Contains(condition.Message, " 0 representative") {
		t.Fatalf("capacity-exhausted condition does not report exact counts: %q", condition.Message)
	}
}

func TestCleanupObservationErrorUsesBoundedRetryThenManualRecovery(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected cleanup observation failure")
	h.executor.cleanupFunc = func(runexec.OperationInput, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
		return runexec.CleanupResult{}, injected
	}
	now := approvalTestNow
	h.reconciler.clock = func() time.Time { return now }
	result, err := h.reconciler.Reconcile(context.Background(), h.key)
	if err != nil {
		t.Fatalf("cleanup uncertainty surfaced as a hot error: %v", err)
	}
	if result.RequeueAfter != cleanupObserveRequeue {
		t.Fatalf("cleanup uncertainty requeue %v, want %v", result.RequeueAfter, cleanupObserveRequeue)
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionUnknown || condition.Reason != "CleanupRetryPending" {
		t.Fatalf("cleanup uncertainty condition missing: %+v", run.Status.Conditions)
	}
	now = now.Add(60 * time.Millisecond)
	reconcileOnce(t, h)
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || run.Status.Outcome != "" {
		t.Fatalf("persistent cleanup uncertainty state %+v", run.Status)
	}
}

func TestCleaningDoesNotRequireLiveTargetNamespace(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	namespace := &corev1.Namespace{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Name: "unguard"}, namespace); err != nil {
		t.Fatal(err)
	}
	if err := h.client.Delete(context.Background(), namespace); err != nil {
		t.Fatal(err)
	}
	result := reconcileOnce(t, h)
	if !result.Requeue {
		t.Fatalf("cleanup did not continue after namespace loss: %+v", result)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleanupVerified {
		t.Fatalf("cleanup blocked by deleted target namespace: %+v", run.Status)
	}
}

func TestCancelAfterCleanupCompletionDoesNotChangeFixedOutcome(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleanupVerified {
		t.Fatalf("cleanup did not verify: %+v", run.Status)
	}
	run.Spec.Cancel = true
	if err := h.client.Update(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeSucceeded {
		t.Fatalf("late cancel changed the fixed outcome: %+v", run.Status)
	}
}

func TestDeadlineAfterCleanupCompletionDoesNotChangeFixedOutcome(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	now := approvalTestNow
	h.reconciler.clock = func() time.Time { return now }
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleanupVerified {
		t.Fatalf("cleanup did not verify: %+v", run.Status)
	}
	now = time.Date(2026, 12, 23, 13, 0, 0, 0, time.UTC)
	reconcileOnce(t, h)
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeSucceeded {
		t.Fatalf("late deadline changed the fixed outcome: %+v", run.Status)
	}
}

func TestCleanupCompletionOutcomeRecomputedOnStatusConflict(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	watchClient, ok := h.client.(client.WithWatch)
	if !ok {
		t.Fatal("fake client does not implement watch client")
	}
	injected := false
	wrapped := interceptor.NewClient(watchClient, interceptor.Funcs{SubResourcePatch: func(ctx context.Context, underlying client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
		run, isRun := obj.(*validationv1alpha1.ValidationRun)
		if subResourceName != "status" || !isRun || injected || run.Status.Phase != validationv1alpha1.PhaseCleanupVerified {
			return underlying.Status().Patch(ctx, obj, patch, opts...)
		}
		injected = true
		current := &validationv1alpha1.ValidationRun{}
		if err := underlying.Get(ctx, h.key, current); err != nil {
			return err
		}
		current.Spec.Cancel = true
		if err := underlying.Update(ctx, current); err != nil {
			return err
		}
		return apierrors.NewConflict(schema.GroupResource{Group: "validation.kimera.dev", Resource: "validationruns"}, run.Name, errors.New("injected status conflict"))
	}})
	h.reconciler = NewReconciler(ReconcilerDependencies{
		Reader: h.client, Writer: wrapped, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
		Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
		NewOperationID: h.reconciler.newOperationID,
	})
	reconcileOnce(t, h)
	if !injected {
		t.Fatal("status conflict injection did not run")
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Reason != cleanupCompleteReason(validationv1alpha1.OutcomeCancelled) {
		t.Fatalf("conflict retry froze stale outcome evidence: %+v", run.Status.Conditions)
	}
}

func TestCancelWithUnprovenCleanupReturnsToCleaning(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
	h.run.Spec.Cancel = true
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("unproven cleanup did not return to Cleaning: %+v", run.Status)
	}
}

func TestPostCleanupUncertaintyPreservesFrozenOutcomeProof(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
	now := h.reconciler.clock()
	setCondition(&h.run.Status, h.run.Generation, ConditionCleanupVerified, apicommon.ConditionTrue, cleanupCompleteReason(validationv1alpha1.OutcomeSucceeded), "Every applied operation is verifiably absent.", now)
	h.run.Status.FixedCompletionOutcome = validationv1alpha1.OutcomeSucceeded
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	watchClient, ok := h.client.(client.WithWatch)
	if !ok {
		t.Fatal("fake client does not implement watch client")
	}
	injected := false
	wrapped := interceptor.NewClient(watchClient, interceptor.Funcs{List: func(ctx context.Context, underlying client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if isUnstructuredJobList(list) && !injected {
			injected = true
			return errors.New("injected post-cleanup list error")
		}
		return underlying.List(ctx, list, opts...)
	}})
	h.reconciler = NewReconciler(ReconcilerDependencies{
		Reader: wrapped, Writer: h.client, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
		Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
		NewOperationID: h.reconciler.newOperationID,
	})
	reconcileOnce(t, h)
	if !injected {
		t.Fatal("post-cleanup list injection did not run")
	}
	run := storedRun(t, h)
	run.Spec.Cancel = true
	if err := h.client.Update(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeSucceeded {
		t.Fatalf("post-cleanup uncertainty erased frozen outcome proof: %+v", run.Status)
	}
}

func TestCleanupDeleteRequiresPersistedAppliedReceipt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state validationv1alpha1.ReceiptState
		seed  bool
	}{
		{name: "missing receipt"},
		{name: "intent receipt", state: validationv1alpha1.ReceiptStateIntentRecorded, seed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
			if tc.seed {
				seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), tc.state, "")
				if err := h.client.Status().Update(context.Background(), h.run); err != nil {
					t.Fatal(err)
				}
			}
			reconcileOnce(t, h)
			_, _, _, cleanups := h.executor.counts()
			if cleanups != 0 {
				t.Fatal("cleanup delete started without a persisted applied receipt")
			}
		})
	}
}

func TestCleanupDeleteSeesPersistedAppliedPrecondition(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.cleanupFunc = func(runexec.OperationInput, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
		current := &validationv1alpha1.ValidationRun{}
		if err := h.client.Get(context.Background(), h.key, current); err != nil {
			return runexec.CleanupResult{}, err
		}
		receipt, found := receiptByOperationID(&current.Status, reconcilerOpUID1)
		if !found || receipt.State != validationv1alpha1.ReceiptStateApplied || receipt.TargetUID == "" {
			return runexec.CleanupResult{}, fmt.Errorf("cleanup delete lacks durable applied precondition: %+v", current.Status.Receipts)
		}
		return runexec.CleanupResult{Absent: true}, nil
	}
	reconcileOnce(t, h)
	_, _, _, cleanups := h.executor.counts()
	if cleanups != 1 {
		t.Fatalf("cleanup calls %d, want one preconditioned delete", cleanups)
	}
}

func TestPostCleanupResidualOverflowUsesReserveAndReportsTotal(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
	for i := range 9 {
		operationID := fmt.Sprintf("eeeeeeee-eeee-4eee-8eee-%012x", i)
		foreign := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
			Name: fmt.Sprintf("job-foreign-%d", i), Namespace: "unguard", UID: types.UID(fmt.Sprintf("ffffffff-ffff-4fff-8fff-%012x", i)),
			Labels: map[string]string{runexec.LabelRunID: approvalTestRunUID, runexec.LabelOperationID: operationID},
		}}
		if err := h.client.Create(context.Background(), foreign); err != nil {
			t.Fatal(err)
		}
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || run.Status.Outcome != "" {
		t.Fatalf("residual overflow state %+v", run.Status)
	}
	foreignReceipts := 0
	for _, receipt := range run.Status.Receipts {
		if receipt.Result == "foreign-run-labeled-object" {
			foreignReceipts++
		}
	}
	if foreignReceipts != 8 {
		t.Fatalf("representative foreign residual receipts %d, want 8", foreignReceipts)
	}
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "PostCleanupResidue" {
		t.Fatalf("blocking residual condition missing: %+v", run.Status.Conditions)
	}
	wantMessage := "Post-cleanup verification observed 9 run-labeled residual objects. 8 representative residual receipts are durable."
	if condition.Message != wantMessage {
		t.Fatalf("condition message %q, want %q", condition.Message, wantMessage)
	}
}

func TestPostCleanupResidualDuplicateOperationIDsStillUseReserve(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
	foreignOperationID := "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	for i := range 9 {
		foreign := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
			Name: fmt.Sprintf("job-foreign-duplicate-%d", i), Namespace: "unguard", UID: types.UID(fmt.Sprintf("88888888-8888-4888-8888-%012x", i)),
			Labels: map[string]string{runexec.LabelRunID: approvalTestRunUID, runexec.LabelOperationID: foreignOperationID},
		}}
		if err := h.client.Create(context.Background(), foreign); err != nil {
			t.Fatal(err)
		}
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	foreignReceipts := []validationv1alpha1.OperationReceipt{}
	for _, receipt := range run.Status.Receipts {
		if receipt.Result == foreignResidualResult {
			foreignReceipts = append(foreignReceipts, receipt)
		}
	}
	if len(foreignReceipts) != 8 {
		t.Fatalf("duplicate foreign operation labels collapsed representative evidence to %d receipts", len(foreignReceipts))
	}
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	wantMessage := "Post-cleanup verification observed 9 run-labeled residual objects. 8 representative residual receipts are durable."
	if !ok || condition.Message != wantMessage {
		t.Fatalf("duplicate-label residual blocking condition %+v", condition)
	}
}

func TestPostCleanupForeignCollisionSynthesizesResidualEvidence(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
	originalUID := "33333333-3333-4333-8333-333333333333"
	foreignUID := "77777777-7777-4777-8777-777777777777"
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateCleanupVerified, originalUID)
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	foreign := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
		Name: "job-collision", Namespace: "unguard", UID: types.UID(foreignUID),
		Labels: map[string]string{runexec.LabelRunID: approvalTestRunUID, runexec.LabelOperationID: reconcilerOpUID1},
	}}
	if err := h.client.Create(context.Background(), foreign); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	planned, _ := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if planned.TargetUID != originalUID {
		t.Fatalf("recorded original target evidence mutated: %+v", planned)
	}
	residuals := []validationv1alpha1.OperationReceipt{}
	for _, receipt := range run.Status.Receipts {
		if receipt.Result == "foreign-run-labeled-object" {
			residuals = append(residuals, receipt)
		}
	}
	if len(residuals) != 1 || residuals[0].TargetUID != foreignUID || residuals[0].OperationID == reconcilerOpUID1 {
		t.Fatalf("foreign collision residual evidence %+v", residuals)
	}
}

func TestPostCleanupResidualEvidenceFitsReserveWithMaximumPlannedOperations(t *testing.T) {
	operationTypes := make([]string, 56)
	for i := range operationTypes {
		operationTypes[i] = fmt.Sprintf("op_%02d", i)
	}
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, operationTypes...)
	h.run.Status.Receipts = nil
	for i, operationType := range operationTypes {
		operationID := fmt.Sprintf("10000000-0000-4000-8000-%012x", i)
		targetUID := fmt.Sprintf("55555555-5555-4555-8555-%012x", i)
		seedReceipt(h, operationID, operationDigestFor(t, h, operationType), validationv1alpha1.ReceiptStateCleanupVerified, targetUID)
	}
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		operationID := fmt.Sprintf("20000000-0000-4000-8000-%012x", i)
		foreign := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
			Name: fmt.Sprintf("job-reserved-%d", i), Namespace: "unguard", UID: types.UID(fmt.Sprintf("66666666-6666-4666-8666-%012x", i)),
			Labels: map[string]string{runexec.LabelRunID: approvalTestRunUID, runexec.LabelOperationID: operationID},
		}}
		if err := h.client.Create(context.Background(), foreign); err != nil {
			t.Fatal(err)
		}
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if len(run.Status.Receipts) != 64 {
		t.Fatalf("receipt count %d, want exact 64-slot cap", len(run.Status.Receipts))
	}
	foreignReceipts := 0
	for _, receipt := range run.Status.Receipts {
		if receipt.Result == "foreign-run-labeled-object" {
			foreignReceipts++
		}
	}
	if foreignReceipts != 8 || run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("maximum-operation residual evidence count=%d phase=%s", foreignReceipts, run.Status.Phase)
	}
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Message != "Post-cleanup verification observed 8 run-labeled residual objects. 8 representative residual receipts are durable." {
		t.Fatalf("maximum-operation blocking condition %+v", condition)
	}
}

func TestPostCleanupVerifierReportsForeignRunLabeledObject(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
	foreign := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{
		Name: "job-foreign", Namespace: "unguard", UID: types.UID("44444444-4444-4444-8444-444444444444"),
		Labels: map[string]string{runexec.LabelRunID: approvalTestRunUID, runexec.LabelOperationID: reconcilerOpUID1},
	}}
	if err := h.client.Create(context.Background(), foreign); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || run.Status.Outcome != "" {
		t.Fatalf("foreign cleanup verification state %+v", run.Status)
	}
	stored := &batchv1.Job{}
	if err := h.client.Get(context.Background(), client.ObjectKeyFromObject(foreign), stored); err != nil {
		t.Fatalf("foreign run-labeled object was deleted: %v", err)
	}
}

func TestExecutionObservationErrorBlocksNewEffects(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected observation failure")
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, injected
	}
	_, err := h.reconciler.Reconcile(context.Background(), h.key)
	if err == nil || !strings.Contains(err.Error(), "observe") {
		t.Fatalf("got %v, want observation error", err)
	}
	_, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatal("new effect started while observation was undetermined")
	}
}

func TestCancelRoutesThroughCleaningFromPreTerminalPhases(t *testing.T) {
	for _, phase := range []validationv1alpha1.RunPhase{
		validationv1alpha1.PhaseAwaitingApproval,
		validationv1alpha1.PhasePreparing,
		validationv1alpha1.PhaseExecuting,
		validationv1alpha1.PhaseObserving,
	} {
		t.Run(string(phase), func(t *testing.T) {
			h := newReconcileHarness(t, phase, "op_a")
			h.run.Spec.Cancel = true
			if err := h.client.Update(context.Background(), h.run); err != nil {
				t.Fatal(err)
			}
			for range 5 {
				reconcileOnce(t, h)
			}
			run := storedRun(t, h)
			if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeCancelled {
				t.Fatalf("cancel from %s ended at %+v", phase, run.Status)
			}
		})
	}
}

func TestDeadlineFiresWhileSuspended(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.run.Spec.Suspend = true
	h.run.Spec.Deadline = "2026-12-23T11:59:59Z"
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeTimedOut {
		t.Fatalf("deadline while suspended ended at %+v", run.Status)
	}
}

func TestApprovalWaitExpiryCancelsWithoutExecutorObjects(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseAwaitingApproval, "op_a")
	h.run.CreationTimestamp = metav1.NewTime(approvalTestNow.Add(-time.Hour))
	h.run.Spec.ApprovalRef = "missing-approval"
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeCancelled {
		t.Fatalf("approval expiry ended at %+v", run.Status)
	}
	_, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatal("executor object created for an expired unapproved run")
	}
	condition, ok := getCondition(&run.Status, ConditionApprovalVerified)
	if !ok || condition.Reason != "ApprovalWaitExpired" {
		t.Fatalf("approval expiry condition missing: %+v", run.Status.Conditions)
	}
}

func TestPersistentObservationFailureRoutesTowardManualRecovery(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected observation failure")
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, injected
	}
	now := approvalTestNow
	h.reconciler.clock = func() time.Time { return now }
	_, err := h.reconciler.Reconcile(context.Background(), h.key)
	if err == nil {
		t.Fatal("first observation failure did not surface")
	}
	now = now.Add(60 * time.Millisecond)
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("persistent observation failure phase %s, want Cleaning", run.Status.Phase)
	}
	_, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatal("new effect started while observation remained undetermined")
	}
	reconcileOnce(t, h)
	now = now.Add(60 * time.Millisecond)
	reconcileOnce(t, h)
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || run.Status.Outcome != "" {
		t.Fatalf("undetermined cleanup state %+v", run.Status)
	}
}

func TestAppliedOperationFailureRoutesToCleaningWithAppliedReceipt(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationOwned, TargetUID: "33333333-3333-4333-8333-333333333333", Complete: true, Failed: true, Result: "operation-failed"}, nil
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	receipt, _ := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning || receipt.State != validationv1alpha1.ReceiptStateApplied {
		t.Fatalf("failed applied operation phase=%s receipt=%+v", run.Status.Phase, receipt)
	}
}

func TestPolicyDeniedExecuteFailsTerminallyWithoutRetry(t *testing.T) {
	// Execution authority belongs to the initial no-receipt path: the intent write and the
	// execute call are one continuous admission, and an admission-denial shape on the
	// write-shaped request journals as policy-denied with no output object.
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	policyDenial := apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "job-x", fmt.Errorf("ValidatingAdmissionPolicy 'kimera-runner-admission' with binding 'binding' denied request: shape rejected"))
	h.executor.executeFunc = func(runexec.OperationInput) (runexec.ExecutionResult, error) {
		return runexec.ExecutionResult{}, policyDenial
	}
	_, _ = h.reconciler.Reconcile(context.Background(), h.key)
	run := storedRun(t, h)
	if len(run.Status.Receipts) != 1 {
		t.Fatalf("policy-denied receipts %+v", run.Status.Receipts)
	}
	receipt := run.Status.Receipts[0]
	if receipt.State != validationv1alpha1.ReceiptStateFailed || receipt.Result != "policy-denied" {
		t.Fatalf("policy-denied receipt %+v", receipt)
	}
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "PolicyDenied" {
		t.Fatalf("policy-denied condition %+v", condition)
	}
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("policy-denied phase %s, want Cleaning", run.Status.Phase)
	}
	_, _, executes, _ := h.executor.counts()
	_, _ = h.reconciler.Reconcile(context.Background(), h.key)
	_, _, executesAfter, _ := h.executor.counts()
	if executesAfter != executes {
		t.Fatalf("policy-denied create retried: executes %d then %d", executes, executesAfter)
	}
}

func TestOperationsRemainSerial(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a", "op_b")
	firstObserved := false
	h.executor.observeFunc = func(input runexec.OperationInput) (runexec.Observation, error) {
		if input.Type == "op_a" && !firstObserved {
			firstObserved = true
			return runexec.Observation{Disposition: runexec.ObservationOwned, TargetUID: "33333333-3333-4333-8333-333333333333"}, nil
		}
		return runexec.Observation{Disposition: runexec.ObservationOwned, TargetUID: "33333333-3333-4333-8333-333333333333", Complete: true}, nil
	}
	reconcileOnce(t, h)
	reconcileOnce(t, h)
	_, _, executes, _ := h.executor.counts()
	if executes != 1 {
		t.Fatalf("second operation started before the first completed: executes %d", executes)
	}
	reconcileOnce(t, h)
	_, _, executes, _ = h.executor.counts()
	if executes != 2 {
		t.Fatalf("second operation did not start after the first completed: executes %d", executes)
	}
}

func TestCleaningDanglingIntentBareAbsenceNeverVerifiesCleanup(t *testing.T) {
	// Bare absence under a persisted intent is a seam violation: the output-channel adapter
	// carries proven absence as the unjournaled-outcome error, and cleanup verification
	// through absence is forbidden because foreign deletion cannot be distinguished from a
	// write that never landed.
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationAbsent}, nil
	}
	for range 4 {
		_, _ = h.reconciler.Reconcile(context.Background(), h.key)
	}
	run := storedRun(t, h)
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if found && receipt.State == validationv1alpha1.ReceiptStateCleanupVerified {
		t.Fatalf("bare-absent dangling intent verified cleanup: %+v", run.Status.Receipts)
	}
	_, _, executes, cleanups := h.executor.counts()
	if executes != 0 || cleanups != 0 {
		t.Fatalf("never-created operation mutated the cluster: executes=%d cleanups=%d", executes, cleanups)
	}
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("contract violation did not route to manual recovery: phase %s", run.Status.Phase)
	}
}

func TestCleaningDanglingIntentAdoptsOwnedObjectBeforeDelete(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if !found || receipt.State != validationv1alpha1.ReceiptStateApplied {
		t.Fatalf("owned dangling intent not adopted to applied before delete: %+v", run.Status.Receipts)
	}
	_, _, _, cleanups := h.executor.counts()
	if cleanups != 0 {
		t.Fatal("cleanup delete started before the adoption receipt was durable")
	}
	reconcileOnce(t, h)
	_, _, _, cleanups = h.executor.counts()
	if cleanups != 1 {
		t.Fatalf("cleanup calls %d, want one delete after durable adoption", cleanups)
	}
}

func TestCleaningDanglingIntentForeignIsResidualEvidence(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	// Corrected oracle: foreign evidence now carries the typed foreign-object reference the
	// seam contract requires; the reference-less shape is a contract violation, covered in
	// TestCleanupForeignWithoutReferenceIsContractViolation.
	foreign := &runexec.ForeignObjectRef{Kind: "Job", Namespace: "unguard", Name: "run-op_a", UID: "99999999-9999-4999-8999-999999999999", OperationLabel: reconcilerOpUID1}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationForeign, ForeignObject: foreign}, nil
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || run.Status.Outcome != "" {
		t.Fatalf("foreign dangling intent state %+v", run.Status)
	}
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if !found || receipt.State != validationv1alpha1.ReceiptStateFailed || receipt.Result != "foreign-object" {
		t.Fatalf("foreign residual evidence missing from receipt: %+v", run.Status.Receipts)
	}
	_, _, _, cleanups := h.executor.counts()
	if cleanups != 0 {
		t.Fatal("foreign object touched by cleanup")
	}
}

func TestCleaningDanglingIntentAmbiguousObservationRetriesThenBlocks(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, errors.New("injected observation timeout")
	}
	result := reconcileOnce(t, h)
	if result.RequeueAfter == 0 {
		t.Fatal("ambiguous observation did not requeue")
	}
	run := storedRun(t, h)
	receipt, _ := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if receipt.State != validationv1alpha1.ReceiptStateIntentRecorded {
		t.Fatalf("ambiguous observation advanced the receipt: %+v", receipt)
	}
	if run.Status.Phase == validationv1alpha1.PhaseCompleted {
		t.Fatal("ambiguous observation completed cleanup")
	}
}

func TestSuspendGatesNonceConsumptionInAwaitingApproval(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseAwaitingApproval, "op_a")
	payload := approvalTestPayload(approvalTestNow.Add(time.Hour))
	payload["recipe_digest"] = h.run.Spec.RecipeDigest
	payload["target_uids"] = []string{}
	receipt := approvaltest.Sign(t, h.approvalKey, payload)
	approvalObject := &validationv1alpha1.ValidationApproval{
		ObjectMeta: metav1.ObjectMeta{Name: "approval", Namespace: "kimera-system"},
		Spec:       validationv1alpha1.ValidationApprovalSpec{Receipt: receipt},
	}
	if err := h.client.Create(context.Background(), approvalObject); err != nil {
		t.Fatal(err)
	}
	h.run.Spec.ApprovalRef = "approval"
	h.run.Spec.Suspend = true
	h.run.CreationTimestamp = metav1.NewTime(approvalTestNow.Add(-time.Minute))
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	nonces := &validationv1alpha1.ApprovalNonceList{}
	if err := h.client.List(context.Background(), nonces); err != nil {
		t.Fatal(err)
	}
	if len(nonces.Items) != 0 {
		t.Fatal("suspended run consumed the approval: nonce created")
	}
	stored := &validationv1alpha1.ValidationApproval{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Name: "approval", Namespace: "kimera-system"}, stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.ConsumedBy != "" || stored.Status.Verification == validationv1alpha1.VerificationVerified {
		t.Fatalf("suspended run wrote consumption evidence: %+v", stored.Status)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseAwaitingApproval {
		t.Fatalf("suspended run advanced to %+v", run.Status)
	}
}

func TestSuspendedStaticInvalidAcceptedClassifiesToCleaning(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseAccepted, "op_a")
	h.run.Spec.Suspend = true
	h.run.Spec.RecipeDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("suspended static-invalid run ended in phase %s, want Cleaning", run.Status.Phase)
	}
}

func TestSuspendedApprovalDenialClassifiesToCleaning(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseAwaitingApproval, "op_a")
	payload := approvalTestPayload(approvalTestNow.Add(time.Hour))
	payload["recipe_digest"] = "0000000000000000000000000000000000000000000000000000000000000000"
	receipt := approvaltest.Sign(t, h.approvalKey, payload)
	approvalObject := &validationv1alpha1.ValidationApproval{
		ObjectMeta: metav1.ObjectMeta{Name: "approval", Namespace: "kimera-system"},
		Spec:       validationv1alpha1.ValidationApprovalSpec{Receipt: receipt},
	}
	if err := h.client.Create(context.Background(), approvalObject); err != nil {
		t.Fatal(err)
	}
	h.run.Spec.ApprovalRef = "approval"
	h.run.Spec.Suspend = true
	h.run.CreationTimestamp = metav1.NewTime(approvalTestNow.Add(-time.Minute))
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("suspended denied run ended in phase %s, want Cleaning", run.Status.Phase)
	}
}

func TestSuspendedApprovalWaitExpiryClassifiesToCleaning(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseAwaitingApproval, "op_a")
	h.run.Spec.ApprovalRef = "missing-approval"
	h.run.Spec.Suspend = true
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	if run.Status.Phase == validationv1alpha1.PhaseAwaitingApproval {
		t.Fatalf("suspended expired approval wait never left AwaitingApproval: %+v", run.Status)
	}
	condition, ok := getCondition(&run.Status, ConditionApprovalVerified)
	if !ok || condition.Reason != "ApprovalWaitExpired" {
		t.Fatalf("expiry condition missing on suspended run: %+v", run.Status.Conditions)
	}
}

func TestSuspendedPreparationFailureClassifiesToCleaning(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhasePreparing, "op_a")
	h.run.Spec.Suspend = true
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	if err := h.client.Delete(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "unguard"}}); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("suspended preparation failure ended in phase %s, want Cleaning", run.Status.Phase)
	}
}

func TestSuspendedExecutionFailureClassifiesToCleaning(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.run.Spec.Suspend = true
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationForeign}, nil
	}
	reconcileOnce(t, h)
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("suspended execution failure ended in phase %s, want Cleaning", run.Status.Phase)
	}
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if !found || receipt.State != validationv1alpha1.ReceiptStateFailed {
		t.Fatalf("foreign classification receipt missing under suspend: %+v", run.Status.Receipts)
	}
}

func TestSuspendedExecutingStartsNoOperationAndExecutesNothing(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.run.Spec.Suspend = true
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		reconcileOnce(t, h)
	}
	plans, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatalf("suspended run executed %d operations", executes)
	}
	if plans != 0 {
		t.Fatalf("suspended run started %d operation prepares", plans)
	}
	run := storedRun(t, h)
	if len(run.Status.Receipts) != 0 {
		t.Fatalf("suspended run wrote intent receipts: %+v", run.Status.Receipts)
	}
	if run.Status.Phase != validationv1alpha1.PhaseExecuting {
		t.Fatalf("suspended happy-path run left Executing: %+v", run.Status)
	}
}

func TestSuspendedPersistedIntentNeverExecutes(t *testing.T) {
	// Suspension suppresses forward effects, and the output-channel contract forbids
	// re-execution of a persisted intent independently of suspension. The unjournaled carrier
	// is evidence, not an effect: the atomic classification write is not suspended.
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.run.Spec.Suspend = true
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, unjournaledAdapterError()
	}
	for range 3 {
		_, _ = h.reconciler.Reconcile(context.Background(), h.key)
	}
	_, _, executes, _ := h.executor.counts()
	if executes != 0 {
		t.Fatalf("suspended persisted intent executed %d operations", executes)
	}
	run := storedRun(t, h)
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if !found || receipt.Result != "operation-output-unjournaled" {
		t.Fatalf("suspended unjournaled classification missing: %+v", run.Status.Receipts)
	}
}

// seamJobSpecForInput maps one operation input onto a valid runner job spec so tests can
// drive the real JobMachine prepare seam instead of a fake executor prepare leg.
func seamJobSpecForInput(input runexec.OperationInput) runexec.JobSpec {
	namespace := "unguard"
	if len(input.Namespaces) != 0 && input.Namespaces[0].Name != "" {
		namespace = input.Namespaces[0].Name
	}
	return runexec.JobSpec{
		Namespace:               namespace,
		RunUID:                  input.RunUID,
		OperationID:             input.OperationID,
		ServiceAccountClass:     "measurement",
		Image:                   "example.com/probe@sha256:" + strings.Repeat("a", 64),
		Profile:                 sandbox.Profile{Class: sandbox.ExecutorFixedProbe, Entrypoint: "probe", TimeoutSeconds: 300},
		ActiveDeadlineSeconds:   300,
		TTLSecondsAfterFinished: 60,
		BackoffLimit:            0,
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("16Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
		},
	}
}

// absentNamespaceCreateClient simulates the apiserver's create response when the job's
// namespace does not exist: the real server answers NotFound for the namespace. The fake
// client alone cannot reproduce this because it never enforces namespace existence.
func absentNamespaceCreateClient(t *testing.T, base client.Client) client.WithWatch {
	t.Helper()
	underlying, ok := base.(client.WithWatch)
	if !ok {
		t.Fatal("harness client does not support watch")
	}
	return interceptor.NewClient(underlying, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, isJob := obj.(*batchv1.Job); isJob {
				return apierrors.NewNotFound(schema.GroupResource{Group: "", Resource: "namespaces"}, obj.GetNamespace())
			}
			return c.Create(ctx, obj, opts...)
		},
	})
}

// policyDenyingCreateClient simulates the measured apiserver ValidatingAdmissionPolicy denial:
// Invalid/422 carrying the policy name in the message, the shape envtest pins on both minors.
func policyDenyingCreateClient(t *testing.T, base client.Client) client.WithWatch {
	t.Helper()
	underlying, ok := base.(client.WithWatch)
	if !ok {
		t.Fatal("harness client does not support watch")
	}
	return interceptor.NewClient(underlying, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, isJob := obj.(*batchv1.Job); isJob {
				return &apierrors.StatusError{ErrStatus: metav1.Status{
					Status:  metav1.StatusFailure,
					Code:    422,
					Reason:  metav1.StatusReasonInvalid,
					Message: "jobs.batch \"" + obj.GetName() + "\" is forbidden: ValidatingAdmissionPolicy 'kimera-runner-admission.validation.kimera.dev' with binding 'kimera-runner-admission.validation.kimera.dev' denied request: run workloads must carry the run-id and operation-id labels",
				}}
			}
			return c.Create(ctx, obj, opts...)
		},
	})
}

func realPrepareSeam(h *reconcileHarness, machine *runexec.JobMachine) func(runexec.OperationInput) (runexec.PreparedOperation, error) {
	return func(input runexec.OperationInput) (runexec.PreparedOperation, error) {
		job, err := machine.BuildJob(seamJobSpecForInput(input))
		if err != nil {
			return runexec.PreparedOperation{}, err
		}
		canonical, err := machine.PrepareJob(context.Background(), job)
		if err != nil {
			return runexec.PreparedOperation{}, err
		}
		return runexec.PreparedOperation{Input: input, Object: canonical}, nil
	}
}

func TestPersistedIntentPolicyDeniedPrepareFailsTerminallyWithoutRetry(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	wrapped := policyDenyingCreateClient(t, h.client)
	machine := runexec.NewJobMachine(wrapped, wrapped, map[string]string{"measurement": "kimera-runner-measurement"})
	h.executor.prepareFunc = realPrepareSeam(h, machine)
	reconcileOnce(t, h)
	run := storedRun(t, h)
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if !found || receipt.State != validationv1alpha1.ReceiptStateFailed || receipt.Result != "policy-denied" {
		t.Fatalf("policy-denied prepare receipt: %+v", run.Status.Receipts)
	}
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("policy-denied prepare left run in %s, want terminal classification toward Cleaning", run.Status.Phase)
	}
	prepares, _, _, _ := h.executor.counts()
	if prepares != 1 {
		t.Fatalf("prepare retried inside one terminal classification: %d calls", prepares)
	}
	// Bounded repeated reconciles must not re-prepare the terminally failed operation:
	// the failed receipt is durable terminal evidence, so cleanup completes without any
	// further executor call and the run reaches its terminal phase.
	for range 4 {
		reconcileOnce(t, h)
	}
	prepares, _, executes, _ := h.executor.counts()
	if prepares != 1 || executes != 0 {
		t.Fatalf("terminal classification retried across reconciles: prepares=%d executes=%d", prepares, executes)
	}
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted {
		t.Fatalf("policy-denied terminal classification did not converge through cleanup: phase %s", run.Status.Phase)
	}
}

func TestForwardPrepareAbsentNamespaceIsDefiniteFailure(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	wrapped := absentNamespaceCreateClient(t, h.client)
	machine := runexec.NewJobMachine(wrapped, wrapped, map[string]string{"measurement": "kimera-runner-measurement"})
	h.executor.prepareFunc = realPrepareSeam(h, machine)
	reconcileOnce(t, h)
	run := storedRun(t, h)
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if !found || receipt.State != validationv1alpha1.ReceiptStateFailed {
		t.Fatalf("absent-namespace forward prepare receipt: %+v", run.Status.Receipts)
	}
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("absent-namespace forward prepare left run in %s, want definite failure toward Cleaning", run.Status.Phase)
	}
}

func TestCleaningPrepareAbsentNamespaceVerifiesCleanupInPlace(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	h.run.Spec.Cancel = true
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	wrapped := absentNamespaceCreateClient(t, h.client)
	machine := runexec.NewJobMachine(wrapped, wrapped, map[string]string{"measurement": "kimera-runner-measurement"})
	h.executor.prepareFunc = realPrepareSeam(h, machine)
	reconcileOnce(t, h)
	run := storedRun(t, h)
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if !found || receipt.State != validationv1alpha1.ReceiptStateCleanupVerified {
		t.Fatalf("absent-namespace cleanup prepare receipt: %+v", run.Status.Receipts)
	}
}

func TestAppliedReplacementUIDIsForeignEvidence(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationOwned, TargetUID: "99999999-9999-4999-8999-999999999999", Complete: true, Result: "operation-complete"}, nil
	}
	result, err := h.reconciler.Reconcile(context.Background(), h.key)
	_ = result
	if err != nil {
		t.Fatalf("replacement evidence surfaced as a hot error: %v", err)
	}
	run := storedRun(t, h)
	receipt, _ := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if receipt.State != validationv1alpha1.ReceiptStateFailed {
		t.Fatalf("replacement UID did not fail the receipt as foreign evidence: %+v", receipt)
	}
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("replacement evidence left run in %s, want terminal classification toward Cleaning", run.Status.Phase)
	}
}

func TestAppliedReplacementCannotCompleteSucceeded(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationOwned, TargetUID: "99999999-9999-4999-8999-999999999999", Complete: true, Result: "operation-complete"}, nil
	}
	now := approvalTestNow
	h.reconciler.clock = func() time.Time { return now }
	for range 8 {
		if _, err := h.reconciler.Reconcile(context.Background(), h.key); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		now = now.Add(30 * time.Millisecond)
	}
	run := storedRun(t, h)
	if run.Status.Outcome == validationv1alpha1.OutcomeSucceeded {
		t.Fatalf("replacement object completed the run as Succeeded: %+v", run.Status)
	}
	if run.Status.Phase == validationv1alpha1.PhaseCompleted && run.Status.Outcome != validationv1alpha1.OutcomeFailed {
		t.Fatalf("replacement evidence terminal outcome %q, want Failed", run.Status.Outcome)
	}
}

func TestForeignAppliedObjectIsTerminalEvidence(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationForeign}, nil
	}
	_, err := h.reconciler.Reconcile(context.Background(), h.key)
	if err != nil {
		t.Fatalf("foreign applied object surfaced as a hot error: %v", err)
	}
	run := storedRun(t, h)
	receipt, _ := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if receipt.State != validationv1alpha1.ReceiptStateFailed {
		t.Fatalf("foreign applied object did not fail the receipt: %+v", receipt)
	}
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("foreign applied object left run in %s, want terminal classification toward Cleaning", run.Status.Phase)
	}
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Status != apicommon.ConditionFalse {
		t.Fatalf("foreign applied object wrote no terminal condition evidence: %+v", run.Status.Conditions)
	}
}

func TestAbsentAppliedObjectIsTerminalEvidence(t *testing.T) {
	// The output-channel adapter never reports bare absence for an applied operation:
	// post-journaling output deletion reaches the seam as the unjournaled carrier, so bare
	// absence is contract-violation terminal evidence on the run.
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationAbsent}, nil
	}
	_, err := h.reconciler.Reconcile(context.Background(), h.key)
	if err != nil {
		t.Fatalf("absent applied object surfaced as a hot error: %v", err)
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "ExecutorContractViolation" {
		t.Fatalf("bare absence for an applied operation did not fail closed: %+v", run.Status.Conditions)
	}
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("absent applied object left run in %s, want terminal classification toward Cleaning", run.Status.Phase)
	}
}

func TestAppliedObservationErrorStartsBoundedEvidenceWindow(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected applied observation failure")
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{}, injected
	}
	now := approvalTestNow
	h.reconciler.clock = func() time.Time { return now }
	if _, err := h.reconciler.Reconcile(context.Background(), h.key); err == nil {
		t.Fatal("first applied observation failure did not surface for retry")
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Status != apicommon.ConditionUnknown || condition.Reason != "ObservationUndetermined" {
		t.Fatalf("applied observation uncertainty wrote no bounded-window condition: %+v", run.Status.Conditions)
	}
	now = now.Add(60 * time.Millisecond)
	reconcileOnce(t, h)
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("persistent applied observation failure phase %s, want Cleaning after the bounded window", run.Status.Phase)
	}
}

func TestCleanupPrepareRetryableUsesBoundedRetry(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.prepareFunc = func(runexec.OperationInput) (runexec.PreparedOperation, error) {
		return runexec.PreparedOperation{}, runexec.Classified(runexec.ErrorRetryable, errors.New("temporary apiserver failure"))
	}
	now := approvalTestNow
	h.reconciler.clock = func() time.Time { return now }
	result, err := h.reconciler.Reconcile(context.Background(), h.key)
	if err != nil {
		t.Fatalf("retryable cleanup prepare surfaced as a hot error: %v", err)
	}
	if result.RequeueAfter == 0 {
		t.Fatal("retryable cleanup prepare did not requeue")
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionUnknown || condition.Reason != "CleanupRetryPending" {
		t.Fatalf("retryable cleanup prepare wrote no bounded-retry evidence: %+v", run.Status.Conditions)
	}
	now = now.Add(60 * time.Millisecond)
	reconcileOnce(t, h)
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || run.Status.Outcome != "" {
		t.Fatalf("persistent cleanup prepare uncertainty state %+v", run.Status)
	}
}

func TestCleanupDanglingPrepareRetryableUsesBoundedRetry(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	h.executor.prepareFunc = func(runexec.OperationInput) (runexec.PreparedOperation, error) {
		return runexec.PreparedOperation{}, runexec.Classified(runexec.ErrorRetryable, errors.New("temporary apiserver failure"))
	}
	result, err := h.reconciler.Reconcile(context.Background(), h.key)
	if err != nil {
		t.Fatalf("retryable dangling prepare surfaced as a hot error: %v", err)
	}
	if result.RequeueAfter == 0 {
		t.Fatal("retryable dangling prepare did not requeue")
	}
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionUnknown {
		t.Fatalf("retryable dangling prepare wrote no bounded evidence: %+v", run.Status.Conditions)
	}
}

func TestUnsuspendedControlConsumesNonceInAwaitingApproval(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseAwaitingApproval, "op_a")
	payload := approvalTestPayload(approvalTestNow.Add(time.Hour))
	payload["recipe_digest"] = h.run.Spec.RecipeDigest
	payload["target_uids"] = []string{}
	receipt := approvaltest.Sign(t, h.approvalKey, payload)
	approvalObject := &validationv1alpha1.ValidationApproval{
		ObjectMeta: metav1.ObjectMeta{Name: "approval", Namespace: "kimera-system"},
		Spec:       validationv1alpha1.ValidationApprovalSpec{Receipt: receipt},
	}
	if err := h.client.Create(context.Background(), approvalObject); err != nil {
		t.Fatal(err)
	}
	h.run.Spec.ApprovalRef = "approval"
	h.run.CreationTimestamp = metav1.NewTime(approvalTestNow.Add(-time.Minute))
	if err := h.client.Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	nonces := &validationv1alpha1.ApprovalNonceList{}
	if err := h.client.List(context.Background(), nonces); err != nil {
		t.Fatal(err)
	}
	if len(nonces.Items) != 1 {
		t.Fatalf("unsuspended control run did not consume: %d nonces", len(nonces.Items))
	}
}

func forbiddenExecuteProbeError() error {
	return apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "job-x", errors.New("denied"))
}

func assertTerminalContractViolation(t *testing.T, h *reconcileHarness) {
	t.Helper()
	run := storedRun(t, h)
	condition, ok := getCondition(&run.Status, ConditionExecutionComplete)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "ExecutorContractViolation" {
		t.Fatalf("contract violation evidence missing: %+v", run.Status.Conditions)
	}
	if _, ok := getCondition(&run.Status, ConditionPermissionsVerified); ok {
		t.Fatal("invalid permission evidence wrote the operator-facing blocked condition")
	}
	for range 6 {
		reconcileOnce(t, h)
	}
	run = storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeFailed {
		t.Fatalf("permission contract violation did not fail closed: %+v", run.Status)
	}
}

func TestPermissionWithoutEvidenceFailsClosedInitialPrepare(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.executor.prepareFunc = func(runexec.OperationInput) (runexec.PreparedOperation, error) {
		return runexec.PreparedOperation{}, runexec.Classified(runexec.ErrorPermission, forbiddenExecuteProbeError())
	}
	reconcileOnce(t, h)
	assertTerminalContractViolation(t, h)
}

func TestPermissionWithoutEvidenceFailsClosedInitialExecute(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.executor.executeFunc = func(runexec.OperationInput) (runexec.ExecutionResult, error) {
		return runexec.ExecutionResult{}, runexec.Classified(runexec.ErrorPermission, forbiddenExecuteProbeError())
	}
	reconcileOnce(t, h)
	assertTerminalContractViolation(t, h)
}

func TestZeroOperationEvidenceFailsClosedInitialExecute(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.executor.executeFunc = func(runexec.OperationInput) (runexec.ExecutionResult, error) {
		return runexec.ExecutionResult{}, runexec.Permission(permdeny.Operation{}, forbiddenExecuteProbeError())
	}
	reconcileOnce(t, h)
	assertTerminalContractViolation(t, h)
}

func TestZeroKubeerrOperationEvidenceFailsClosedInitialExecute(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.executor.executeFunc = func(runexec.OperationInput) (runexec.ExecutionResult, error) {
		return runexec.ExecutionResult{}, fmt.Errorf("execute runner job: %w", kubeerr.Wrap(forbiddenExecuteProbeError(), permdeny.Operation{}))
	}
	reconcileOnce(t, h)
	assertTerminalContractViolation(t, h)
}

func TestPermissionEvidenceUsesBlockedRequeueInitialPrepare(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.executor.prepareFunc = func(runexec.OperationInput) (runexec.PreparedOperation, error) {
		return runexec.PreparedOperation{}, runexec.Permission(permdeny.Operation{Verb: "create", Group: "batch", Resource: "jobs", Namespace: "unguard"}, forbiddenExecuteProbeError())
	}
	assertInitialBlockedRequeue(t, h)
}

func TestPermissionEvidenceUsesBlockedRequeueInitialExecute(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseExecuting, "op_a")
	h.executor.executeFunc = func(runexec.OperationInput) (runexec.ExecutionResult, error) {
		return runexec.ExecutionResult{}, runexec.Permission(permdeny.Operation{Verb: "create", Group: "batch", Resource: "jobs", Namespace: "unguard"}, forbiddenExecuteProbeError())
	}
	assertInitialBlockedRequeue(t, h)
}

func assertInitialBlockedRequeue(t *testing.T, h *reconcileHarness) {
	t.Helper()
	result := reconcileOnce(t, h)
	if result.RequeueAfter != permdeny.DefaultRequeueAfter {
		t.Fatalf("requeue %v, want the bounded blocked requeue %v", result.RequeueAfter, permdeny.DefaultRequeueAfter)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseExecuting {
		t.Fatalf("blocked permission failure moved phase to %s", run.Status.Phase)
	}
	condition, ok := getCondition(&run.Status, ConditionPermissionsVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "RBACDenied" {
		t.Fatalf("blocked condition missing: %+v", run.Status.Conditions)
	}
}

func TestCleanupForeignInvalidReferenceIsContractViolation(t *testing.T) {
	for _, tt := range []struct {
		name      string
		mutate    func(*runexec.ForeignObjectRef)
		violation bool
	}{
		{name: "empty uid", mutate: func(ref *runexec.ForeignObjectRef) { ref.UID = "" }, violation: true},
		{name: "empty kind", mutate: func(ref *runexec.ForeignObjectRef) { ref.Kind = "" }, violation: true},
		{name: "empty name", mutate: func(ref *runexec.ForeignObjectRef) { ref.Name = "" }, violation: true},
		{name: "empty namespace and label stay valid", mutate: func(ref *runexec.ForeignObjectRef) { ref.Namespace = ""; ref.OperationLabel = "" }, violation: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
			seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
			if err := h.client.Status().Update(context.Background(), h.run); err != nil {
				t.Fatal(err)
			}
			foreign := &runexec.ForeignObjectRef{Kind: "Job", Namespace: "unguard", Name: "run-op_a", UID: "99999999-9999-4999-8999-999999999999", OperationLabel: reconcilerOpUID1}
			tt.mutate(foreign)
			h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
				return runexec.Observation{Disposition: runexec.ObservationForeign, ForeignObject: foreign}, nil
			}
			reconcileOnce(t, h)
			run := storedRun(t, h)
			condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
			if tt.violation {
				if !ok || condition.Reason != "CleanupExecutorContractViolation" {
					t.Fatalf("invalid foreign reference did not fail as a contract violation: %+v", run.Status.Conditions)
				}
				for _, receipt := range run.Status.Receipts {
					if receipt.TargetUID == foreign.UID && foreign.UID != "" {
						t.Fatalf("invalid foreign reference persisted residual evidence: %+v", run.Status.Receipts)
					}
				}
				return
			}
			if !ok || condition.Reason != "CleanupForeignObjectResidual" {
				t.Fatalf("valid foreign reference rejected: %+v", run.Status.Conditions)
			}
		})
	}
}

// failFirstManualRecoveryWrite installs a one-shot transient failure on the first status write
// that would make the manual-recovery decision durable. The seam is test-only: it wraps the
// harness fake client through the same interceptor pattern the conflict-injection tests use,
// and production write paths are unchanged.
func failFirstManualRecoveryWrite(t *testing.T, h *reconcileHarness) *bool {
	t.Helper()
	watchClient, ok := h.client.(client.WithWatch)
	if !ok {
		t.Fatal("fake client does not implement watch client")
	}
	injected := false
	wrapped := interceptor.NewClient(watchClient, interceptor.Funcs{SubResourcePatch: func(ctx context.Context, underlying client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
		run, isRun := obj.(*validationv1alpha1.ValidationRun)
		if subResourceName == "status" && isRun && !injected && run.Status.Phase == validationv1alpha1.PhaseManualRecoveryRequired {
			injected = true
			return errors.New("injected transient manual-recovery decision write failure")
		}
		return underlying.Status().Patch(ctx, obj, patch, opts...)
	}})
	h.reconciler = NewReconciler(ReconcilerDependencies{
		Reader: h.client, Writer: wrapped, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
		Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
		NewOperationID: h.reconciler.newOperationID,
	})
	return &injected
}

func assertForeignEvidenceRecovered(t *testing.T, h *reconcileHarness, foreign *runexec.ForeignObjectRef, wantResult string) {
	t.Helper()
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("foreign evidence lost after transient decision-write failure: phase %s, outcome %q", run.Status.Phase, run.Status.Outcome)
	}
	receipt, found := receiptByOperationID(&run.Status, reconcilerOpUID1)
	if !found || receipt.State != validationv1alpha1.ReceiptStateFailed {
		t.Fatalf("original receipt not marked failed: %+v", receipt)
	}
	if receipt.Result != wantResult {
		t.Fatalf("original receipt result %q, want %q: %+v", receipt.Result, wantResult, receipt)
	}
	residual := false
	for _, candidate := range run.Status.Receipts {
		if candidate.Digest == "" && candidate.TargetUID == foreign.UID && candidate.State == validationv1alpha1.ReceiptStateFailed {
			residual = true
		}
	}
	if !residual {
		t.Fatalf("foreign UID %s missing from durable residual evidence: %+v", foreign.UID, run.Status.Receipts)
	}
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "CleanupForeignObjectResidual" {
		t.Fatalf("foreign residual blocking condition missing: %+v", run.Status.Conditions)
	}
}

func TestCleanupForeignDecisionWriteFailureStillRecoversManualRecovery(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateApplied, "33333333-3333-4333-8333-333333333333")
	h.run.Status.Receipts[0].Result = "object-created"
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	foreign := &runexec.ForeignObjectRef{Kind: "Job", Namespace: "unguard", Name: "run-op_a", UID: "99999999-9999-4999-8999-999999999999", OperationLabel: reconcilerOpUID1}
	h.executor.cleanupFunc = func(runexec.OperationInput, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
		return runexec.CleanupResult{Foreign: true, ForeignObject: foreign}, runexec.ErrForeignObject
	}
	injected := failFirstManualRecoveryWrite(t, h)
	// First reconcile: residual synthesis commits, then the structural decision write fails
	// transiently. The original receipt must still be nonterminal afterwards.
	if _, err := h.reconciler.Reconcile(context.Background(), h.key); err == nil {
		t.Fatal("injected decision write failure did not surface")
	}
	if !*injected {
		t.Fatal("decision write failure injection did not run")
	}
	mid := storedRun(t, h)
	midReceipt, found := receiptByOperationID(&mid.Status, reconcilerOpUID1)
	if found && midReceipt.State == validationv1alpha1.ReceiptStateFailed {
		t.Fatalf("original receipt committed terminal before the structural decision: %+v", midReceipt)
	}
	reconcileOnce(t, h)
	assertForeignEvidenceRecovered(t, h, foreign, "object-created")
}

func TestCleaningDanglingForeignDecisionWriteFailureStillRecoversManualRecovery(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	foreign := &runexec.ForeignObjectRef{Kind: "Job", Namespace: "unguard", Name: "run-op_a", UID: "99999999-9999-4999-8999-999999999999", OperationLabel: reconcilerOpUID1}
	h.executor.observeFunc = func(runexec.OperationInput) (runexec.Observation, error) {
		return runexec.Observation{Disposition: runexec.ObservationForeign, ForeignObject: foreign}, nil
	}
	injected := failFirstManualRecoveryWrite(t, h)
	if _, err := h.reconciler.Reconcile(context.Background(), h.key); err == nil {
		t.Fatal("injected decision write failure did not surface")
	}
	if !*injected {
		t.Fatal("decision write failure injection did not run")
	}
	reconcileOnce(t, h)
	assertForeignEvidenceRecovered(t, h, foreign, "foreign-object")
}
