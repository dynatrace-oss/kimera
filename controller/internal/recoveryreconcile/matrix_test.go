package recoveryreconcile

import (
	"context"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

const (
	matrixRunUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	matrixOpUUID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	matrixNSUID  = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	matrixNowRFC = "2026-12-23T12:00:00Z"
)

var matrixNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

type matrixHarness struct {
	client     client.Client
	reconciler *Reconciler
	record     *validationv1alpha1.RunRecoveryRecord
	run        *validationv1alpha1.ValidationRun
	key        client.ObjectKey
}

func matrixEntry(operationType string) operations.Entry {
	return operations.Entry{
		OperationType:  operationType,
		OperationClass: operations.OperationClassExperiment,
		RecipeVisible:  true,
		Description:    "Fixture measurement entry for recovery matrix tests.",
		Target:         operations.TargetSpec{Kind: operations.TargetNamespace, WorkloadKinds: []string{}},
		Execution:      operations.ExecutionSpec{Mode: operations.ExecutionControllerDirect, RunnerClass: "none", KubernetesAPI: false},
		Input:          operations.InputSpec{Parameters: []operations.ParameterSpec{}},
		Verbs:          []operations.VerbRow{},
		Risk:           "read_only",
		SideEffects:    []string{},
		Idempotency:    operations.IdempotencySpec{KeyFormat: "operation-invocation/v1", AmbiguousAttempt: "no_effect"},
		Observation:    operations.ObservationSpec{ObjectAdoption: "none", OwnedObjectKinds: []operations.OwnedObjectKind{}},
		TimeoutSeconds: 30,
		OutputLimit:    operations.OutputLimit{MaxBytes: 8192, MaxAssertions: 8, MaxEvidenceRefs: 32},
		Cleanup:        operations.CleanupSpec{Strategy: "none", Implementation: "none", Verifier: "not_required"},
		MutationMapping: operations.MutationMapping{
			Families:      []string{},
			EffectActions: []string{},
		},
		Network: operations.NetworkSpec{Egress: "none"},
		Output: operations.OutputSpec{
			Facts:      []operations.FactSpec{{Key: "observed", Type: "boolean", Provenance: "derived"}},
			Assertions: []operations.AssertionSpec{},
		},
	}
}

func matrixCatalog(t *testing.T, operationTypes ...string) *operations.Document {
	t.Helper()
	document, err := operations.ParseDocument(operations.EmbeddedDocumentBytes())
	if err != nil {
		t.Fatal(err)
	}
	existing := map[string]bool{}
	for _, entry := range document.Entries {
		existing[entry.OperationType] = true
	}
	for _, operationType := range operationTypes {
		if existing[operationType] {
			continue
		}
		document.Entries = append(document.Entries, matrixEntry(operationType))
		existing[operationType] = true
	}
	if err := operations.ValidateRegistry(document); err != nil {
		t.Fatalf("matrix catalog invalid: %v", err)
	}
	return document
}

type matrixExecutor struct{}

func (matrixExecutor) Prepare(_ context.Context, input runexec.OperationInput) (runexec.PreparedOperation, error) {
	return runexec.PreparedOperation{Input: input}, nil
}

func (matrixExecutor) Observe(context.Context, runexec.PreparedOperation, runexec.ReceiptFacts) (runexec.Observation, error) {
	return runexec.Observation{}, nil
}

func (matrixExecutor) Execute(context.Context, runexec.PreparedOperation) (runexec.ExecutionResult, error) {
	return runexec.ExecutionResult{}, nil
}

func (matrixExecutor) Cleanup(context.Context, runexec.PreparedOperation, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
	return runexec.CleanupResult{Absent: true}, nil
}

func newMatrixHarness(t *testing.T, state validationv1alpha1.RecoveryRecordState, mutateRun func(*validationv1alpha1.ValidationRun), mutateRecord func(*validationv1alpha1.RunRecoveryRecord), operationTypes ...string) *matrixHarness {
	t.Helper()
	return newMatrixHarnessFull(t, state, mutateRun, nil, mutateRecord, operationTypes...)
}

func newMatrixHarnessFull(t *testing.T, state validationv1alpha1.RecoveryRecordState, mutateRun, mutateRunBeforeBuild func(*validationv1alpha1.ValidationRun), mutateRecord func(*validationv1alpha1.RunRecoveryRecord), operationTypes ...string) *matrixHarness {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	recipe := &validationv1alpha1.ValidationRecipe{
		ObjectMeta: metav1.ObjectMeta{Name: "recipe"},
		Spec: validationv1alpha1.ValidationRecipeSpec{
			Version:              "validation-recipe/v2",
			Preconditions:        []string{"workload_present", "namespace_exists"},
			TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard"}},
			Risk:                 "read_only",
			ExpectedSignals:      []string{"workload_observed"},
			EvidenceRequirements: []string{"observation_reference"},
			Cleanup:              "none",
			RequiredCapabilities: []string{},
			Budgets:              &validationv1alpha1.RecipeBudgets{Operations: 8, Mutations: 8, WallClockSeconds: 3600, Concurrency: 1},
		},
	}
	for _, operationType := range operationTypes {
		recipe.Spec.Operations = append(recipe.Spec.Operations, validationv1alpha1.RecipeOperation{Type: operationType})
	}
	recipeDigest, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		t.Fatal(err)
	}
	deletion := metav1.NewTime(matrixNow.Add(-time.Minute))
	run := &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "run",
			Namespace:         "kimera-system",
			UID:               types.UID(matrixRunUID),
			DeletionTimestamp: &deletion,
			Finalizers:        []string{validationv1alpha1.RunCleanupFinalizer},
		},
		Spec: validationv1alpha1.ValidationRunSpec{
			RecipeRef:    "recipe",
			RecipeDigest: recipeDigest,
			Target: validationv1alpha1.RunTarget{
				Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}},
			},
			Deadline: "2026-12-23T13:00:00Z",
		},
		Status: validationv1alpha1.ValidationRunStatus{
			Phase: validationv1alpha1.PhaseManualRecoveryRequired,
			CleanupFailure: &validationv1alpha1.CleanupFailureFact{
				Class:  "observation-undetermined",
				Reason: validationv1alpha1.CleanupFailureOperationOutputUnjournaled,
			},
		},
	}
	if mutateRunBeforeBuild != nil {
		mutateRunBeforeBuild(run)
	}
	record := &validationv1alpha1.RunRecoveryRecord{
		ObjectMeta: metav1.ObjectMeta{Name: "record"},
		Spec: validationv1alpha1.RunRecoveryRecordSpec{
			RunRef:        validationv1alpha1.RecoveryRunRef{Name: "run", Namespace: "kimera-system", UID: matrixRunUID},
			Actor:         "operator",
			Reason:        "matrix test",
			RecoverySteps: []string{"inspect"},
		},
	}
	record.Status.State = state
	if state != "" {
		record.Status.Residuals = []validationv1alpha1.RecoveryResidual{}
	}
	if mutateRecord != nil {
		mutateRecord(record)
	}
	objects := []client.Object{record, run, recipe}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithStatusSubresource(&validationv1alpha1.RunRecoveryRecord{}, &validationv1alpha1.ValidationRun{}).Build()
	entries := map[string]runexec.Executor{}
	for _, operationType := range operationTypes {
		entries[operationType] = matrixExecutor{}
	}
	registry, err := runexec.NewRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	config := operatorconfig.Config{
		OperatorNamespace: "kimera-system",
		ClusterUID:        "cluster-uid",
		ManagedNamespaces: []operatorconfig.NamespaceIdentity{{Name: "unguard", UID: matrixNSUID}},
		Ceilings:          operatorconfig.Ceilings{Operations: 8, Mutations: 8, WallClockSeconds: 3600, Concurrency: 2},
	}
	reconciler := NewReconciler(ReconcilerDependencies{
		Reader: c, Writer: c, Config: config, Registry: registry, Catalog: matrixCatalog(t, operationTypes...),
		Clock: func() time.Time { return matrixNow },
	})
	h := &matrixHarness{client: c, reconciler: reconciler, record: record, run: run, key: client.ObjectKeyFromObject(record)}
	if mutateRun != nil {
		stored := &validationv1alpha1.ValidationRun{}
		if err := c.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, stored); err != nil {
			t.Fatal(err)
		}
		mutateRun(stored)
		if err := c.Status().Update(context.Background(), stored); err != nil {
			t.Fatal(err)
		}
		mutateRun(stored)
		if err := c.Update(context.Background(), stored); err != nil {
			t.Fatal(err)
		}
		h.run = stored
	}
	return h
}

func storedRecord(t *testing.T, h *matrixHarness) *validationv1alpha1.RunRecoveryRecord {
	t.Helper()
	record := &validationv1alpha1.RunRecoveryRecord{}
	if err := h.client.Get(context.Background(), h.key, record); err != nil {
		t.Fatal(err)
	}
	return record
}

func reconcileMatrix(t *testing.T, h *matrixHarness) {
	t.Helper()
	if _, err := h.reconciler.Reconcile(context.Background(), h.key); err != nil {
		t.Fatalf("reconcile matrix record: %v", err)
	}
}

func matrixPlanDigest(t *testing.T, h *matrixHarness, operationType string) string {
	t.Helper()
	run := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, run); err != nil {
		t.Fatal(err)
	}
	recipe := &validationv1alpha1.ValidationRecipe{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Name: "recipe"}, recipe); err != nil {
		t.Fatal(err)
	}
	catalog := matrixCatalog(t, operationType)
	sequence, err := operations.ValidateRecipeOperations(recipe.Spec, catalog)
	if err != nil {
		t.Fatal(err)
	}
	identities := []operations.NamespaceIdentity{{Name: "unguard", UID: matrixNSUID}}
	bound, err := runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: run.Spec.Target, Namespaces: identities})
	if err != nil {
		t.Fatal(err)
	}
	for _, invocation := range bound {
		if invocation.OperationType == operationType {
			return invocation.PlanStepDigest
		}
	}
	t.Fatalf("operation type %s missing from bound plan", operationType)
	return ""
}

func timestamp(value string) *apicommon.Timestamp {
	out := apicommon.Timestamp(value)
	return &out
}

func TestMatrixInitialPendingWrite(t *testing.T) {
	h := newMatrixHarness(t, "", nil, nil, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordPending {
		t.Fatalf("state %q, want Pending", record.Status.State)
	}
	if record.Status.Residuals == nil {
		t.Fatal("initial Pending did not carry the nonnil empty residuals array")
	}
	if record.Status.PersistedAt != nil || record.Status.FinalizerRemovalStartedAt != nil || record.Status.SupersedeReason != "" {
		t.Fatalf("initial Pending carried post-cutover evidence: %+v", record.Status)
	}
}

func TestMatrixRecordedCopyProducesOperationEvidence(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordPending, nil, nil, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordRecorded {
		t.Fatalf("state %q, want Recorded", record.Status.State)
	}
	if record.Status.PersistedAt == nil {
		t.Fatal("evidence Recorded without persistedAt")
	}
}

func TestMatrixNilObjectOperationYieldsNoObjectRow(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordPending, nil, nil, "op_a")
	stored := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, stored); err != nil {
		t.Fatal(err)
	}
	stored.Status.Receipts = []validationv1alpha1.OperationReceipt{{
		OperationID: matrixOpUUID, RunID: matrixRunUID, State: validationv1alpha1.ReceiptStateIntentRecorded,
		Result: "operation-output-unjournaled", Digest: matrixPlanDigest(t, h, "op_a"),
	}}
	if err := h.client.Status().Update(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if len(record.Status.Residuals) != 0 {
		t.Fatalf("nil-object operation fabricated object rows: %+v", record.Status.Residuals)
	}
	if len(record.Status.OperationEvidence) == 0 {
		t.Fatal("nil-object operation left no operation evidence row")
	}
	row := record.Status.OperationEvidence[0]
	if row.Reconstruction != validationv1alpha1.ReconstructionNilObject {
		t.Fatalf("reconstruction %q, want not-applicable-nil-object", row.Reconstruction)
	}
	if row.Result != "operation-output-unjournaled" {
		t.Fatalf("receipt result evidence %q not copied verbatim", row.Result)
	}
}

func TestMatrixR0RunLeftManualRecoverySupersedes(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, func(run *validationv1alpha1.ValidationRun) {
		run.Status.Phase = validationv1alpha1.PhaseCleaning
	}, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
	}, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordSuperseded {
		t.Fatalf("state %q, want Superseded", record.Status.State)
	}
	if record.Status.SupersedeReason != validationv1alpha1.SupersedeRunLeftManualRecovery {
		t.Fatalf("supersede reason %q, want run-left-manual-recovery", record.Status.SupersedeReason)
	}
	run := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, run); err != nil {
		t.Fatal(err)
	}
	if len(run.Finalizers) == 0 {
		t.Fatal("superseded record removed the run finalizer")
	}
}

func TestMatrixR0RunAbsentSupersedesBeforeRemoval(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, nil, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
	}, "op_a")
	stored := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, stored); err != nil {
		t.Fatal(err)
	}
	stored.Finalizers = nil
	if err := h.client.Update(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	// Removing the last finalizer of a deletion-pending object removes it; the fake client
	// follows the same API semantics, so no further delete call is needed.
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordSuperseded || record.Status.SupersedeReason != validationv1alpha1.SupersedeRunAbsentBeforeRemoval {
		t.Fatalf("pre-marker disappearance: state %q reason %q", record.Status.State, record.Status.SupersedeReason)
	}
}

func TestMatrixR0NotDeletionPendingSupersedes(t *testing.T) {
	h := newMatrixHarnessFull(t, validationv1alpha1.RecoveryRecordRecorded, nil, func(run *validationv1alpha1.ValidationRun) {
		run.DeletionTimestamp = nil
	}, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
	}, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordSuperseded || record.Status.SupersedeReason != validationv1alpha1.SupersedeRunNotDeletionPending {
		t.Fatalf("not-deletion-pending: state %q reason %q", record.Status.State, record.Status.SupersedeReason)
	}
}

func TestMatrixR1FinalizerAbsentIsFinalizerRemoved(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, func(run *validationv1alpha1.ValidationRun) {
		run.Finalizers = nil
	}, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
		record.Status.FinalizerRemovalStartedAt = timestamp(matrixNowRFC)
	}, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordFinalizerRemoved {
		t.Fatalf("post-marker finalizer absence: state %q, want FinalizerRemoved", record.Status.State)
	}
	if record.Status.FinalizerRemovedAt == nil {
		t.Fatal("FinalizerRemoved without removal timestamp")
	}
}

func TestMatrixTerminalStatesHold(t *testing.T) {
	for _, state := range []validationv1alpha1.RecoveryRecordState{validationv1alpha1.RecoveryRecordRefused, validationv1alpha1.RecoveryRecordFinalizerRemoved, validationv1alpha1.RecoveryRecordSuperseded} {
		h := newMatrixHarness(t, state, nil, func(record *validationv1alpha1.RunRecoveryRecord) {
			if state == validationv1alpha1.RecoveryRecordRefused {
				record.Status.RefusalReason = "run-not-found"
			}
			if state == validationv1alpha1.RecoveryRecordSuperseded {
				record.Status.SupersedeReason = validationv1alpha1.SupersedeRunLeftManualRecovery
				record.Status.PersistedAt = timestamp(matrixNowRFC)
			}
			if state == validationv1alpha1.RecoveryRecordFinalizerRemoved {
				record.Status.PersistedAt = timestamp(matrixNowRFC)
				record.Status.FinalizerRemovedAt = timestamp(matrixNowRFC)
			}
		}, "op_a")
		reconcileMatrix(t, h)
		record := storedRecord(t, h)
		if record.Status.State != state {
			t.Fatalf("terminal state %s moved to %s", state, record.Status.State)
		}
	}
}

func TestMatrixMalformedLegacyPreCutoverSupersedes(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordPending, nil, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.Residuals = []validationv1alpha1.RecoveryResidual{{ObjectKey: "batch/v1/Job/unguard/x", APIVersion: "batch/v1", Kind: "Job", Namespace: "unguard", Name: "x"}}
	}, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordSuperseded || record.Status.SupersedeReason != validationv1alpha1.SupersedeLegacyEvidenceUnmapped {
		t.Fatalf("malformed pre-cutover legacy: state %q reason %q", record.Status.State, record.Status.SupersedeReason)
	}
	if record.Status.PersistedAt != nil {
		t.Fatal("pre-cutover malformed legacy write fabricated persistedAt")
	}
	if len(record.Status.Residuals) != 1 {
		t.Fatalf("malformed legacy write reset readable arrays: %+v", record.Status.Residuals)
	}
}

func TestMatrixUnboundReceiptCopiedAsUnresolvedEvidence(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordPending, func(run *validationv1alpha1.ValidationRun) {
		run.Status.Receipts = []validationv1alpha1.OperationReceipt{{
			OperationID: matrixOpUUID, RunID: matrixRunUID, State: validationv1alpha1.ReceiptStateApplied,
		}}
	}, nil, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if len(record.Status.OperationEvidence) == 0 {
		t.Fatal("unbound receipt left no operation evidence row")
	}
	row := record.Status.OperationEvidence[0]
	if row.Reconstruction != validationv1alpha1.ReconstructionUnboundReceipt {
		t.Fatalf("empty-digest receipt reconstruction %q, want unreconstructable-unbound-receipt", row.Reconstruction)
	}
	if len(record.Status.Residuals) != 0 {
		t.Fatalf("unbound receipt fabricated object rows: %+v", record.Status.Residuals)
	}
}

func TestMatrixQuarantineReadsTypedCleanupFact(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, nil, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
	}, "op_a")
	for range 3 {
		_, _ = h.reconciler.Reconcile(context.Background(), h.key)
	}
	quarantines := &validationv1alpha1.TargetQuarantineList{}
	if err := h.client.List(context.Background(), quarantines); err != nil {
		t.Fatal(err)
	}
	if len(quarantines.Items) == 0 {
		t.Fatal("break-glass quarantine assurance wrote no objects")
	}
	for _, quarantine := range quarantines.Items {
		if quarantine.Spec.FailureClass != "observation-undetermined" {
			t.Fatalf("quarantine class %q, want the typed cleanup fact class", quarantine.Spec.FailureClass)
		}
	}
}

func TestMatrixHappyPathRemovalDeletesRun(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, nil, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
		record.Status.FinalizerRemovalStartedAt = timestamp(matrixNowRFC)
	}, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordFinalizerRemoved {
		t.Fatalf("post-marker removal state %q, want FinalizerRemoved", record.Status.State)
	}
	run := &validationv1alpha1.ValidationRun{}
	err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, run)
	if err == nil {
		t.Fatalf("run object survived break-glass finalizer removal: finalizers %+v", run.Finalizers)
	}
}

func TestMatrixR0PrepareWritesMarkerBeforeRemoval(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, nil, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
	}, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordRecorded {
		t.Fatalf("prepare moved state to %q before the marker protocol completed", record.Status.State)
	}
	if record.Status.FinalizerRemovalStartedAt == nil {
		t.Fatal("prepare did not persist the removal marker")
	}
	run := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, run); err != nil {
		t.Fatal(err)
	}
	if len(run.Finalizers) == 0 {
		t.Fatal("prepare removed the finalizer in the marker pass; removal is the post-marker protocol")
	}
}

func TestMatrixT19RaceValidationLostSupersedes(t *testing.T) {
	// T19 resumed cleanup between the marker and the removal pass: the run is deletion-pending
	// but no longer in ManualRecoveryRequired. The removal helper performs no update and the
	// record converges to Superseded with run-left-manual-recovery while the finalizer remains.
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, func(run *validationv1alpha1.ValidationRun) {
		run.Status.Phase = validationv1alpha1.PhaseCleaning
	}, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
		record.Status.FinalizerRemovalStartedAt = timestamp(matrixNowRFC)
	}, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordSuperseded || record.Status.SupersedeReason != validationv1alpha1.SupersedeRunLeftManualRecovery {
		t.Fatalf("T19 race: state %q reason %q", record.Status.State, record.Status.SupersedeReason)
	}
	run := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, run); err != nil {
		t.Fatal(err)
	}
	if len(run.Finalizers) == 0 {
		t.Fatal("validation-lost removal removed the finalizer")
	}
}

func TestMatrixLegacyRecordedWithoutOperationEvidenceContinues(t *testing.T) {
	// A legacy Recorded record passed the pre-upgrade cutover. Processing continues without
	// fabricating rows: the absence of the additive array is unavailable legacy evidence.
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, nil, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
	}, "op_a")
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State == validationv1alpha1.RecoveryRecordSuperseded {
		t.Fatalf("legacy Recorded record superseded as malformed: %+v", record.Status)
	}
	if record.Status.FinalizerRemovalStartedAt == nil {
		t.Fatal("legacy Recorded record did not continue the pre-marker protocol")
	}
}

func TestMatrixRefusalLawfulPreCutover(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordPending, nil, nil, "op_a")
	// E7: the referenced run does not exist. Remove it through finalizer clearance first.
	stored := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, stored); err != nil {
		t.Fatal(err)
	}
	stored.Finalizers = nil
	if err := h.client.Update(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordRefused || record.Status.RefusalReason != "run-not-found" {
		t.Fatalf("pre-cutover refusal: state %q reason %q", record.Status.State, record.Status.RefusalReason)
	}
	if record.Status.PersistedAt != nil {
		t.Fatal("refusal write fabricated persistedAt")
	}
}

func TestMatrixPostMarkerRunAbsentIsFinalizerRemoved(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, nil, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
		record.Status.FinalizerRemovalStartedAt = timestamp(matrixNowRFC)
	}, "op_a")
	stored := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, stored); err != nil {
		t.Fatal(err)
	}
	stored.Finalizers = nil
	if err := h.client.Update(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	reconcileMatrix(t, h)
	record := storedRecord(t, h)
	if record.Status.State != validationv1alpha1.RecoveryRecordFinalizerRemoved {
		t.Fatalf("post-marker disappearance: state %q, want FinalizerRemoved because no removal work remains", record.Status.State)
	}
}

func TestMatrixThirdPartyFinalizerPreserved(t *testing.T) {
	h := newMatrixHarness(t, validationv1alpha1.RecoveryRecordRecorded, func(run *validationv1alpha1.ValidationRun) {
		run.Finalizers = append(run.Finalizers, "third-party.example.com/hold")
	}, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.PersistedAt = timestamp(matrixNowRFC)
		record.Status.FinalizerRemovalStartedAt = timestamp(matrixNowRFC)
	}, "op_a")
	reconcileMatrix(t, h)
	run := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "run"}, run); err != nil {
		t.Fatal(err)
	}
	for _, finalizer := range run.Finalizers {
		if finalizer == validationv1alpha1.RunCleanupFinalizer {
			t.Fatalf("controller finalizer survived removal: %+v", run.Finalizers)
		}
	}
	found := false
	for _, finalizer := range run.Finalizers {
		if finalizer == "third-party.example.com/hold" {
			found = true
		}
	}
	if !found {
		t.Fatalf("third-party finalizer lost under concurrent modification: %+v", run.Finalizers)
	}
}
