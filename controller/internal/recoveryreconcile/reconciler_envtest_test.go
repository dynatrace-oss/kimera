//go:build envtest

package recoveryreconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	crenvtest "sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

const recoveryOperationType = "recovery_job"

// recoveryFixtureEntry is the object-producing fixture entry of the recovery envtests. The
// catalog is injected into the recovery reconciler directly and is never document-validated:
// executable-registry invariants 8 and 35 are production-registry rules, while design A64
// requires exactly this object-producing fixture shape for real recovery composition proof.
func recoveryFixtureEntry() operations.Entry {
	return operations.Entry{
		OperationType:  recoveryOperationType,
		OperationClass: operations.OperationClassExperiment,
		RecipeVisible:  true,
		Description:    "Object-producing recovery reconstruction fixture.",
		Target:         operations.TargetSpec{Kind: operations.TargetNamespace, WorkloadKinds: []string{}},
		Execution:      operations.ExecutionSpec{Mode: operations.ExecutionControllerDirect, RunnerClass: "none", KubernetesAPI: false},
		Input:          operations.InputSpec{Parameters: []operations.ParameterSpec{}},
		Verbs:          []operations.VerbRow{},
		Risk:           "mutate_owned",
		SideEffects:    []string{"run_owned_object_create"},
		MutationCost:   1,
		CleanupCost:    1,
		Idempotency:    operations.IdempotencySpec{KeyFormat: "operation-invocation/v1", AmbiguousAttempt: "no_effect"},
		Observation: operations.ObservationSpec{ObjectAdoption: "exact_labels_and_uid", OwnedObjectKinds: []operations.OwnedObjectKind{
			{APIGroup: "batch", Version: "v1", Kind: "Job", Resource: "jobs", Scope: "namespace"},
		}},
		TimeoutSeconds: 30,
		OutputLimit:    operations.OutputLimit{MaxBytes: 8192, MaxAssertions: 8, MaxEvidenceRefs: 32},
		Cleanup:        operations.CleanupSpec{Strategy: "delete_owned", Implementation: "direct", Verifier: "absence_proof"},
		MutationMapping: operations.MutationMapping{
			Families:      []string{"workload_lifecycle"},
			EffectActions: []string{"create_owned"},
		},
		Network: operations.NetworkSpec{Egress: "none"},
		Output: operations.OutputSpec{
			Facts:      []operations.FactSpec{{Key: "observed", Type: "boolean", Provenance: "derived"}},
			Assertions: []operations.AssertionSpec{},
		},
	}
}

// recoveryFixtureCatalog clones the embedded catalog and appends the object-producing
// fixture entry without document validation.
func recoveryFixtureCatalog(t *testing.T) *operations.Document {
	t.Helper()
	document, err := operations.ParseDocument(operations.EmbeddedDocumentBytes())
	if err != nil {
		t.Fatal(err)
	}
	document.Entries = append(document.Entries, recoveryFixtureEntry())
	return document
}

type recoveryTestExecutor struct{}

func (recoveryTestExecutor) Prepare(_ context.Context, input runexec.OperationInput) (runexec.PreparedOperation, error) {
	sum := sha256.Sum256([]byte(input.OperationID))
	job := &batchv1.Job{
		TypeMeta: metav1.TypeMeta{APIVersion: batchv1.SchemeGroupVersion.String(), Kind: "Job"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: input.Namespaces[0].Name,
			Name:      "rr-job-" + hex.EncodeToString(sum[:])[:32],
		},
	}
	return runexec.PreparedOperation{Input: input, Object: job}, nil
}

func (recoveryTestExecutor) Observe(context.Context, runexec.PreparedOperation, runexec.ReceiptFacts) (runexec.Observation, error) {
	return runexec.Observation{Disposition: runexec.ObservationAbsent}, nil
}

func (recoveryTestExecutor) Execute(context.Context, runexec.PreparedOperation) (runexec.ExecutionResult, error) {
	return runexec.ExecutionResult{}, nil
}

func (recoveryTestExecutor) Cleanup(context.Context, runexec.PreparedOperation, runexec.ReceiptFacts) (runexec.CleanupResult, error) {
	return runexec.CleanupResult{Absent: true}, nil
}

func recoveryScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, admissionv1.AddToScheme, batchv1.AddToScheme, coordinationv1.AddToScheme, rbacv1.AddToScheme, validationv1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

type recoveryFixture struct {
	run        *validationv1alpha1.ValidationRun
	record     *validationv1alpha1.RunRecoveryRecord
	reconciler *Reconciler
	target     validationv1alpha1.RunTarget
	catalog    *operations.Document
}

func recoveryConfig(c client.Client) operatorconfig.Config {
	unguard := &corev1.Namespace{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "unguard"}, unguard); err != nil {
		panic(err)
	}
	return operatorconfig.Config{
		OperatorNamespace: "kimera-system",
		ManagedNamespaces: []operatorconfig.NamespaceIdentity{{Name: "unguard", UID: string(unguard.UID)}},
	}
}

func createRecoveryFixture(t *testing.T, c client.Client, name string, deleting bool, phase validationv1alpha1.RunPhase, mutateRunUID bool) *recoveryFixture {
	t.Helper()
	ctx := context.Background()
	for _, namespace := range []string{"kimera-system", "unguard"} {
		if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	recipe := &validationv1alpha1.ValidationRecipe{
		ObjectMeta: metav1.ObjectMeta{Name: name + "-recipe"},
		Spec: validationv1alpha1.ValidationRecipeSpec{
			Version:              "validation-recipe/v2",
			Preconditions:        []string{"namespace_exists"},
			TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard"}},
			Risk:                 "mutate_owned",
			ExpectedSignals:      []string{"namespace_assessed"},
			EvidenceRequirements: []string{"observation_reference"},
			Cleanup:              "delete_owned",
			RequiredCapabilities: []string{},
			Operations:           []validationv1alpha1.RecipeOperation{{Type: recoveryOperationType, Parameters: []apicommon.Parameter{}}},
			Budgets:              &validationv1alpha1.RecipeBudgets{Operations: 1, Mutations: 1, WallClockSeconds: 900, Concurrency: 1},
		},
	}
	recipeDigest, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, recipe); err != nil {
		t.Fatal(err)
	}
	target := validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}}}
	run := &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kimera-system", Finalizers: []string{validationv1alpha1.RunCleanupFinalizer}},
		Spec: validationv1alpha1.ValidationRunSpec{
			RecipeRef: recipe.Name, RecipeDigest: recipeDigest, PlanDigest: strings.Repeat("b", 64), Target: target,
			Deadline: apicommon.Timestamp(time.Now().UTC().Add(time.Hour).Format(time.RFC3339)),
		},
	}
	if err := c.Create(ctx, run); err != nil {
		t.Fatal(err)
	}
	catalog := recoveryFixtureCatalog(t)
	sequence, err := operations.ValidateRecipeOperations(recipe.Spec, catalog)
	if err != nil {
		t.Fatalf("validate recovery fixture recipe: %v", err)
	}
	unguard := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: "unguard"}, unguard); err != nil {
		t.Fatal(err)
	}
	bound, err := runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: target, Namespaces: []operations.NamespaceIdentity{{Name: "unguard", UID: string(unguard.UID)}}})
	if err != nil {
		t.Fatalf("bind recovery fixture plan: %v", err)
	}
	operationDigest := bound[0].PlanStepDigest
	run.Status = validationv1alpha1.ValidationRunStatus{
		Phase: phase,
		Receipts: []validationv1alpha1.OperationReceipt{{
			OperationID: "11111111-1111-4111-8111-111111111111",
			RunID:       string(run.UID),
			State:       validationv1alpha1.ReceiptStateApplied,
			TargetUID:   "22222222-2222-4222-8222-222222222222",
			Digest:      operationDigest,
		}},
	}
	if phase == validationv1alpha1.PhaseManualRecoveryRequired {
		// The CRD transition invariants require the terminal-capable facts on every MRR seed.
		run.Status.FixedCompletionOutcome = validationv1alpha1.OutcomeCleanupFailed
		run.Status.TerminalCause = validationv1alpha1.TerminalCauseExecutionFailure
		run.Status.CleanupFailure = &validationv1alpha1.CleanupFailureFact{
			Class:  validationv1alpha1.QuarantineFailureForeignReplacement,
			Reason: validationv1alpha1.CleanupFailureForeignObjectResidual,
		}
	}
	if err := c.Status().Update(ctx, run); err != nil {
		t.Fatal(err)
	}
	if deleting {
		if err := c.Delete(ctx, run); err != nil {
			t.Fatal(err)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(run), run); err != nil {
			t.Fatal(err)
		}
		if run.DeletionTimestamp == nil {
			t.Fatal("fixture run did not enter deletion")
		}
	}
	recordUID := string(run.UID)
	if mutateRunUID {
		recordUID = "33333333-3333-4333-8333-333333333333"
	}
	record := &validationv1alpha1.RunRecoveryRecord{
		ObjectMeta: metav1.ObjectMeta{Name: "rr-" + strings.ToLower(string(run.UID))},
		Spec: validationv1alpha1.RunRecoveryRecordSpec{
			RunRef:        validationv1alpha1.RecoveryRunRef{Name: run.Name, Namespace: run.Namespace, UID: recordUID},
			Actor:         "breakglass-operator",
			Reason:        "manual recovery completed outside the controller",
			RecoverySteps: []string{"removed residual objects by pinned identity"},
		},
	}
	if err := c.Create(ctx, record); err != nil {
		t.Fatal(err)
	}
	registry, err := runexec.NewRegistry(map[string]runexec.Executor{recoveryOperationType: recoveryTestExecutor{}})
	if err != nil {
		t.Fatal(err)
	}
	reconciler := NewReconciler(ReconcilerDependencies{Reader: c, Writer: c, Config: recoveryConfig(c), Registry: registry, Catalog: catalog, Clock: time.Now})
	return &recoveryFixture{run: run, record: record, reconciler: reconciler, target: target, catalog: catalog}
}

func reconcileRecoveryOnce(t *testing.T, fixture *recoveryFixture) (bool, error) {
	t.Helper()
	result, err := fixture.reconciler.Reconcile(context.Background(), client.ObjectKey{Name: fixture.record.Name})
	return result.RequeueAfter > 0, err
}

func reconcileRecovery(t *testing.T, fixture *recoveryFixture) error {
	t.Helper()
	for range 8 {
		result, err := fixture.reconciler.Reconcile(context.Background(), client.ObjectKey{Name: fixture.record.Name})
		if err != nil {
			return err
		}
		if result.RequeueAfter == 0 {
			return nil
		}
	}
	return nil
}

func envStoredRecord(t *testing.T, c client.Client, name string) *validationv1alpha1.RunRecoveryRecord {
	t.Helper()
	record := &validationv1alpha1.RunRecoveryRecord{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: name}, record); err != nil {
		t.Fatal(err)
	}
	return record
}

func assertRunDeleted(t *testing.T, c client.Client, key client.ObjectKey) {
	t.Helper()
	run := &validationv1alpha1.ValidationRun{}
	err := c.Get(context.Background(), key, run)
	if !apierrors.IsNotFound(err) {
		t.Fatalf("break-glassed run still exists or read failed: %v", err)
	}
}

func assertFinalRecoveryState(t *testing.T, c client.Client, fixture *recoveryFixture) {
	t.Helper()
	record := envStoredRecord(t, c, fixture.record.Name)
	if record.Status.State != validationv1alpha1.RecoveryRecordFinalizerRemoved {
		t.Fatalf("record state %s, want FinalizerRemoved", record.Status.State)
	}
	if record.Status.PersistedAt == nil || record.Status.FinalizerRemovedAt == nil {
		t.Fatalf("record timestamps incomplete: %+v", record.Status)
	}
	persistedAt, err := time.Parse(time.RFC3339, string(*record.Status.PersistedAt))
	if err != nil {
		t.Fatal(err)
	}
	removedAt, err := time.Parse(time.RFC3339, string(*record.Status.FinalizerRemovedAt))
	if err != nil {
		t.Fatal(err)
	}
	if removedAt.Before(persistedAt) {
		t.Fatalf("finalizer removal %s precedes residual persistence %s", removedAt, persistedAt)
	}
	if len(record.Status.Residuals) != 1 {
		t.Fatalf("residuals %+v, want one copied receipt", record.Status.Residuals)
	}
	residual := record.Status.Residuals[0]
	if residual.APIVersion != batchv1.SchemeGroupVersion.String() || residual.Kind != "Job" || residual.Namespace != "unguard" || residual.UID != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("wrong copied residual identity: %+v", residual)
	}
	unguard := &corev1.Namespace{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "unguard"}, unguard); err != nil {
		t.Fatal(err)
	}
	quarantineName := runcontrol.NamespaceQuarantinePrefix + string(unguard.UID)
	quarantine := &validationv1alpha1.TargetQuarantine{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: quarantineName}, quarantine); err != nil {
		t.Fatalf("surviving quarantine missing: %v", err)
	}
	if len(record.Status.QuarantineRefs) != 1 || record.Status.QuarantineRefs[0] != quarantineName {
		t.Fatalf("quarantine refs %+v, want %s", record.Status.QuarantineRefs, quarantineName)
	}
	blocked, err := runcontrol.NewTargetQuarantineManager(c, c).Blocks(context.Background(), fixture.target, recoveryConfig(c).ManagedNamespaces)
	if err != nil {
		t.Fatal(err)
	}
	if !blocked {
		t.Fatal("break-glassed target is not blocked by surviving quarantine")
	}
	assertRunDeleted(t, c, client.ObjectKeyFromObject(fixture.run))
	lockSet, err := runcontrol.TargetLockSet(fixture.target, recoveryConfig(c).ManagedNamespaces)
	if err != nil {
		t.Fatal(err)
	}
	for _, lock := range lockSet {
		lease := &coordinationv1.Lease{}
		if err := c.Get(context.Background(), client.ObjectKey{Namespace: lock.Namespace, Name: lock.Name}, lease); !apierrors.IsNotFound(err) {
			t.Fatalf("residual target lock %s/%s remains: %v", lock.Namespace, lock.Name, err)
		}
	}
	semaphore := &coordinationv1.Lease{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: runcontrol.SemaphoreSlotName(0)}, semaphore); !apierrors.IsNotFound(err) {
		t.Fatalf("residual semaphore slot remains: %v", err)
	}
}

func seedHeldGuards(t *testing.T, c client.Client, fixture *recoveryFixture) {
	t.Helper()
	lockSet, err := runcontrol.TargetLockSet(fixture.target, recoveryConfig(c).ManagedNamespaces)
	if err != nil {
		t.Fatal(err)
	}
	holder := string(fixture.run.UID)
	for _, lock := range lockSet {
		lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: lock.Namespace, Name: lock.Name}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}}
		if err := c.Create(context.Background(), lease); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	semaphore := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: "kimera-system", Name: runcontrol.SemaphoreSlotName(0)}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}}
	if err := c.Create(context.Background(), semaphore); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
}

func TestEnvtestRunRecoveryRecordWorkflow(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: recoveryScheme(t)})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("D-BG1 invalid records are refused without touching finalizers", func(t *testing.T) {
				for _, tc := range []struct {
					name      string
					deleting  bool
					phase     validationv1alpha1.RunPhase
					mutateUID bool
				}{
					{name: "run-bg1-notdeleting", deleting: false, phase: validationv1alpha1.PhaseManualRecoveryRequired},
					{name: "run-bg1-notmrr", deleting: true, phase: validationv1alpha1.PhaseExecuting},
					{name: "run-bg1-uidmismatch", deleting: true, phase: validationv1alpha1.PhaseManualRecoveryRequired, mutateUID: true},
				} {
					fixture := createRecoveryFixture(t, c, tc.name, tc.deleting, tc.phase, tc.mutateUID)
					requeue, err := reconcileRecoveryOnce(t, fixture)
					if err != nil {
						t.Fatal(err)
					}
					if !requeue {
						t.Fatalf("%s initial write did not request validation processing", tc.name)
					}
					record := envStoredRecord(t, c, fixture.record.Name)
					if record.Status.State != validationv1alpha1.RecoveryRecordPending || record.Status.Residuals == nil {
						t.Fatalf("%s initial record status %+v, want pending with explicit residuals", tc.name, record.Status)
					}
					if _, err := reconcileRecoveryOnce(t, fixture); err != nil {
						t.Fatal(err)
					}
					record = envStoredRecord(t, c, fixture.record.Name)
					if record.Status.State != validationv1alpha1.RecoveryRecordRefused || record.Status.RefusalReason == "" {
						t.Fatalf("%s record status %+v, want refused with reason", tc.name, record.Status)
					}
					stored := &validationv1alpha1.ValidationRun{}
					if err := c.Get(context.Background(), client.ObjectKeyFromObject(fixture.run), stored); err != nil {
						t.Fatal(err)
					}
					if len(stored.Finalizers) == 0 {
						t.Fatalf("%s finalizer was removed for a refused record", tc.name)
					}
				}
			})

			t.Run("D-BG4 D-BG7 D-BG8 happy path persists evidence then removes only the finalizer", func(t *testing.T) {
				fixture := createRecoveryFixture(t, c, "run-bg4-happy", true, validationv1alpha1.PhaseManualRecoveryRequired, false)
				seedHeldGuards(t, c, fixture)
				foreignOutcome := &validationv1alpha1.ValidationRun{}
				if err := c.Get(context.Background(), client.ObjectKeyFromObject(fixture.run), foreignOutcome); err != nil {
					t.Fatal(err)
				}
				foreignOutcome.Status.Outcome = validationv1alpha1.OutcomeSucceeded
				if err := c.Status().Update(context.Background(), foreignOutcome); err == nil {
					t.Fatal("CEL admitted Succeeded on a deleting ManualRecoveryRequired run")
				}
				if err := reconcileRecovery(t, fixture); err != nil {
					t.Fatal(err)
				}
				assertFinalRecoveryState(t, c, fixture)
			})

			t.Run("D-BG4 empty residuals serialize as evidence of absence", func(t *testing.T) {
				fixture := createRecoveryFixture(t, c, "run-bg4-empty", true, validationv1alpha1.PhaseManualRecoveryRequired, false)
				stored := &validationv1alpha1.ValidationRun{}
				if err := c.Get(context.Background(), client.ObjectKeyFromObject(fixture.run), stored); err != nil {
					t.Fatal(err)
				}
				stored.Status.Receipts = nil
				if err := c.Status().Update(context.Background(), stored); err != nil {
					t.Fatal(err)
				}
				if err := reconcileRecovery(t, fixture); err != nil {
					t.Fatal(err)
				}
				record := envStoredRecord(t, c, fixture.record.Name)
				if record.Status.State != validationv1alpha1.RecoveryRecordFinalizerRemoved || len(record.Status.Residuals) != 0 {
					t.Fatalf("empty-residual record status %+v", record.Status)
				}
				reply := testenv.APIClient(t, env.Config)("GET", "/apis/validation.kimera.dev/v1alpha1/runrecoveryrecords/"+fixture.record.Name, "application/json", nil)
				if reply.Code != 200 {
					t.Fatalf("raw record read status %d body %+v", reply.Code, reply.Body)
				}
				status, ok := reply.Body["status"].(map[string]any)
				if !ok {
					t.Fatalf("raw record status shape %+v", reply.Body)
				}
				residuals, ok := status["residuals"].([]any)
				if !ok || len(residuals) != 0 {
					t.Fatalf("raw residuals field %#v, want present empty array", status["residuals"])
				}
			})

			t.Run("D-BG2 residual persistence failure blocks finalizer removal until durable", func(t *testing.T) {
				fixture := createRecoveryFixture(t, c, "run-bg2-gate", true, validationv1alpha1.PhaseManualRecoveryRequired, false)
				failStatus := true
				wrapped := interceptor.NewClient(c, interceptor.Funcs{SubResourcePatch: func(ctx context.Context, underlying client.Client, subResource string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
					if record, ok := obj.(*validationv1alpha1.RunRecoveryRecord); ok && record.Status.State == validationv1alpha1.RecoveryRecordRecorded && failStatus {
						return errors.New("injected recovery status failure")
					}
					return underlying.Status().Patch(ctx, obj, patch, opts...)
				}})
				registry, err := runexec.NewRegistry(map[string]runexec.Executor{recoveryOperationType: recoveryTestExecutor{}})
				if err != nil {
					t.Fatal(err)
				}
				fixture.reconciler = NewReconciler(ReconcilerDependencies{Reader: c, Writer: wrapped, Config: recoveryConfig(c), Registry: registry, Catalog: fixture.catalog, Clock: time.Now})
				if err := reconcileRecovery(t, fixture); err == nil {
					t.Fatal("injected status failure was swallowed")
				}
				if err := c.Get(context.Background(), client.ObjectKeyFromObject(fixture.run), &validationv1alpha1.ValidationRun{}); err != nil {
					t.Fatalf("run disappeared before residual persistence: %v", err)
				}
				failStatus = false
				if err := reconcileRecovery(t, fixture); err != nil {
					t.Fatal(err)
				}
				assertFinalRecoveryState(t, c, fixture)
			})

			t.Run("D-BG3 quarantine assurance failure blocks finalizer removal until durable", func(t *testing.T) {
				fixture := createRecoveryFixture(t, c, "run-bg3-quarantine", true, validationv1alpha1.PhaseManualRecoveryRequired, false)
				failQuarantine := true
				wrapped := interceptor.NewClient(c, interceptor.Funcs{Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if _, ok := obj.(*validationv1alpha1.TargetQuarantine); ok && failQuarantine {
						return errors.New("injected quarantine assurance failure")
					}
					return underlying.Create(ctx, obj, opts...)
				}})
				registry, err := runexec.NewRegistry(map[string]runexec.Executor{recoveryOperationType: recoveryTestExecutor{}})
				if err != nil {
					t.Fatal(err)
				}
				fixture.reconciler = NewReconciler(ReconcilerDependencies{Reader: c, Writer: wrapped, Config: recoveryConfig(c), Registry: registry, Catalog: fixture.catalog, Clock: time.Now})
				if err := reconcileRecovery(t, fixture); err == nil {
					t.Fatal("injected quarantine failure was swallowed")
				}
				if err := c.Get(context.Background(), client.ObjectKeyFromObject(fixture.run), &validationv1alpha1.ValidationRun{}); err != nil {
					t.Fatalf("run disappeared before quarantine assurance: %v", err)
				}
				failQuarantine = false
				if err := reconcileRecovery(t, fixture); err != nil {
					t.Fatal(err)
				}
				assertFinalRecoveryState(t, c, fixture)
			})

			t.Run("D-BG5 VAP-R binds actor to the authenticated creator", func(t *testing.T) {
				testenv.InstallAdmissionPair(t, c, "kimera-recovery-attestation.validation.kimera.dev")
				role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "kimera-recovery-denial-envtest"}, Rules: []rbacv1.PolicyRule{{APIGroups: []string{validationv1alpha1.Group}, Resources: []string{"runrecoveryrecords"}, Verbs: []string{"create"}}}}
				if err := c.Create(context.Background(), role); err != nil {
					t.Fatal(err)
				}
				binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "kimera-recovery-denial-envtest"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name}, Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "recovery-restricted"}}}
				if err := c.Create(context.Background(), binding); err != nil {
					t.Fatal(err)
				}
				user, err := env.AddUser(crenvtest.User{Name: "recovery-restricted"}, env.Config)
				if err != nil {
					t.Fatal(err)
				}
				restricted, err := client.New(user.Config(), client.Options{Scheme: recoveryScheme(t)})
				if err != nil {
					t.Fatal(err)
				}
				record := &validationv1alpha1.RunRecoveryRecord{ObjectMeta: metav1.ObjectMeta{Name: "rr-actor-mismatch-" + version}, Spec: validationv1alpha1.RunRecoveryRecordSpec{
					RunRef: validationv1alpha1.RecoveryRunRef{Name: "run", Namespace: "kimera-system", UID: "11111111-1111-4111-8111-111111111111"}, Actor: "other-operator", Reason: "actor mismatch probe", RecoverySteps: []string{"probe"},
				}}
				deadline := time.Now().Add(10 * time.Second)
				for {
					err := restricted.Create(context.Background(), record.DeepCopy())
					if err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
						break
					}
					if err == nil {
						_ = restricted.Delete(context.Background(), record)
					}
					if time.Now().After(deadline) {
						t.Fatalf("actor mismatch create was not denied by the active policy: %v", err)
					}
					time.Sleep(100 * time.Millisecond)
				}
			})

			t.Run("D-BG6 controller identity has no RunRecoveryRecord create grant", func(t *testing.T) {
				data, err := os.ReadFile(filepath.Join(testenv.RepoRoot(t), "controller", "config", "rbac", "clusterrole-kimera-controller-cluster.yaml"))
				if err != nil {
					t.Fatal(err)
				}
				role := &rbacv1.ClusterRole{}
				if err := yaml.Unmarshal(data, role); err != nil {
					t.Fatal(err)
				}
				role.Name = "kimera-controller-cluster-bg6"
				if err := c.Create(context.Background(), role); err != nil {
					t.Fatal(err)
				}
				controllerIdentity := "system:serviceaccount:kimera-system:kimera-controller"
				binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "kimera-controller-cluster-bg6"}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name}, Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: controllerIdentity}}}
				if err := c.Create(context.Background(), binding); err != nil {
					t.Fatal(err)
				}
				user, err := env.AddUser(crenvtest.User{Name: controllerIdentity}, env.Config)
				if err != nil {
					t.Fatal(err)
				}
				controllerClient, err := client.New(user.Config(), client.Options{Scheme: recoveryScheme(t)})
				if err != nil {
					t.Fatal(err)
				}
				record := &validationv1alpha1.RunRecoveryRecord{ObjectMeta: metav1.ObjectMeta{Name: "rr-controller-create-" + version}, Spec: validationv1alpha1.RunRecoveryRecordSpec{
					RunRef: validationv1alpha1.RecoveryRunRef{Name: "run", Namespace: "kimera-system", UID: "11111111-1111-4111-8111-111111111111"}, Actor: controllerIdentity, Reason: "controller create probe", RecoverySteps: []string{"probe"},
				}}
				err = controllerClient.Create(context.Background(), record)
				if !apierrors.IsForbidden(err) {
					t.Fatalf("controller create error %v, want forbidden", err)
				}
			})
		})
	}
}

func TestRecoveryFixtureCompileGuard(t *testing.T) {
	if fmt.Sprint(validationv1alpha1.RecoveryRecordPending) == "" {
		t.Fatal("unreachable")
	}
}
