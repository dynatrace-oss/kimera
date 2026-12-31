//go:build envtest

package runreconcile

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	crenvtest "sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/approval/approvaltest"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

const envOperationType = "env_measurement"

// envWorkloadOperationType is the workload-target fixture type for lock and pinning tests.
const envWorkloadOperationType = "env_workload_measurement"

func envtestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

// envMeasurementHandler is the nil-object controller-direct fixture handler of the envtest
// lifecycle suite. It performs no cluster effect: the real OperationAdapter owns output
// validation, output-object writing and adoption, so every output-channel behavior these
// tests assert is production behavior against the real API server.
type envMeasurementHandler struct {
	mu           sync.Mutex
	executeCalls int
	executeErr   error
}

func (h *envMeasurementHandler) Prepare(_ context.Context, _ operations.Invocation) (operations.Preparation, error) {
	return operations.Preparation{}, nil
}

func (h *envMeasurementHandler) Observe(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.Observation, error) {
	return operations.Observation{Disposition: operations.ObservationAbsent}, nil
}

func (h *envMeasurementHandler) Execute(_ context.Context, _ operations.PreparedOperation) (operations.Execution, error) {
	h.mu.Lock()
	h.executeCalls++
	injected := h.executeErr
	h.mu.Unlock()
	if injected != nil {
		return operations.Execution{}, injected
	}
	return operations.Execution{Facts: []operations.FactInput{{Key: "observed", State: "observed", Value: true, Source: "derived", EvidenceRefs: []string{"probe:envtest"}}}}, nil
}

func (h *envMeasurementHandler) Cleanup(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.CleanupResult, error) {
	return operations.CleanupResult{Absent: true}, nil
}

func (h *envMeasurementHandler) executions() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.executeCalls
}

// envFixtureEntry is the coherent nil-object fixture entry. Job and Pod owned kinds are
// scanner-fixture declarations only: no executable operation creates target objects, and the
// post-cleanup scanner lists exactly these kinds for foreign run-labeled residue.
func envFixtureEntry(operationType string) operations.Entry {
	return operations.Entry{
		OperationType:  operationType,
		OperationClass: operations.OperationClassExperiment,
		RecipeVisible:  true,
		Description:    "Envtest measurement fixture entry.",
		Target:         operations.TargetSpec{Kind: operations.TargetNamespace, WorkloadKinds: []string{}},
		Execution:      operations.ExecutionSpec{Mode: operations.ExecutionControllerDirect, RunnerClass: "none", KubernetesAPI: false},
		Input:          operations.InputSpec{Parameters: []operations.ParameterSpec{}},
		Verbs:          []operations.VerbRow{},
		Risk:           "read_only",
		SideEffects:    []string{},
		Idempotency:    operations.IdempotencySpec{KeyFormat: "operation-invocation/v1", AmbiguousAttempt: "no_effect"},
		Observation: operations.ObservationSpec{ObjectAdoption: "none", OwnedObjectKinds: []operations.OwnedObjectKind{
			{APIGroup: "batch", Version: "v1", Kind: "Job", Resource: "jobs", Scope: "namespace"},
			{APIGroup: "core", Version: "v1", Kind: "Pod", Resource: "pods", Scope: "namespace"},
		}},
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

// envCatalogEntry builds the coherent fixture entry of one invented measurement type. The
// workload type pins exactly one Deployment inside its single namespace; the namespace type
// pins the namespace alone. Both are nil-object read-only measurements.
func envCatalogEntry(operationType string) operations.Entry {
	entry := envFixtureEntry(operationType)
	if operationType == envWorkloadOperationType {
		entry.Target = operations.TargetSpec{Kind: operations.TargetWorkload, WorkloadKinds: []string{"Deployment"}}
	}
	return entry
}

// envFixtureCatalog clones the embedded catalog and appends coherent fixture entries for the
// invented measurement types the envtest suite drives.
func envFixtureCatalog(t *testing.T, operationTypes ...string) *operations.Document {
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
		document.Entries = append(document.Entries, envCatalogEntry(operationType))
		existing[operationType] = true
	}
	if err := operations.ValidateRegistry(document); err != nil {
		t.Fatalf("envtest fixture catalog invalid: %v", err)
	}
	return document
}

// envOperationTypeForTarget picks the fixture operation type matching the run target shape.
func envOperationTypeForTarget(target validationv1alpha1.RunTarget) string {
	for _, namespace := range target.Namespaces {
		if len(namespace.Workloads) != 0 {
			return envWorkloadOperationType
		}
	}
	return envOperationType
}

type envReconcileHarness struct {
	client     client.WithWatch
	keypair    ed25519.PrivateKey
	reconciler *Reconciler
	executor   runexec.Executor
	handler    *envMeasurementHandler
	catalog    *operations.Document
	run        *validationv1alpha1.ValidationRun
	recipe     *validationv1alpha1.ValidationRecipe
	key        client.ObjectKey
	now        time.Time
	clockMu    *sync.Mutex
}

func newEnvReconcileHarness(t *testing.T, c client.WithWatch, name, phase string) *envReconcileHarness {
	t.Helper()
	return newEnvReconcileHarnessWithApproval(t, c, name, phase, "")
}

func newEnvReconcileHarnessWithApproval(t *testing.T, c client.WithWatch, name, phase, approvalRef string) *envReconcileHarness {
	t.Helper()
	return newEnvReconcileHarnessWithOperationCount(t, c, name, phase, approvalRef, 1)
}

func newEnvReconcileHarnessWithOperationCount(t *testing.T, c client.WithWatch, name, phase, approvalRef string, operationCount int) *envReconcileHarness {
	t.Helper()
	return newEnvHarnessConfigured(t, c, name, phase, approvalRef, operationCount, validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}}}, "read_only")
}

func newEnvMutationHarness(t *testing.T, c client.WithWatch, name, phase string, target validationv1alpha1.RunTarget) *envReconcileHarness {
	t.Helper()
	return newEnvHarnessConfigured(t, c, name, phase, "", 1, target, "ephemeral_workload")
}

func newEnvHarnessConfigured(t *testing.T, c client.WithWatch, name, phase, approvalRef string, operationCount int, target validationv1alpha1.RunTarget, risk string) *envReconcileHarness {
	t.Helper()
	return newEnvHarnessConfiguredEvidence(t, c, name, phase, approvalRef, operationCount, target, risk, []string{"observation_reference"})
}

func newEnvHarnessConfiguredEvidence(t *testing.T, c client.WithWatch, name, phase, approvalRef string, operationCount int, target validationv1alpha1.RunTarget, risk string, evidenceRequirements []string) *envReconcileHarness {
	t.Helper()
	ctx := context.Background()
	namespaceNames := []string{"kimera-system"}
	seenNamespaces := map[string]bool{"kimera-system": true}
	for _, namespace := range target.Namespaces {
		if !seenNamespaces[namespace.Name] {
			seenNamespaces[namespace.Name] = true
			namespaceNames = append(namespaceNames, namespace.Name)
		}
	}
	for _, namespace := range namespaceNames {
		obj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		if err := c.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	control := &validationv1alpha1.EmergencyControl{ObjectMeta: metav1.ObjectMeta{Name: "global"}}
	if err := c.Create(ctx, control); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	kubeSystem := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: "kube-system"}, kubeSystem); err != nil {
		t.Fatal(err)
	}
	managedNamespaces := make([]operatorconfig.NamespaceIdentity, 0, len(target.Namespaces))
	for _, namespace := range target.Namespaces {
		obj := &corev1.Namespace{}
		if err := c.Get(ctx, client.ObjectKey{Name: namespace.Name}, obj); err != nil {
			t.Fatal(err)
		}
		managedNamespaces = append(managedNamespaces, operatorconfig.NamespaceIdentity{Name: namespace.Name, UID: string(obj.UID)})
	}
	operationType := envOperationTypeForTarget(target)
	recipeOperations := make([]validationv1alpha1.RecipeOperation, operationCount)
	for i := range recipeOperations {
		recipeOperations[i].Type = operationType
		recipeOperations[i].Parameters = []apicommon.Parameter{}
	}
	budgetOperations := int32(4)
	if int32(operationCount) > budgetOperations {
		budgetOperations = int32(operationCount)
	}
	targetNamespaces := make([]string, 0, len(target.Namespaces))
	for _, namespace := range target.Namespaces {
		targetNamespaces = append(targetNamespaces, namespace.Name)
	}
	cleanupToken := "none"
	if risk != "read_only" {
		cleanupToken = "delete_owned"
	}
	recipe := &validationv1alpha1.ValidationRecipe{
		ObjectMeta: metav1.ObjectMeta{Name: "recipe-" + name},
		Spec: validationv1alpha1.ValidationRecipeSpec{
			Version:              "validation-recipe/v2",
			Preconditions:        []string{"namespace_exists"},
			TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: targetNamespaces},
			Risk:                 risk,
			ExpectedSignals:      []string{"namespace_assessed"},
			EvidenceRequirements: evidenceRequirements,
			Cleanup:              cleanupToken,
			RequiredCapabilities: []string{},
			Operations:           recipeOperations,
			Budgets:              &validationv1alpha1.RecipeBudgets{Operations: budgetOperations, Mutations: 4, WallClockSeconds: 3600, Concurrency: 1},
		},
	}
	digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, recipe); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	run := &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kimera-system"},
		Spec: validationv1alpha1.ValidationRunSpec{
			RecipeRef:    recipe.Name,
			RecipeDigest: digest,
			PlanDigest:   strings.Repeat("b", 64),
			Target:       target,
			Deadline:     apicommon.Timestamp(deadline),
			ApprovalRef:  approvalRef,
		},
	}
	if err := c.Create(ctx, run); err != nil {
		t.Fatal(err)
	}
	if phase != "" {
		run.Status.Phase = validationv1alpha1.RunPhase(phase)
		run.Status.ObservedGeneration = run.Generation
		if run.Status.Phase == validationv1alpha1.PhaseManualRecoveryRequired {
			// CRD transition invariants: MRR seeds carry the terminal-capable facts.
			run.Status.FixedCompletionOutcome = validationv1alpha1.OutcomeCleanupFailed
			run.Status.TerminalCause = validationv1alpha1.TerminalCauseExecutionFailure
			run.Status.CleanupFailure = &validationv1alpha1.CleanupFailureFact{
				Class:  validationv1alpha1.QuarantineFailureForeignReplacement,
				Reason: validationv1alpha1.CleanupFailureForeignObjectResidual,
			}
		}
		if run.Status.Phase == validationv1alpha1.PhaseCleanupVerified && run.Status.FixedCompletionOutcome == "" {
			run.Status.FixedCompletionOutcome = validationv1alpha1.OutcomeSucceeded
		}
		if err := c.Status().Update(ctx, run); err != nil {
			t.Fatal(err)
		}
	}
	cfg := operatorconfig.Config{
		OperatorNamespace: "kimera-system",
		ClusterUID:        string(kubeSystem.UID),
		ManagedNamespaces: managedNamespaces,
		Ceilings: operatorconfig.Ceilings{
			Operations:       8,
			Mutations:        8,
			WallClockSeconds: 3600,
			Concurrency:      1,
		},
		ApprovalAwaitTimeout: 5 * time.Minute,
		CleanupRetryWindow:   300 * time.Millisecond,
		ObservationWindow:    50 * time.Millisecond,
		TrustBundlePath:      "unused-in-test",
		RunnerServiceAccounts: map[string]string{
			"api-observer": "kimera-runner-api-observer", "boundary-probe": "kimera-runner-boundary-probe", "connectivity-probe": "kimera-runner-connectivity-probe", "measurement": "kimera-runner-measurement",
		},
	}
	catalog := envFixtureCatalog(t, envOperationType, envWorkloadOperationType)
	var fixtureEntry operations.Entry
	for _, entry := range catalog.Entries {
		if entry.OperationType == operationType {
			fixtureEntry = entry
		}
	}
	handler := &envMeasurementHandler{}
	executor, err := runexec.NewOperationAdapter(fixtureEntry, handler, c, cfg.OperatorNamespace)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := runexec.NewRegistry(map[string]runexec.Executor{operationType: executor})
	if err != nil {
		t.Fatal(err)
	}
	keypair := approvaltest.GenerateKey(t)
	bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: keypair, Issuer: "issuer-alpha"}}, nil)
	now := time.Now().UTC()
	verifier, err := approval.NewVerifier(bundle, NewClusterNonceLookup(c), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	clockMu := &sync.Mutex{}
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	reconciler := NewReconciler(ReconcilerDependencies{
		Reader: c, Writer: c, Config: cfg, Registry: registry, Catalog: catalog, Preflight: NewSSARPreflight(c), Verifier: verifier,
		Clock: clock,
		NewOperationID: sequenceUUIDs(
			"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
			"cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		),
	})
	h := &envReconcileHarness{client: c, keypair: keypair, reconciler: reconciler, executor: executor, handler: handler, catalog: catalog, run: run, recipe: recipe, key: client.ObjectKeyFromObject(run), now: now, clockMu: clockMu}
	return h
}

func (h *envReconcileHarness) advance(duration time.Duration) {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	h.now = h.now.Add(duration)
	h.reconciler.clock = func() time.Time {
		h.clockMu.Lock()
		defer h.clockMu.Unlock()
		return h.now
	}
}

func envStoredRun(t *testing.T, h *envReconcileHarness) *validationv1alpha1.ValidationRun {
	t.Helper()
	run := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), h.key, run); err != nil {
		t.Fatal(err)
	}
	return run
}

func envReconcile(t *testing.T, h *envReconcileHarness) error {
	t.Helper()
	_, err := h.reconciler.Reconcile(context.Background(), h.key)
	return err
}

func envOperationDigest(t *testing.T, h *envReconcileHarness) string {
	t.Helper()
	sequence, err := operations.ValidateRecipeOperations(h.recipe.Spec, h.catalog)
	if err != nil {
		t.Fatalf("validate envtest recipe: %v", err)
	}
	identities := make([]operations.NamespaceIdentity, 0, len(h.reconciler.config.ManagedNamespaces))
	for _, namespace := range h.reconciler.config.ManagedNamespaces {
		identities = append(identities, operations.NamespaceIdentity{Name: namespace.Name, UID: namespace.UID})
	}
	bound, err := runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: h.run.Spec.Target, Namespaces: identities})
	if err != nil {
		t.Fatalf("bind envtest plan: %v", err)
	}
	for _, invocation := range bound {
		return invocation.PlanStepDigest
	}
	t.Fatal("bound plan carries no invocation")
	return ""
}

// countOperationOutputs lists the OperationOutput evidence objects of the operator
// namespace: the output-channel execution evidence of the executable-operation model.
func countOperationOutputs(t *testing.T, c client.Client) int {
	t.Helper()
	outputs := &validationv1alpha1.OperationOutputList{}
	if err := c.List(context.Background(), outputs, client.InNamespace("kimera-system")); err != nil {
		t.Fatal(err)
	}
	return len(outputs.Items)
}

// cleanOperationOutputs removes every operation output in the operator namespace. Subtests
// in one suite share the apiserver and the deterministic output-object namespace, and the
// machine names output objects by operation id, so an earlier subtest's object would be
// foreign-but-name-identical evidence for the next: correct machine behavior, poisoned
// fixture state. Each subtest starts from the empty output set its assertions assume.
func cleanOperationOutputs(t *testing.T, c client.Client) {
	t.Helper()
	outputs := &validationv1alpha1.OperationOutputList{}
	if err := c.List(context.Background(), outputs, client.InNamespace("kimera-system")); err != nil {
		t.Fatal(err)
	}
	for i := range outputs.Items {
		if err := c.Delete(context.Background(), &outputs.Items[i]); err != nil {
			t.Fatal(err)
		}
	}
}

func countRunJobs(t *testing.T, c client.Client, runUID string) int {
	t.Helper()
	jobs := &batchv1.JobList{}
	if err := c.List(context.Background(), jobs, client.InNamespace("unguard"), client.MatchingLabels{runexec.LabelRunID: runUID}); err != nil {
		t.Fatal(err)
	}
	return len(jobs.Items)
}

func foreignResidualJob(name, namespace, runUID, operationID string) *batchv1.Job {
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels: map[string]string{
				runexec.LabelRunID:       runUID,
				runexec.LabelOperationID: operationID,
			},
		},
		Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			Containers: []corev1.Container{{
				Name:  "probe",
				Image: "example.com/probe@sha256:" + strings.Repeat("a", 64),
			}},
		}}},
	}
}

// rewireEnvAdapter reconstructs the harness executor chain over a wrapped client so tests
// can inject API failures into the real output-channel write path.
func rewireEnvAdapter(t *testing.T, h *envReconcileHarness, writer client.Client) {
	t.Helper()
	var fixtureEntry operations.Entry
	for _, entry := range h.catalog.Entries {
		if entry.OperationType == envOperationTypeForTarget(h.run.Spec.Target) {
			fixtureEntry = entry
		}
	}
	executor, err := runexec.NewOperationAdapter(fixtureEntry, h.handler, writer, h.reconciler.config.OperatorNamespace)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := runexec.NewRegistry(map[string]runexec.Executor{envOperationTypeForTarget(h.run.Spec.Target): executor})
	if err != nil {
		t.Fatal(err)
	}
	h.reconciler = NewReconciler(ReconcilerDependencies{
		Reader: h.client, Writer: h.client, Config: h.reconciler.config, Registry: registry, Catalog: h.catalog,
		Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
		NewOperationID: h.reconciler.newOperationID,
	})
	h.executor = executor
}

// outputObjectTargetsOperation selects the deterministic output object of one operation.
func outputObjectTargetsOperation(obj client.Object, operationID string) bool {
	return obj.GetName() == "opout-"+operationID
}

func TestEnvtestReconcilerExecutionAdoption(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("duplicate reconcile executes once and writes one output object", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-dup", string(validationv1alpha1.PhaseExecuting))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if h.handler.executions() != 1 || countOperationOutputs(t, c) != 1 {
					t.Fatalf("duplicate reconcile effects executions=%d outputs=%d", h.handler.executions(), countOperationOutputs(t, c))
				}
				run := envStoredRun(t, h)
				if len(run.Status.Receipts) != 1 {
					t.Fatalf("receipt count %d", len(run.Status.Receipts))
				}
				if !strings.HasPrefix(run.Status.Receipts[0].Result, "opout-sha256:") {
					t.Fatalf("receipt result %q is not the output handle", run.Status.Receipts[0].Result)
				}
			})

			t.Run("persisted intent with absent output never re-executes", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-intent", string(validationv1alpha1.PhaseExecuting))
				run := envStoredRun(t, h)
				run.Status.Receipts = []validationv1alpha1.OperationReceipt{{OperationID: reconcilerOpUID1, RunID: string(run.UID), State: validationv1alpha1.ReceiptStateIntentRecorded, Digest: envOperationDigest(t, h)}}
				if err := c.Status().Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if h.handler.executions() != 0 {
					t.Fatalf("persisted intent re-executed %d times under absence; re-execution is forbidden", h.handler.executions())
				}
				stored := envStoredRun(t, h)
				receipt, found := receiptByOperationID(&stored.Status, reconcilerOpUID1)
				if !found || receipt.Result != "operation-output-unjournaled" {
					t.Fatalf("unjournaled receipt evidence %+v", stored.Status.Receipts)
				}
				condition, ok := getCondition(&stored.Status, ConditionExecutionComplete)
				if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "OperationOutputUnjournaled" {
					t.Fatalf("forward unjournaled evidence missing: %+v", stored.Status.Conditions)
				}
			})

			t.Run("exact output object adopts without re-execution", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-adopt", string(validationv1alpha1.PhaseExecuting))
				run := envStoredRun(t, h)
				// Persist the exact output object through the real write path, as a crashed
				// first admission would have left it.
				input := runexec.OperationInput{
					RunUID: string(run.UID), RunName: run.Name, OperationID: reconcilerOpUID1, Type: envOperationTypeForTarget(run.Spec.Target),
					Namespaces: []runexec.NamespacePrecondition{{Name: "unguard", UID: h.reconciler.config.ManagedNamespaces[0].UID}},
				}
				operation, err := h.executor.Prepare(context.Background(), input)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := h.executor.Execute(context.Background(), operation); err != nil {
					t.Fatal(err)
				}
				executionsBefore := h.handler.executions()
				run.Status.Receipts = []validationv1alpha1.OperationReceipt{{OperationID: reconcilerOpUID1, RunID: string(run.UID), State: validationv1alpha1.ReceiptStateIntentRecorded, Digest: envOperationDigest(t, h)}}
				if err := c.Status().Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if h.handler.executions() != executionsBefore {
					t.Fatal("exact output object was re-executed")
				}
				stored := envStoredRun(t, h)
				receipt, found := receiptByOperationID(&stored.Status, reconcilerOpUID1)
				if !found || receipt.State != validationv1alpha1.ReceiptStateApplied || !strings.HasPrefix(receipt.Result, "opout-sha256:") {
					t.Fatalf("adoption receipt %+v", receipt)
				}
				if countOperationOutputs(t, c) != 1 {
					t.Fatal("adoption duplicated the output object")
				}
			})

			t.Run("persisted output ambiguity adopts by operation id", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-timeout-persist", string(validationv1alpha1.PhaseExecuting))
				persisted := false
				wrapped := interceptor.NewClient(c, interceptor.Funcs{Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					options := &client.CreateOptions{}
					for _, opt := range opts {
						opt.ApplyToCreate(options)
					}
					if len(options.DryRun) == 0 && !persisted && outputObjectTargetsOperation(obj, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") {
						err := underlying.Create(ctx, obj, opts...)
						if err == nil {
							persisted = true
							return errors.New("injected create timeout after persist")
						}
						return err
					}
					return underlying.Create(ctx, obj, opts...)
				}})
				rewireEnvAdapter(t, h, wrapped)
				if err := envReconcile(t, h); err == nil {
					t.Fatal("injected ambiguity did not surface")
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if countOperationOutputs(t, c) != 1 {
					t.Fatalf("persisted ambiguity outputs=%d", countOperationOutputs(t, c))
				}
				if h.handler.executions() != 1 {
					t.Fatalf("persisted ambiguity re-executed %d times", h.handler.executions())
				}
				stored := envStoredRun(t, h)
				if len(stored.Status.Receipts) != 1 || stored.Status.Receipts[0].State != validationv1alpha1.ReceiptStateApplied {
					t.Fatalf("persisted ambiguity did not adopt into an applied receipt: %+v", stored.Status.Receipts)
				}
			})

			t.Run("unpersisted output ambiguity never re-executes and fails closed", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-timeout-absent", string(validationv1alpha1.PhaseExecuting))
				failed := false
				wrapped := interceptor.NewClient(c, interceptor.Funcs{Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					options := &client.CreateOptions{}
					for _, opt := range opts {
						opt.ApplyToCreate(options)
					}
					if len(options.DryRun) == 0 && !failed && outputObjectTargetsOperation(obj, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") {
						failed = true
						return errors.New("injected create timeout without persist")
					}
					return underlying.Create(ctx, obj, opts...)
				}})
				rewireEnvAdapter(t, h, wrapped)
				if err := envReconcile(t, h); err == nil {
					t.Fatal("injected ambiguity did not surface")
				}
				// The intent receipt is durable but nothing landed. Proven absence under a
				// persisted intent is unjournaled ambiguity, never a safe retry.
				for range 4 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
				}
				if h.handler.executions() != 1 {
					t.Fatalf("unpersisted ambiguity re-executed to %d executions", h.handler.executions())
				}
				if countOperationOutputs(t, c) != 0 {
					t.Fatal("unpersisted ambiguity created an output object")
				}
				stored := envStoredRun(t, h)
				receipt, found := receiptByOperationID(&stored.Status, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
				if !found || receipt.Result != "operation-output-unjournaled" {
					t.Fatalf("unpersisted ambiguity evidence %+v", stored.Status.Receipts)
				}
			})
		})
	}
}

// driveToPhase reconciles until the run reaches the wanted phase or the step budget ends.
func driveToPhase(t *testing.T, h *envReconcileHarness, want validationv1alpha1.RunPhase, steps int) *validationv1alpha1.ValidationRun {
	t.Helper()
	for range steps {
		run := envStoredRun(t, h)
		if run.Status.Phase == want {
			return run
		}
		if run.Status.Phase == validationv1alpha1.PhaseObserving {
			h.advance(100 * time.Millisecond)
		}
		if err := envReconcile(t, h); err != nil {
			t.Fatal(err)
		}
	}
	run := envStoredRun(t, h)
	if run.Status.Phase == want {
		return run
	}
	t.Fatalf("run %s phase %s, want %s", h.key.Name, run.Status.Phase, want)
	return nil
}

func storedOutputObject(t *testing.T, c client.Client, operationID string) *validationv1alpha1.OperationOutput {
	t.Helper()
	output := &validationv1alpha1.OperationOutput{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "kimera-system", Name: "opout-" + operationID}, output); err != nil {
		t.Fatal(err)
	}
	return output
}

// TestEnvtestSubstitutedOutputIsEvidenceDenial replaces the journaled output object with a
// tampered same-name object. Once the applied leg is journaled, substitution is evidence
// denial: the evaluator returns incomplete, the bounded window writes EvidenceComplete=False
// and the run never records a successful evidence interpretation.
func TestEnvtestSubstitutedOutputIsEvidenceDenial(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-substituted-output", string(validationv1alpha1.PhaseExecuting))
			run := driveToPhase(t, h, validationv1alpha1.PhaseObserving, 8)
			if len(run.Status.Receipts) != 1 || run.Status.Receipts[0].State != validationv1alpha1.ReceiptStateApplied {
				t.Fatalf("execution did not produce one applied receipt: %+v", run.Status.Receipts)
			}
			receipt := run.Status.Receipts[0]
			stored := storedOutputObject(t, c, receipt.OperationID)
			tampered := stored.DeepCopy()
			tampered.Spec.Output = strings.Repeat("z", len(stored.Spec.Output)+1)
			if err := c.Delete(context.Background(), stored); err != nil {
				t.Fatal(err)
			}
			tampered.ResourceVersion = ""
			tampered.UID = ""
			if err := c.Create(context.Background(), tampered); err != nil {
				t.Fatal(err)
			}
			h.advance(500 * time.Millisecond)
			for range 6 {
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
			}
			run = envStoredRun(t, h)
			if run.Status.Outcome == validationv1alpha1.OutcomeSucceeded {
				t.Fatal("substituted output object completed the run as Succeeded")
			}
			condition, ok := getCondition(&run.Status, ConditionEvidenceComplete)
			if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "EvidenceIncomplete" {
				t.Fatalf("evidence denial condition missing: %+v", run.Status.Conditions)
			}
		})
	}
}

// TestEnvtestDeletedOutputIsEvidenceDenial deletes the journaled output object after the
// applied leg completed. Deletion after journaling is evidence denial, never terminal
// execution failure and never a re-execution trigger.
func TestEnvtestDeletedOutputIsEvidenceDenial(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-deleted-output", string(validationv1alpha1.PhaseExecuting))
			run := driveToPhase(t, h, validationv1alpha1.PhaseObserving, 8)
			if len(run.Status.Receipts) != 1 {
				t.Fatalf("execution did not produce one receipt: %+v", run.Status.Receipts)
			}
			receipt := run.Status.Receipts[0]
			stored := storedOutputObject(t, c, receipt.OperationID)
			if err := c.Delete(context.Background(), stored); err != nil {
				t.Fatal(err)
			}
			executionsBefore := h.handler.executions()
			h.advance(500 * time.Millisecond)
			for range 6 {
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
			}
			if h.handler.executions() != executionsBefore {
				t.Fatal("output object deletion triggered re-execution")
			}
			run = envStoredRun(t, h)
			if run.Status.Outcome == validationv1alpha1.OutcomeSucceeded {
				t.Fatal("deleted output object completed the run as Succeeded")
			}
			condition, ok := getCondition(&run.Status, ConditionEvidenceComplete)
			if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "EvidenceIncomplete" {
				t.Fatalf("evidence denial condition missing after deletion: %+v", run.Status.Conditions)
			}
		})
	}
}

// TestEnvtestCleanupForeignResidualPersistsEvidence is the v1 migration of the replacement
// foreign-evidence oracle: executable operations create no target objects, so foreign residue
// is a run-labeled object no operation ever created. Cleanup never deletes it, the receipt
// journal stays byte-immutable and the run funnels to manual recovery with typed evidence.
func TestEnvtestCleanupForeignResidualPersistsEvidence(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-cleanup-foreign", string(validationv1alpha1.PhaseExecuting))
			run := driveToPhase(t, h, validationv1alpha1.PhaseObserving, 8)
			if len(run.Status.Receipts) != 1 || run.Status.Receipts[0].State != validationv1alpha1.ReceiptStateApplied {
				t.Fatalf("execution did not produce one applied receipt: %+v", run.Status.Receipts)
			}
			receipt := run.Status.Receipts[0]
			foreign := foreignResidualJob("foreign-residual-cleanup", "unguard", string(run.UID), "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee4")
			if err := c.Create(context.Background(), foreign); err != nil {
				t.Fatal(err)
			}
			current := envStoredRun(t, h)
			current.Spec.Cancel = true
			if err := c.Update(context.Background(), current); err != nil {
				t.Fatal(err)
			}
			for range 10 {
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if run := envStoredRun(t, h); run.Status.Phase == validationv1alpha1.PhaseManualRecoveryRequired {
					break
				}
			}
			run = envStoredRun(t, h)
			if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
				t.Fatalf("foreign residual phase %s, want manual recovery", run.Status.Phase)
			}
			receiptAfter, found := receiptByOperationID(&run.Status, receipt.OperationID)
			if !found {
				t.Fatalf("original receipt missing: %+v", run.Status.Receipts)
			}
			if receiptAfter.Result != receipt.Result {
				t.Fatalf("original receipt result rewritten: have %q want %q", receiptAfter.Result, receipt.Result)
			}
			residual := false
			for _, candidate := range run.Status.Receipts {
				if candidate.Digest == "" && candidate.TargetUID == string(foreign.UID) && candidate.State == validationv1alpha1.ReceiptStateFailed {
					residual = true
				}
			}
			if !residual {
				t.Fatalf("foreign residual UID %s missing from durable evidence: %+v", foreign.UID, run.Status.Receipts)
			}
			foreignJob := &batchv1.Job{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(foreign), foreignJob); err != nil {
				t.Fatalf("foreign residual object was deleted by cleanup: %v", err)
			}
		})
	}
}

func TestEnvtestCleanupPrepareInAbsentNamespaceVerifies(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			// The harness supplies the recipe, executor seam, keypair and config template.
			// The run itself targets a namespace that never exists in the cluster: envtest
			// runs no namespace controller, so a deleted namespace lingers in Terminating
			// and a genuine absent-namespace response is reproducible only with a namespace
			// that was never created. Cleanup resolves the environment from configured
			// identity alone, so the phantom identity suffices.
			h := newEnvReconcileHarness(t, c, "run-absent-cleanup-unused", string(validationv1alpha1.PhaseCleaning))
			const phantom = "phantom-absent-ns"
			cfg := h.reconciler.config
			cfg.ManagedNamespaces = append(append([]operatorconfig.NamespaceIdentity{}, cfg.ManagedNamespaces...), operatorconfig.NamespaceIdentity{Name: phantom, UID: "11111111-2222-3333-4444-555555555555"})
			now := time.Now().UTC()
			bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: h.keypair, Issuer: "issuer-alpha"}}, nil)
			verifier, err := approval.NewVerifier(bundle, NewClusterNonceLookup(c), func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			registry, err := runexec.NewRegistry(map[string]runexec.Executor{envOperationType: h.executor})
			if err != nil {
				t.Fatal(err)
			}
			reconciler := NewReconciler(ReconcilerDependencies{
				Reader: c, Writer: c, Config: cfg, Registry: registry, Catalog: h.catalog, Preflight: NewSSARPreflight(c), Verifier: verifier,
				Clock:          func() time.Time { return now },
				NewOperationID: sequenceUUIDs("dddddddd-dddd-4ddd-8ddd-dddddddddddd"),
			})
			deadline := now.Add(time.Hour).Format(time.RFC3339)
			run := &validationv1alpha1.ValidationRun{
				ObjectMeta: metav1.ObjectMeta{Name: "run-absent-ns-cleanup", Namespace: "kimera-system"},
				Spec: validationv1alpha1.ValidationRunSpec{
					RecipeRef:    h.recipe.Name,
					RecipeDigest: h.run.Spec.RecipeDigest,
					PlanDigest:   strings.Repeat("b", 64),
					Target:       validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: phantom}}},
					Deadline:     apicommon.Timestamp(deadline),
				},
			}
			if err := c.Create(context.Background(), run); err != nil {
				t.Fatal(err)
			}
			sequence, err := operations.ValidateRecipeOperations(h.recipe.Spec, h.catalog)
			if err != nil {
				t.Fatal(err)
			}
			identities := make([]operations.NamespaceIdentity, 0, len(cfg.ManagedNamespaces))
			for _, namespace := range cfg.ManagedNamespaces {
				identities = append(identities, operations.NamespaceIdentity{Name: namespace.Name, UID: namespace.UID})
			}
			plans, err := runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: run.Spec.Target, Namespaces: identities})
			if err != nil {
				t.Fatal(err)
			}
			run.Status.Phase = validationv1alpha1.PhaseCleaning
			run.Status.ObservedGeneration = run.Generation
			// The production-coherent fixture is an applied output-channel receipt: a dangling
			// intent would classify operation-output-unjournaled regardless of namespace state,
			// because the output object lives in the operator namespace and target-namespace
			// absence is never execution evidence for the output channel. The proof this test
			// pins is the applied leg: prepare against the absent namespace is positive proof
			// of object absence, never an error and never a hot retry.
			run.Status.Receipts = []validationv1alpha1.OperationReceipt{{
				OperationID: reconcilerOpUID1,
				RunID:       string(run.UID),
				State:       validationv1alpha1.ReceiptStateApplied,
				Result:      "opout-sha256:" + strings.Repeat("a", 64),
				Digest:      plans[0].PlanStepDigest,
			}}
			if err := c.Status().Update(context.Background(), run); err != nil {
				t.Fatal(err)
			}
			if _, err := reconciler.Reconcile(context.Background(), client.ObjectKeyFromObject(run)); err != nil {
				t.Fatal(err)
			}
			stored := &validationv1alpha1.ValidationRun{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(run), stored); err != nil {
				t.Fatal(err)
			}
			receipt, found := receiptByOperationID(&stored.Status, reconcilerOpUID1)
			if !found || receipt.State != validationv1alpha1.ReceiptStateCleanupVerified {
				t.Fatalf("absent-namespace cleanup receipt: %+v", stored.Status.Receipts)
			}
		})
	}
}

func TestEnvtestExecutionCleanupAndTerminalOutcomes(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("successful run completes with journaled output evidence", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-success", string(validationv1alpha1.PhaseExecuting))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if countOperationOutputs(t, c) != 1 {
					t.Fatal("execution did not write the output object")
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				h.advance(100 * time.Millisecond)
				for range 5 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
				}
				run := envStoredRun(t, h)
				if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeSucceeded {
					t.Fatalf("success terminal state %+v", run.Status)
				}
				if countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("run-labeled target residue exists in the nil-object model")
				}
				if countOperationOutputs(t, c) != 1 {
					t.Fatal("output evidence object removed during cleanup; evidence is infrastructure, not residue")
				}
				if len(run.Status.Receipts) != 1 || run.Status.Receipts[0].State != validationv1alpha1.ReceiptStateCleanupVerified {
					t.Fatalf("cleanup evidence missing: %+v", run.Status.Receipts)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if h.handler.executions() != 1 {
					t.Fatal("terminal replay created new effects")
				}
			})

			t.Run("cancel in executing cleans job and completes cancelled", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-cancel", string(validationv1alpha1.PhaseExecuting))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				run := envStoredRun(t, h)
				run.Spec.Cancel = true
				if err := c.Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				for range 6 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
				}
				run = envStoredRun(t, h)
				if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeCancelled {
					t.Fatalf("cancel terminal state %+v", run.Status)
				}
				if countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("cancelled run left target residue")
				}
			})

			t.Run("cancel mid-intent with exact output evidence adopts then cleans", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-cancel-owned-intent", string(validationv1alpha1.PhaseExecuting))
				run := envStoredRun(t, h)
				input := runexec.OperationInput{
					RunUID: string(run.UID), RunName: run.Name, OperationID: reconcilerOpUID1, Type: envOperationTypeForTarget(run.Spec.Target),
					Namespaces: []runexec.NamespacePrecondition{{Name: "unguard", UID: h.reconciler.config.ManagedNamespaces[0].UID}},
				}
				operation, err := h.executor.Prepare(context.Background(), input)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := h.executor.Execute(context.Background(), operation); err != nil {
					t.Fatal(err)
				}
				run.Status.Receipts = []validationv1alpha1.OperationReceipt{{OperationID: reconcilerOpUID1, RunID: string(run.UID), State: validationv1alpha1.ReceiptStateIntentRecorded, Digest: envOperationDigest(t, h)}}
				if err := c.Status().Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				run.Spec.Cancel = true
				if err := c.Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				for range 8 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
				}
				stored := envStoredRun(t, h)
				if stored.Status.Phase != validationv1alpha1.PhaseCompleted || stored.Status.Outcome != validationv1alpha1.OutcomeCancelled {
					t.Fatalf("cancel mid-intent terminal state %+v", stored.Status)
				}
				receipt, found := receiptByOperationID(&stored.Status, reconcilerOpUID1)
				if !found || receipt.State != validationv1alpha1.ReceiptStateCleanupVerified {
					t.Fatalf("dangling intent evidence %+v", stored.Status.Receipts)
				}
				if !strings.HasPrefix(receipt.Result, "opout-sha256:") {
					t.Fatalf("adopted intent result %q is not the output handle", receipt.Result)
				}
			})

			t.Run("cancel mid-intent proven absent is unjournaled manual recovery", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-cancel-absent-intent", string(validationv1alpha1.PhaseExecuting))
				run := envStoredRun(t, h)
				run.Status.Receipts = []validationv1alpha1.OperationReceipt{{OperationID: reconcilerOpUID1, RunID: string(run.UID), State: validationv1alpha1.ReceiptStateIntentRecorded, Digest: envOperationDigest(t, h)}}
				if err := c.Status().Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				run.Spec.Cancel = true
				if err := c.Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				executionsBefore := h.handler.executions()
				for range 8 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
				}
				stored := envStoredRun(t, h)
				if stored.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
					t.Fatalf("proven absence under persisted intent phase %s, want manual recovery", stored.Status.Phase)
				}
				receipt, found := receiptByOperationID(&stored.Status, reconcilerOpUID1)
				if !found || receipt.State != validationv1alpha1.ReceiptStateIntentRecorded {
					t.Fatalf("unjournaled intent receipt moved: %+v", stored.Status.Receipts)
				}
				if receipt.Result != "operation-output-unjournaled" {
					t.Fatalf("unjournaled receipt result %q", receipt.Result)
				}
				if h.handler.executions() != executionsBefore || countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("unjournaled ambiguity mutated the cluster during cancellation")
				}
			})

			t.Run("approval wait expiry cancels with zero executor objects", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-approval-expiry", string(validationv1alpha1.PhaseAwaitingApproval))
				h.advance(6 * time.Minute)
				for range 6 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
				}
				run := envStoredRun(t, h)
				if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeCancelled {
					t.Fatalf("approval expiry terminal state %+v", run.Status)
				}
				if h.handler.executions() != 0 || countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("expired unapproved run produced executor objects")
				}
			})

			t.Run("late cancel does not change outcome fixed at cleanup verification", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-late-cancel", string(validationv1alpha1.PhaseCleaning))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				run := envStoredRun(t, h)
				if run.Status.Phase != validationv1alpha1.PhaseCleanupVerified {
					t.Fatalf("cleanup did not verify: %+v", run.Status)
				}
				condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
				if !ok || condition.Reason != cleanupCompleteReason(validationv1alpha1.OutcomeSucceeded) {
					t.Fatalf("fixed cleanup outcome evidence missing: %+v", run.Status.Conditions)
				}
				run.Spec.Cancel = true
				if err := c.Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				run = envStoredRun(t, h)
				if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeSucceeded {
					t.Fatalf("late cancel changed fixed outcome: %+v", run.Status)
				}
			})

			t.Run("late deadline does not change outcome fixed at cleanup verification", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-late-deadline", string(validationv1alpha1.PhaseCleaning))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				h.advance(time.Hour + time.Second)
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				run := envStoredRun(t, h)
				if run.Status.Phase != validationv1alpha1.PhaseCompleted || run.Status.Outcome != validationv1alpha1.OutcomeSucceeded {
					t.Fatalf("late deadline changed fixed outcome: %+v", run.Status)
				}
			})

			t.Run("57 planned operations are denied before executor effects", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarnessWithOperationCount(t, c, "run-receipt-reserve", string(validationv1alpha1.PhasePreparing), "", 57)
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				run := envStoredRun(t, h)
				condition, ok := getCondition(&run.Status, ConditionBudgetReserved)
				if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "ReceiptsExceedResidualReserve" {
					t.Fatalf("receipt reserve denial missing: %+v", run.Status.Conditions)
				}
				if h.handler.executions() != 0 || countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("receipt-reserve denial produced executor effects")
				}
			})

			t.Run("foreign residual overflow records representatives and total", func(t *testing.T) {
				cleanOperationOutputs(t, c)
				h := newEnvReconcileHarness(t, c, "run-residual-overflow", string(validationv1alpha1.PhaseCleanupVerified))
				for i := range 9 {
					operationID := fmt.Sprintf("eeeeeeee-eeee-4eee-8eee-%012x", i)
					job := foreignResidualJob(fmt.Sprintf("foreign-residual-%d", i), "unguard", string(h.run.UID), operationID)
					if err := c.Create(context.Background(), job); err != nil {
						t.Fatal(err)
					}
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				run := envStoredRun(t, h)
				foreignReceipts := 0
				for _, receipt := range run.Status.Receipts {
					if receipt.Result == foreignResidualResult {
						foreignReceipts++
					}
				}
				condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
				wantMessage := "Post-cleanup verification observed 9 run-labeled residual objects. 8 representative residual receipts are durable."
				if foreignReceipts != 8 || !ok || condition.Message != wantMessage || run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
					t.Fatalf("residual overflow receipts=%d condition=%+v phase=%s", foreignReceipts, condition, run.Status.Phase)
				}
			})

		})
	}
}

func TestEnvtestApprovalNonceRace(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			for _, namespace := range []string{"kimera-system", "unguard"} {
				obj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
				if err := c.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
					t.Fatal(err)
				}
			}
			kubeSystem := &corev1.Namespace{}
			if err := c.Get(ctx, client.ObjectKey{Name: "kube-system"}, kubeSystem); err != nil {
				t.Fatal(err)
			}
			unguard := &corev1.Namespace{}
			if err := c.Get(ctx, client.ObjectKey{Name: "unguard"}, unguard); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			keypair := approvaltest.GenerateKey(t)
			payload := approvalTestPayload(now.Add(time.Hour))
			payload["cluster_uid"] = string(kubeSystem.UID)
			payload["namespace_uids"] = []string{string(unguard.UID)}
			payload["target_uids"] = []string{}
			payload["nbf"] = now.Add(-time.Hour).Format(time.RFC3339)
			payload["iat"] = now.Add(-time.Minute).Format(time.RFC3339)
			receipt := approvaltest.Sign(t, keypair, payload)
			approvalObject := &validationv1alpha1.ValidationApproval{
				ObjectMeta: metav1.ObjectMeta{Name: "approval-race", Namespace: "kimera-system"},
				Spec:       validationv1alpha1.ValidationApprovalSpec{Receipt: receipt},
			}
			if err := c.Create(ctx, approvalObject); err != nil {
				t.Fatal(err)
			}
			bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: keypair, Issuer: approvalTestIssuer}}, nil)
			verifier, err := approval.NewVerifier(bundle, NewClusterNonceLookup(c), func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			facts := approval.RunFacts{
				ClusterUID: string(kubeSystem.UID), NamespaceUIDs: []string{string(unguard.UID)}, TargetUIDs: []string{},
				RecipeDigest: payload["recipe_digest"].(string), PlanDigest: payload["plan_digest"].(string), RecipeRisk: "read_only",
				Ceilings: approval.Ceilings{Operations: 4, Mutations: 8, WallClockSeconds: 3600, Concurrency: 2},
			}
			preflight := allowAllPreflight{}
			flowA := newApprovalFlow(c, c, verifier, preflight, "kimera-system", func() time.Time { return now })
			flowB := newApprovalFlow(c, c, verifier, preflight, "kimera-system", func() time.Time { return now })
			runA := testRun("run-a")
			runA.UID = types.UID(reconcilerOpUID1)
			runA.Spec.ApprovalRef = approvalObject.Name
			runB := testRun("run-b")
			runB.UID = types.UID(reconcilerOpUID2)
			runB.Spec.ApprovalRef = approvalObject.Name
			start := make(chan struct{})
			results := make(chan struct {
				outcome approvalOutcome
				err     error
			}, 2)
			go func() {
				<-start
				outcome, err := flowA.reconcileApproval(ctx, runA, facts)
				results <- struct {
					outcome approvalOutcome
					err     error
				}{outcome, err}
			}()
			go func() {
				<-start
				outcome, err := flowB.reconcileApproval(ctx, runB, facts)
				results <- struct {
					outcome approvalOutcome
					err     error
				}{outcome, err}
			}()
			close(start)
			first, second := <-results, <-results
			if first.err != nil || second.err != nil {
				t.Fatalf("nonce race errors %v / %v", first.err, second.err)
			}
			satisfied := 0
			denied := 0
			for _, result := range []struct {
				outcome approvalOutcome
				err     error
			}{first, second} {
				if result.outcome.Satisfied {
					satisfied++
				}
				if result.outcome.Denied {
					denied++
				}
			}
			if satisfied != 1 || denied != 1 {
				t.Fatalf("nonce race satisfied=%d denied=%d outcomes %+v %+v", satisfied, denied, first.outcome, second.outcome)
			}
			nonces := &validationv1alpha1.ApprovalNonceList{}
			if err := c.List(ctx, nonces); err != nil {
				t.Fatal(err)
			}
			if len(nonces.Items) != 1 {
				t.Fatalf("nonce count %d", len(nonces.Items))
			}
			consumer := nonces.Items[0].Spec.ConsumedBy
			if consumer != string(runA.UID) && consumer != string(runB.UID) {
				t.Fatalf("nonce consumed by unknown run %q", consumer)
			}
			storedApproval := &validationv1alpha1.ValidationApproval{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(approvalObject), storedApproval); err != nil {
				t.Fatal(err)
			}
			if storedApproval.Status.ConsumedBy != consumer {
				t.Fatalf("approval consumer %q, nonce consumer %q", storedApproval.Status.ConsumedBy, consumer)
			}
		})
	}
}

func TestEnvtestMaximalStatusEnvelope(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-max-status", string(validationv1alpha1.PhaseExecuting))
			run := envStoredRun(t, h)
			runID := string(run.UID)
			receipts := make([]validationv1alpha1.OperationReceipt, 64)
			for i := range receipts {
				receipts[i] = validationv1alpha1.OperationReceipt{
					OperationID: fmt.Sprintf("dddddddd-dddd-4ddd-8ddd-%012x", i),
					RunID:       runID,
					State:       validationv1alpha1.ReceiptStateCleanupVerified,
					TargetUID:   strings.Repeat("t", 255),
					Digest:      strings.Repeat("d", 128),
					Result:      strings.Repeat("r", 255),
					BundleRef:   strings.Repeat("b", 512),
				}
			}
			run.Status.Receipts = receipts
			conditionTypes := []string{ConditionApprovalVerified, ConditionBudgetReserved, ConditionTargetLocked, ConditionTargetsVerified, ConditionPermissionsVerified, ConditionExecutionComplete, ConditionEvidenceComplete, ConditionCleanupVerified}
			run.Status.Conditions = make([]apicommon.Condition, len(conditionTypes))
			for i, conditionType := range conditionTypes {
				run.Status.Conditions[i] = apicommon.Condition{
					Type: conditionType, Status: apicommon.ConditionTrue, ObservedGeneration: run.Generation,
					LastTransitionTime: apicommon.Timestamp("2026-12-24T01:02:03.123456+05:30"),
					Reason:             strings.Repeat("R", 128), Message: strings.Repeat("m", 2048),
				}
			}
			serialized, err := json.Marshal(run.Status)
			if err != nil {
				t.Fatal(err)
			}
			if len(serialized) >= 256*1024 {
				t.Fatalf("maximal fixture exceeds controller byte ceiling: %d", len(serialized))
			}
			if err := c.Status().Update(context.Background(), run); err != nil {
				t.Fatalf("apiserver rejected maximal valid status of %d bytes: %v", len(serialized), err)
			}
			stored := envStoredRun(t, h)
			if len(stored.Status.Receipts) != 64 || len(stored.Status.Conditions) != 8 {
				t.Fatalf("stored receipts=%d conditions=%d", len(stored.Status.Receipts), len(stored.Status.Conditions))
			}
			t.Logf("maximal valid serialized status bytes: %d", len(serialized))
		})
	}
}

func envNonceHash(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}

func timestampPtr(value apicommon.Timestamp) *apicommon.Timestamp {
	return &value
}

func TestEnvtestForeignApprovalNonceIsDeniedNotCorrected(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			for _, namespace := range []string{"kimera-system", "unguard"} {
				obj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
				if err := c.Create(ctx, obj); err != nil && !apierrors.IsAlreadyExists(err) {
					t.Fatal(err)
				}
			}
			kubeSystem := &corev1.Namespace{}
			if err := c.Get(ctx, client.ObjectKey{Name: "kube-system"}, kubeSystem); err != nil {
				t.Fatal(err)
			}
			unguard := &corev1.Namespace{}
			if err := c.Get(ctx, client.ObjectKey{Name: "unguard"}, unguard); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			keypair := approvaltest.GenerateKey(t)
			payload := approvalTestPayload(now.Add(time.Hour))
			payload["cluster_uid"] = string(kubeSystem.UID)
			payload["namespace_uids"] = []string{string(unguard.UID)}
			payload["target_uids"] = []string{}
			payload["nbf"] = now.Add(-time.Hour).Format(time.RFC3339)
			payload["iat"] = now.Add(-time.Minute).Format(time.RFC3339)
			receipt := approvaltest.Sign(t, keypair, payload)
			approvalObject := &validationv1alpha1.ValidationApproval{
				ObjectMeta: metav1.ObjectMeta{Name: "approval-foreign-nonce", Namespace: "kimera-system"},
				Spec:       validationv1alpha1.ValidationApprovalSpec{Receipt: receipt},
			}
			if err := c.Create(ctx, approvalObject); err != nil {
				t.Fatal(err)
			}
			foreign := &validationv1alpha1.ApprovalNonce{
				ObjectMeta: metav1.ObjectMeta{Name: approval.NonceObjectNameFromHash(envNonceHash(approvalTestNonce))},
				Spec: validationv1alpha1.ApprovalNonceSpec{
					State: validationv1alpha1.NonceStateConsumed, ReceiptDigest: strings.Repeat("0", 64), KeyID: approvaltest.KeyID(approvaltest.PublicKey(keypair)), Issuer: approvalTestIssuer, ExpiresAt: apicommon.Timestamp(payload["exp"].(string)),
					ConsumedBy: reconcilerOpUID1, ConsumedAt: timestampPtr(apicommon.Timestamp(now.Add(-time.Minute).Format(time.RFC3339))),
				},
			}
			if err := c.Create(ctx, foreign); err != nil {
				t.Fatal(err)
			}
			bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: keypair, Issuer: approvalTestIssuer}}, nil)
			verifier, err := approval.NewVerifier(bundle, NewClusterNonceLookup(c), func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			facts := approval.RunFacts{
				ClusterUID: string(kubeSystem.UID), NamespaceUIDs: []string{string(unguard.UID)}, TargetUIDs: []string{},
				RecipeDigest: payload["recipe_digest"].(string), PlanDigest: payload["plan_digest"].(string), RecipeRisk: "read_only",
				Ceilings: approval.Ceilings{Operations: 4, Mutations: 8, WallClockSeconds: 3600, Concurrency: 2},
			}
			flow := newApprovalFlow(c, c, verifier, allowAllPreflight{}, "kimera-system", func() time.Time { return now })
			run := testRun("run-foreign-nonce")
			run.UID = types.UID(reconcilerOpUID2)
			run.Spec.ApprovalRef = approvalObject.Name
			outcome, err := flow.reconcileApproval(ctx, run, facts)
			if err != nil {
				t.Fatal(err)
			}
			if !outcome.Denied || outcome.Satisfied {
				t.Fatalf("foreign nonce outcome %+v", outcome)
			}
			stored := &validationv1alpha1.ApprovalNonce{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(foreign), stored); err != nil {
				t.Fatal(err)
			}
			if stored.Spec.ReceiptDigest != foreign.Spec.ReceiptDigest || stored.Spec.ConsumedBy != foreign.Spec.ConsumedBy {
				t.Fatal("foreign nonce was corrected or overwritten")
			}
			nonces := &validationv1alpha1.ApprovalNonceList{}
			if err := c.List(ctx, nonces); err != nil {
				t.Fatal(err)
			}
			if len(nonces.Items) != 1 {
				t.Fatalf("foreign nonce path created %d nonce records", len(nonces.Items))
			}
		})
	}
}

func TestEnvtestOutcomeCELInvariant(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-outcome-cel", string(validationv1alpha1.PhaseExecuting))
			run := envStoredRun(t, h)
			run.Status.Outcome = validationv1alpha1.OutcomeFailed
			if err := c.Status().Update(context.Background(), run); err == nil {
				t.Fatal("apiserver accepted outcome outside Completed")
			}
			run = envStoredRun(t, h)
			run.Status.Phase = validationv1alpha1.PhaseCompleted
			run.Status.Outcome = validationv1alpha1.OutcomeFailed
			run.Status.FixedCompletionOutcome = validationv1alpha1.OutcomeFailed
			if err := c.Status().Update(context.Background(), run); err != nil {
				t.Fatalf("apiserver rejected outcome in Completed: %v", err)
			}
		})
	}
}

func TestEnvtestValidApprovalDrivesPreparingToExecution(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarnessWithApproval(t, c, "run-approved", string(validationv1alpha1.PhaseAwaitingApproval), "approval-valid")
			now := time.Now().UTC()
			payload := approvalTestPayload(now.Add(time.Hour))
			payload["cluster_uid"] = h.reconciler.config.ClusterUID
			payload["namespace_uids"] = []string{h.reconciler.config.ManagedNamespaces[0].UID}
			payload["target_uids"] = []string{}
			payload["recipe_digest"] = h.run.Spec.RecipeDigest
			payload["plan_digest"] = h.run.Spec.PlanDigest
			payload["nonce"] = "valid-approval-envtest-nonce"
			payload["nbf"] = now.Add(-time.Hour).Format(time.RFC3339)
			payload["iat"] = now.Add(-time.Minute).Format(time.RFC3339)
			receipt := approvaltest.Sign(t, h.keypair, payload)
			approvalObject := &validationv1alpha1.ValidationApproval{
				ObjectMeta: metav1.ObjectMeta{Name: "approval-valid", Namespace: "kimera-system"},
				Spec:       validationv1alpha1.ValidationApprovalSpec{Receipt: receipt},
			}
			if err := c.Create(context.Background(), approvalObject); err != nil {
				t.Fatal(err)
			}
			for range 4 {
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
			}
			run := envStoredRun(t, h)
			if run.Status.Phase != validationv1alpha1.PhaseObserving {
				t.Fatalf("approved run phase %s status %+v", run.Status.Phase, run.Status)
			}
			if h.handler.executions() != 1 || countOperationOutputs(t, c) != 1 {
				t.Fatalf("approved run effects executions=%d outputs=%d", h.handler.executions(), countOperationOutputs(t, c))
			}
			storedApproval := &validationv1alpha1.ValidationApproval{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(approvalObject), storedApproval); err != nil {
				t.Fatal(err)
			}
			if storedApproval.Status.ConsumedBy != string(h.run.UID) {
				t.Fatalf("approval consumedBy %q, run %q", storedApproval.Status.ConsumedBy, h.run.UID)
			}
		})
	}
}

func TestEnvtestRBACDeniedPreflight(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-rbac-denied", string(validationv1alpha1.PhasePreparing))
			role := &rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{Name: "kimera-restricted-envtest"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: []string{"get"}},
					{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"validationrecipes"}, Verbs: []string{"get"}},
					{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"validationruns"}, Verbs: []string{"get"}},
					{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"validationruns/status"}, Verbs: []string{"update", "patch"}},
				},
			}
			if err := c.Create(context.Background(), role); err != nil {
				t.Fatal(err)
			}
			binding := &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "kimera-restricted-envtest"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "restricted-controller"}},
			}
			if err := c.Create(context.Background(), binding); err != nil {
				t.Fatal(err)
			}
			user, err := env.AddUser(crenvtest.User{Name: "restricted-controller"}, env.Config)
			if err != nil {
				t.Fatal(err)
			}
			restrictedClient, err := client.NewWithWatch(user.Config(), client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			restricted := NewReconciler(ReconcilerDependencies{
				Reader: restrictedClient, Writer: restrictedClient, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
				Preflight: NewSSARPreflight(restrictedClient), Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
				NewOperationID: h.reconciler.newOperationID,
			})
			result, err := restricted.Reconcile(context.Background(), h.key)
			if err != nil {
				t.Fatalf("RBAC denial returned hot error: %v", err)
			}
			if result.RequeueAfter != permdeny.DefaultRequeueAfter {
				t.Fatalf("requeue %v, want bounded long requeue %v", result.RequeueAfter, permdeny.DefaultRequeueAfter)
			}
			run := envStoredRun(t, h)
			condition, ok := getCondition(&run.Status, ConditionPermissionsVerified)
			if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != permdeny.Reason {
				t.Fatalf("permission condition %+v", run.Status.Conditions)
			}
			if h.handler.executions() != 0 {
				t.Fatal("permission-denied run executed an operation")
			}
		})
	}
}

func TestEnvtestRestrictedIdentityGrantMatrix(t *testing.T) {
	leaseVerbs := []string{"create", "get", "list", "update", "delete"}
	type missingGrant struct {
		scope    string
		verb     string
		resource string
	}
	cases := []struct {
		name    string
		missing missingGrant
	}{
		{name: "validationrun-main-update", missing: missingGrant{scope: "validationrun", verb: "update", resource: "validationruns"}},
	}
	// The rows cover exactly the grant surface the typed machine exercises: leases are
	// create/get/list/delete only — the matrix documents that no lease path updates a Lease —
	// targetquarantines are get/list (no informer consumer exists, so no watch), and
	// emergencycontrols reconcile-read is get only (list/watch are requeue triggers, never a
	// correctness input, and a missing trigger must never produce blocked evidence).
	for _, scope := range []string{"unguard", "kimera-system"} {
		for _, verb := range []string{"create", "get", "list", "delete"} {
			cases = append(cases, struct {
				name    string
				missing missingGrant
			}{name: scope + "-lease-" + verb, missing: missingGrant{scope: scope, verb: verb, resource: "leases"}})
		}
	}
	for _, row := range []struct {
		resource string
		verb     string
	}{{"targetquarantines", "get"}, {"targetquarantines", "list"}, {"emergencycontrols", "get"}} {
		cases = append(cases, struct {
			name    string
			missing missingGrant
		}{name: row.resource + "-" + row.verb, missing: missingGrant{scope: "cluster", verb: row.verb, resource: row.resource}})
	}

	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					h := newEnvMutationHarness(t, c, "run-rbac-matrix-"+strings.ReplaceAll(tc.name, "_", "-"), string(validationv1alpha1.PhasePreparing), validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}}})
					userName := "restricted-matrix-controller-" + tc.name
					user, err := env.AddUser(crenvtest.User{Name: userName}, env.Config)
					if err != nil {
						t.Fatal(err)
					}
					restrictedClient, err := client.NewWithWatch(user.Config(), client.Options{Scheme: envtestScheme(t)})
					if err != nil {
						t.Fatal(err)
					}
					verbsFor := func(resource string, verbs []string) []string {
						out := []string{}
						for _, verb := range verbs {
							if tc.missing.scope == "cluster" && tc.missing.resource == resource && tc.missing.verb == verb {
								continue
							}
							out = append(out, verb)
						}
						return out
					}
					runVerbs := []string{"get", "update"}
					if tc.missing.scope == "validationrun" {
						runVerbs = []string{"get"}
					}
					role := &rbacv1.ClusterRole{
						ObjectMeta: metav1.ObjectMeta{Name: "rbac-matrix-" + version + "-" + tc.name},
						Rules: []rbacv1.PolicyRule{
							{APIGroups: []string{""}, Resources: []string{"namespaces"}, Verbs: []string{"get"}},
							{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"validationrecipes"}, Verbs: []string{"get"}},
							{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"validationruns"}, Verbs: append(runVerbs, "list")},
							{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"validationruns/status"}, Verbs: []string{"update", "patch"}},
							{APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"get", "list", "watch", "create", "delete"}},
							{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get", "list", "watch", "create", "delete"}},
							{APIGroups: []string{""}, Resources: []string{"pods/log"}, Verbs: []string{"get"}},
						},
					}
					for _, resource := range []string{"targetquarantines", "emergencycontrols"} {
						verbs := verbsFor(resource, []string{"get", "list", "watch"})
						if len(verbs) != 0 {
							role.Rules = append(role.Rules, rbacv1.PolicyRule{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{resource}, Verbs: verbs})
						}
					}
					if err := c.Create(context.Background(), role); err != nil {
						t.Fatal(err)
					}
					binding := &rbacv1.ClusterRoleBinding{
						ObjectMeta: metav1.ObjectMeta{Name: role.Name},
						RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
						Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: userName}},
					}
					if err := c.Create(context.Background(), binding); err != nil {
						t.Fatal(err)
					}
					for _, namespace := range []string{"unguard", "kimera-system"} {
						verbs := []string{}
						for _, verb := range leaseVerbs {
							if tc.missing.scope == namespace && tc.missing.verb == verb {
								continue
							}
							verbs = append(verbs, verb)
						}
						roleRules := []rbacv1.PolicyRule{{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: verbs}}
						if namespace == "kimera-system" {
							roleRules = append(roleRules, rbacv1.PolicyRule{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"operationoutputs"}, Verbs: []string{"create", "get"}})
						}
						leaseRole := &rbacv1.Role{
							ObjectMeta: metav1.ObjectMeta{Name: role.Name, Namespace: namespace},
							Rules:      roleRules,
						}
						if err := c.Create(context.Background(), leaseRole); err != nil {
							t.Fatal(err)
						}
						leaseBinding := &rbacv1.RoleBinding{
							ObjectMeta: metav1.ObjectMeta{Name: role.Name, Namespace: namespace},
							RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: leaseRole.Name},
							Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: userName}},
						}
						if err := c.Create(context.Background(), leaseBinding); err != nil {
							t.Fatal(err)
						}
					}

					restricted := NewReconciler(ReconcilerDependencies{
						Reader: restrictedClient, Writer: restrictedClient, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
						Preflight: NewSSARPreflight(restrictedClient), Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
						NewOperationID: h.reconciler.newOperationID,
					})
					result, err := restricted.Reconcile(context.Background(), h.key)
					if err != nil {
						t.Fatalf("missing grant returned hot error: %v", err)
					}
					if result.RequeueAfter != permdeny.DefaultRequeueAfter {
						t.Fatalf("requeue %v, want blocked requeue %v", result.RequeueAfter, permdeny.DefaultRequeueAfter)
					}
					run := envStoredRun(t, h)
					condition, ok := getCondition(&run.Status, ConditionPermissionsVerified)
					if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != permdeny.Reason {
						t.Fatalf("permission condition %+v", run.Status.Conditions)
					}
					if !strings.Contains(condition.Message, tc.missing.verb) || !strings.Contains(condition.Message, tc.missing.resource) {
						t.Fatalf("blocked message %q does not identify missing %s on %s", condition.Message, tc.missing.verb, tc.missing.resource)
					}
					if h.handler.executions() != 0 {
						t.Fatal("permission-denied run executed an operation")
					}
				})
			}
		})
	}
}

func TestEnvtestForeignNamespaceRunIsIgnoredBeforeApprovalReads(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-residence-source", string(validationv1alpha1.PhaseExecuting))
			foreignNamespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "foreign-operator"}}
			if err := c.Create(context.Background(), foreignNamespace); err != nil {
				t.Fatal(err)
			}
			foreignRun := &validationv1alpha1.ValidationRun{
				ObjectMeta: metav1.ObjectMeta{Name: "run-foreign-namespace", Namespace: foreignNamespace.Name},
				Spec:       h.run.Spec,
			}
			if err := c.Create(context.Background(), foreignRun); err != nil {
				t.Fatal(err)
			}
			approvalReads := 0
			wrapped := interceptor.NewClient(c, interceptor.Funcs{Get: func(ctx context.Context, underlying client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*validationv1alpha1.ValidationApproval); ok {
					approvalReads++
				}
				return underlying.Get(ctx, key, obj, opts...)
			}})
			reconciler := NewReconciler(ReconcilerDependencies{
				Reader: wrapped, Writer: c, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
				Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
				NewOperationID: h.reconciler.newOperationID,
			})
			result, err := reconciler.Reconcile(context.Background(), client.ObjectKeyFromObject(foreignRun))
			if err != nil {
				t.Fatal(err)
			}
			if result.Requeue || result.RequeueAfter != 0 {
				t.Fatalf("foreign-namespace run scheduled work: %+v", result)
			}
			if approvalReads != 0 {
				t.Fatalf("foreign-namespace run read %d approvals", approvalReads)
			}
			stored := &validationv1alpha1.ValidationRun{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(foreignRun), stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.Phase != "" || len(stored.Status.Receipts) != 0 {
				t.Fatalf("foreign-namespace run mutated: %+v", stored.Status)
			}
			nonces := &validationv1alpha1.ApprovalNonceList{}
			if err := c.List(context.Background(), nonces); err != nil {
				t.Fatal(err)
			}
			if len(nonces.Items) != 0 {
				t.Fatalf("foreign-namespace run created %d nonces", len(nonces.Items))
			}
		})
	}
}

func TestEnvtestStatusConflictConvergesWithoutDuplicateEffects(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-status-conflict", string(validationv1alpha1.PhaseExecuting))
			conflicts := 1
			updates := 0
			wrapped := interceptor.NewClient(c, interceptor.Funcs{SubResourcePatch: func(ctx context.Context, underlying client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				updates++
				if subResourceName == "status" && conflicts > 0 {
					conflicts--
					return apierrors.NewConflict(schema.GroupResource{Group: validationv1alpha1.Group, Resource: "validationruns"}, obj.GetName(), errors.New("injected conflict"))
				}
				return underlying.Status().Patch(ctx, obj, patch, opts...)
			}})
			reconciler := NewReconciler(ReconcilerDependencies{
				Reader: wrapped, Writer: wrapped, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
				Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
				NewOperationID: h.reconciler.newOperationID,
			})
			if _, err := reconciler.Reconcile(context.Background(), h.key); err != nil {
				t.Fatal(err)
			}
			if updates < 2 {
				t.Fatalf("injected conflict was not retried: %d updates", updates)
			}
			run := envStoredRun(t, h)
			if len(run.Status.Receipts) != 1 || h.handler.executions() != 1 || countOperationOutputs(t, c) != 1 {
				t.Fatalf("conflict produced duplicate or missing effects receipts=%d executions=%d outputs=%d", len(run.Status.Receipts), h.handler.executions(), countOperationOutputs(t, c))
			}
		})
	}
}
