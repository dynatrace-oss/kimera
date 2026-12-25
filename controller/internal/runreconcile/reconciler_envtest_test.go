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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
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
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

const envOperationType = "env_job_operation"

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

type envJobExecutor struct {
	machine      *runexec.JobMachine
	reader       client.Reader
	executeCalls int
	mu           sync.Mutex
	complete     bool
}

func (e *envJobExecutor) Prepare(ctx context.Context, input runexec.OperationInput) (runexec.PreparedOperation, error) {
	if len(input.Namespaces) == 0 {
		return runexec.PreparedOperation{}, runexec.Definite("operation-input-invalid", fmt.Errorf("operation input lacks target namespace identity"))
	}
	spec := runexec.JobSpec{
		Namespace:               input.Namespaces[0].Name,
		RunUID:                  input.RunUID,
		OperationID:             input.OperationID,
		ServiceAccountClass:     "measurement",
		Image:                   "example.com/probe@sha256:" + strings.Repeat("a", 64),
		Command:                 []string{"/probe"},
		ActiveDeadlineSeconds:   300,
		TTLSecondsAfterFinished: 60,
		Resources:               testRunnerResources(),
	}
	job, err := e.machine.BuildJob(spec)
	if err != nil {
		return runexec.PreparedOperation{}, runexec.Definite("operation-shape-invalid", err)
	}
	canonical, err := e.machine.PrepareJob(ctx, job)
	if err != nil {
		return runexec.PreparedOperation{}, err
	}
	return runexec.PreparedOperation{Input: input, Object: canonical}, nil
}

func testRunnerResources() corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("16Mi")},
		Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
	}
}

func (e *envJobExecutor) revalidate(input runexec.OperationInput) error {
	for _, pinned := range input.Namespaces {
		namespace := &corev1.Namespace{}
		if err := e.reader.Get(context.Background(), client.ObjectKey{Name: pinned.Name}, namespace); err != nil {
			return err
		}
		if string(namespace.UID) != pinned.UID {
			return runexec.Definite("target-drift", fmt.Errorf("pinned namespace UID changed"))
		}
	}
	return nil
}

func (e *envJobExecutor) Observe(ctx context.Context, operation runexec.PreparedOperation, _ runexec.ReceiptFacts) (runexec.Observation, error) {
	observation, err := e.machine.ObserveJob(ctx, operation.Object.(*batchv1.Job))
	if err != nil {
		return runexec.Observation{}, err
	}
	return runexec.Observation{Disposition: observation.Disposition, TargetUID: observation.UID, Complete: e.complete && observation.Disposition == runexec.ObservationOwned, Result: "job-observed", ForeignObject: observation.ForeignObject}, nil
}

func (e *envJobExecutor) Execute(ctx context.Context, operation runexec.PreparedOperation) (runexec.ExecutionResult, error) {
	if err := e.revalidate(operation.Input); err != nil {
		return runexec.ExecutionResult{}, err
	}
	e.mu.Lock()
	e.executeCalls++
	e.mu.Unlock()
	result, err := e.machine.CreateJob(ctx, operation.Object.(*batchv1.Job))
	if err != nil {
		return runexec.ExecutionResult{}, err
	}
	return runexec.ExecutionResult{TargetUID: string(result.Created.UID), Result: "job-created"}, nil
}

func (e *envJobExecutor) Cleanup(ctx context.Context, operation runexec.PreparedOperation, receipt runexec.ReceiptFacts) (runexec.CleanupResult, error) {
	result, err := e.machine.DeleteJob(ctx, operation.Object.(*batchv1.Job), receipt.TargetUID)
	if err != nil || result.Absent {
		return result, err
	}
	observation, observeErr := e.machine.ObserveJob(ctx, operation.Object.(*batchv1.Job))
	if observeErr != nil {
		return runexec.CleanupResult{}, observeErr
	}
	if observation.Disposition == runexec.ObservationAbsent {
		return runexec.CleanupResult{Absent: true}, nil
	}
	return runexec.CleanupResult{}, nil
}

func (e *envJobExecutor) executions() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.executeCalls
}

type envReconcileHarness struct {
	client     client.WithWatch
	keypair    ed25519.PrivateKey
	reconciler *Reconciler
	executor   *envJobExecutor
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
	return newEnvHarnessConfigured(t, c, name, phase, "", 1, target, "mutation")
}

func newEnvHarnessConfigured(t *testing.T, c client.WithWatch, name, phase, approvalRef string, operationCount int, target validationv1alpha1.RunTarget, risk string) *envReconcileHarness {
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
	operations := make([]validationv1alpha1.RecipeOperation, operationCount)
	for i := range operations {
		operations[i].Type = envOperationType
		operations[i].Parameters = []apicommon.Parameter{}
		if i != 0 {
			operations[i].Parameters = []apicommon.Parameter{{Name: "index", Value: strconv.Itoa(i)}}
		}
	}
	budgetOperations := int32(4)
	if int32(operationCount) > budgetOperations {
		budgetOperations = int32(operationCount)
	}
	targetNamespaces := make([]string, 0, len(target.Namespaces))
	for _, namespace := range target.Namespaces {
		targetNamespaces = append(targetNamespaces, namespace.Name)
	}
	recipe := &validationv1alpha1.ValidationRecipe{
		ObjectMeta: metav1.ObjectMeta{Name: "recipe-" + name},
		Spec: validationv1alpha1.ValidationRecipeSpec{
			Version:              "validation-recipe/v2",
			Preconditions:        []string{"namespace_exists"},
			TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: targetNamespaces},
			Risk:                 risk,
			ExpectedSignals:      []string{"namespace_assessed"},
			EvidenceRequirements: []string{"observation_reference"},
			Cleanup:              "delete",
			RequiredCapabilities: []string{},
			Operations:           operations,
			Budgets:              &validationv1alpha1.RecipeBudgets{Operations: budgetOperations, Mutations: 4, WallClockSeconds: 3600, Concurrency: 1},
		},
	}
	digest, err := RecipeDocumentDigest(recipe.Spec)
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
	machine := runexec.NewJobMachine(c, c, cfg.RunnerServiceAccounts)
	executor := &envJobExecutor{machine: machine, reader: c, complete: true}
	registry, err := runexec.NewRegistry(map[string]runexec.Executor{envOperationType: executor})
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
		Reader: c, Writer: c, Config: cfg, Registry: registry, Preflight: NewSSARPreflight(c), Verifier: verifier,
		Clock: clock,
		NewOperationID: sequenceUUIDs(
			"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
			"cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		),
	})
	h := &envReconcileHarness{client: c, keypair: keypair, reconciler: reconciler, executor: executor, run: run, recipe: recipe, key: client.ObjectKeyFromObject(run), now: now, clockMu: clockMu}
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

func envOperationDigest(h *envReconcileHarness) string {
	return operationContentDigest(envOperationType, nil, h.run.Spec.Target)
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

func TestEnvtestReconcilerExecutionAdoption(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("duplicate reconcile creates one job", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-dup", string(validationv1alpha1.PhaseExecuting))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if h.executor.executions() != 1 || countRunJobs(t, c, string(h.run.UID)) != 1 {
					t.Fatalf("duplicate reconcile effects executions=%d jobs=%d", h.executor.executions(), countRunJobs(t, c, string(h.run.UID)))
				}
				run := envStoredRun(t, h)
				if len(run.Status.Receipts) != 1 {
					t.Fatalf("receipt count %d", len(run.Status.Receipts))
				}
			})

			t.Run("crash after intent retries absent create once", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-intent", string(validationv1alpha1.PhaseExecuting))
				run := envStoredRun(t, h)
				run.Status.Receipts = []validationv1alpha1.OperationReceipt{{OperationID: reconcilerOpUID1, RunID: string(run.UID), State: validationv1alpha1.ReceiptStateIntentRecorded, Digest: envOperationDigest(h)}}
				if err := c.Status().Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if h.executor.executions() != 1 || countRunJobs(t, c, string(h.run.UID)) != 1 {
					t.Fatalf("intent retry effects executions=%d jobs=%d", h.executor.executions(), countRunJobs(t, c, string(h.run.UID)))
				}
			})

			t.Run("crash after create adopts matching object", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-adopt", string(validationv1alpha1.PhaseExecuting))
				run := envStoredRun(t, h)
				input := runexec.OperationInput{RunUID: string(run.UID), OperationID: reconcilerOpUID1, Type: envOperationType, Namespaces: []runexec.NamespacePrecondition{{Name: "unguard"}}}
				operation, err := h.executor.Prepare(context.Background(), input)
				if err != nil {
					t.Fatal(err)
				}
				created, err := h.executor.machine.CreateJob(context.Background(), operation.Object.(*batchv1.Job))
				if err != nil {
					t.Fatal(err)
				}
				run.Status.Receipts = []validationv1alpha1.OperationReceipt{{OperationID: reconcilerOpUID1, RunID: string(run.UID), State: validationv1alpha1.ReceiptStateIntentRecorded, Digest: envOperationDigest(h)}}
				if err := c.Status().Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if h.executor.executions() != 0 {
					t.Fatal("matching object was re-created")
				}
				stored := envStoredRun(t, h)
				receipt, found := receiptByOperationID(&stored.Status, reconcilerOpUID1)
				if !found || receipt.State != validationv1alpha1.ReceiptStateApplied || receipt.TargetUID != string(created.Created.UID) {
					t.Fatalf("adoption receipt %+v", receipt)
				}
				if countRunJobs(t, c, string(h.run.UID)) != 1 {
					t.Fatal("adoption duplicated the job")
				}
			})

			t.Run("persisted create ambiguity adopts by operation id", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-timeout-persist", string(validationv1alpha1.PhaseExecuting))
				persisted := false
				wrapped := interceptor.NewClient(c, interceptor.Funcs{Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					options := &client.CreateOptions{}
					for _, opt := range opts {
						opt.ApplyToCreate(options)
					}
					if len(options.DryRun) == 0 && !persisted {
						err := underlying.Create(ctx, obj, opts...)
						if err == nil {
							persisted = true
							return errors.New("injected create timeout after persist")
						}
						return err
					}
					return underlying.Create(ctx, obj, opts...)
				}})
				h.executor.machine = runexec.NewJobMachine(c, wrapped, h.reconciler.config.RunnerServiceAccounts)
				if err := envReconcile(t, h); err == nil {
					t.Fatal("injected ambiguity did not surface")
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if countRunJobs(t, c, string(h.run.UID)) != 1 {
					t.Fatalf("persisted ambiguity jobs=%d", countRunJobs(t, c, string(h.run.UID)))
				}
				if h.executor.executions() != 1 {
					t.Fatalf("persisted ambiguity re-executed %d times", h.executor.executions())
				}
			})

			t.Run("unpersisted create ambiguity retries safely", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-timeout-absent", string(validationv1alpha1.PhaseExecuting))
				failed := false
				wrapped := interceptor.NewClient(c, interceptor.Funcs{Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					options := &client.CreateOptions{}
					for _, opt := range opts {
						opt.ApplyToCreate(options)
					}
					if len(options.DryRun) == 0 && !failed {
						failed = true
						return errors.New("injected create timeout without persist")
					}
					return underlying.Create(ctx, obj, opts...)
				}})
				h.executor.machine = runexec.NewJobMachine(c, wrapped, h.reconciler.config.RunnerServiceAccounts)
				if err := envReconcile(t, h); err == nil {
					t.Fatal("injected ambiguity did not surface")
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if countRunJobs(t, c, string(h.run.UID)) != 1 || h.executor.executions() != 2 {
					t.Fatalf("unpersisted ambiguity executions=%d jobs=%d", h.executor.executions(), countRunJobs(t, c, string(h.run.UID)))
				}
			})
		})
	}
}

// TestEnvtestAppliedReplacementUIDIsNotOwned deletes the applied object and recreates a
// bit-for-bit compliant replacement through the real seam: the apiserver assigns a fresh UID,
// so the replacement must never be observed as the original object at either pinned minor.
func TestEnvtestAppliedReplacementUIDIsNotOwned(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-replacement-uid", string(validationv1alpha1.PhaseExecuting))
			if err := envReconcile(t, h); err != nil {
				t.Fatal(err)
			}
			run := envStoredRun(t, h)
			if len(run.Status.Receipts) != 1 || run.Status.Receipts[0].State != validationv1alpha1.ReceiptStateApplied {
				t.Fatalf("execution did not produce one applied receipt: %+v", run.Status.Receipts)
			}
			receipt := run.Status.Receipts[0]
			jobs := &batchv1.JobList{}
			if err := c.List(context.Background(), jobs, client.InNamespace("unguard"), client.MatchingLabels{runexec.LabelRunID: string(run.UID)}); err != nil {
				t.Fatal(err)
			}
			if len(jobs.Items) != 1 {
				t.Fatalf("created jobs %d, want one", len(jobs.Items))
			}
			original := jobs.Items[0]
			if string(original.UID) != receipt.TargetUID {
				t.Fatalf("test setup receipt UID %q does not match created job UID %q", receipt.TargetUID, original.UID)
			}
			// Background propagation removes the object immediately; the default policy leaves
			// an orphan finalizer no envtest garbage collector ever resolves.
			if err := c.Delete(context.Background(), &original, client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
				t.Fatal(err)
			}
			deleted := false
			for range 100 {
				current := &batchv1.Job{}
				err := c.Get(context.Background(), client.ObjectKeyFromObject(&original), current)
				if apierrors.IsNotFound(err) {
					deleted = true
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			if !deleted {
				t.Fatal("original job was not deleted within the probe deadline")
			}
			input := runexec.OperationInput{RunUID: string(run.UID), OperationID: receipt.OperationID, Type: envOperationType, Namespaces: []runexec.NamespacePrecondition{{Name: "unguard", UID: h.reconciler.config.ManagedNamespaces[0].UID}}}
			operation, err := h.executor.Prepare(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			replacement, err := h.executor.machine.CreateJob(context.Background(), operation.Object.(*batchv1.Job))
			if err != nil {
				t.Fatal(err)
			}
			if string(replacement.Created.UID) == receipt.TargetUID {
				t.Fatalf("replacement retained the original UID %s: the probe did not construct a replacement", receipt.TargetUID)
			}
			for range 6 {
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
			}
			run = envStoredRun(t, h)
			if run.Status.Phase == validationv1alpha1.PhaseObserving {
				t.Fatal("same-shape replacement with a different UID advanced the run to Observing")
			}
			if run.Status.Outcome == validationv1alpha1.OutcomeSucceeded {
				t.Fatal("replacement object completed the run as Succeeded")
			}
			receiptAfter, found := receiptByOperationID(&run.Status, receipt.OperationID)
			if !found || receiptAfter.State != validationv1alpha1.ReceiptStateFailed {
				t.Fatalf("replacement was not recorded as foreign terminal evidence: %+v", run.Status.Receipts)
			}
		})
	}
}

func TestEnvtestCleanupAppliedReplacementPersistsForeignEvidence(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-cleanup-replacement", string(validationv1alpha1.PhaseExecuting))
			if err := envReconcile(t, h); err != nil {
				t.Fatal(err)
			}
			run := envStoredRun(t, h)
			if len(run.Status.Receipts) != 1 || run.Status.Receipts[0].State != validationv1alpha1.ReceiptStateApplied {
				t.Fatalf("execution did not produce one applied receipt: %+v", run.Status.Receipts)
			}
			receipt := run.Status.Receipts[0]
			jobs := &batchv1.JobList{}
			if err := c.List(context.Background(), jobs, client.InNamespace("unguard"), client.MatchingLabels{runexec.LabelRunID: string(run.UID)}); err != nil {
				t.Fatal(err)
			}
			if len(jobs.Items) != 1 {
				t.Fatalf("created jobs %d, want one", len(jobs.Items))
			}
			original := jobs.Items[0]
			if err := c.Delete(context.Background(), &original, client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
				t.Fatal(err)
			}
			deleted := false
			for range 100 {
				current := &batchv1.Job{}
				err := c.Get(context.Background(), client.ObjectKeyFromObject(&original), current)
				if apierrors.IsNotFound(err) {
					deleted = true
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			if !deleted {
				t.Fatal("original job was not deleted within the probe deadline")
			}
			input := runexec.OperationInput{RunUID: string(run.UID), OperationID: receipt.OperationID, Type: envOperationType, Namespaces: []runexec.NamespacePrecondition{{Name: "unguard", UID: h.reconciler.config.ManagedNamespaces[0].UID}}}
			operation, err := h.executor.Prepare(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			replacement, err := h.executor.machine.CreateJob(context.Background(), operation.Object.(*batchv1.Job))
			if err != nil {
				t.Fatal(err)
			}
			if string(replacement.Created.UID) == receipt.TargetUID {
				t.Fatal("replacement retained the original UID: the probe did not construct a replacement")
			}
			// Cancel drives the run into cleanup, where the replacement is foreign evidence.
			current := &validationv1alpha1.ValidationRun{}
			if err := c.Get(context.Background(), h.key, current); err != nil {
				t.Fatal(err)
			}
			current.Spec.Cancel = true
			if err := c.Update(context.Background(), current); err != nil {
				t.Fatal(err)
			}
			for range 8 {
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if run := envStoredRun(t, h); run.Status.Phase == validationv1alpha1.PhaseManualRecoveryRequired {
					break
				}
			}
			run = envStoredRun(t, h)
			if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
				t.Fatalf("cleanup foreign replacement phase %s, want manual recovery", run.Status.Phase)
			}
			receiptAfter, found := receiptByOperationID(&run.Status, receipt.OperationID)
			if !found || receiptAfter.State != validationv1alpha1.ReceiptStateFailed {
				t.Fatalf("original receipt not marked failed: %+v", run.Status.Receipts)
			}
			// The upsert discipline never rewrites a recorded result: the execution-time handle
			// is immutable fact, and the foreign-object outcome evidence lives in the residual
			// receipt and the blocking condition.
			if receiptAfter.Result != receipt.Result {
				t.Fatalf("original receipt result rewritten: have %q want %q", receiptAfter.Result, receipt.Result)
			}
			if receiptAfter.TargetUID != receipt.TargetUID {
				t.Fatalf("original receipt target UID rewritten: have %q want %q", receiptAfter.TargetUID, receipt.TargetUID)
			}
			residual := false
			for _, candidate := range run.Status.Receipts {
				if candidate.Digest == "" && candidate.TargetUID == string(replacement.Created.UID) && candidate.State == validationv1alpha1.ReceiptStateFailed {
					residual = true
				}
			}
			if !residual {
				t.Fatalf("replacement UID %s missing from durable residual evidence at manual recovery: %+v", replacement.Created.UID, run.Status.Receipts)
			}
			condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
			if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "CleanupForeignObjectResidual" {
				t.Fatalf("foreign residual blocking condition missing: %+v", run.Status.Conditions)
			}
			// The foreign object is evidence and is never deleted by cleanup.
			foreignJob := &batchv1.Job{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(replacement.Created), foreignJob); err != nil {
				t.Fatalf("foreign replacement object was deleted: %v", err)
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
				Reader: c, Writer: c, Config: cfg, Registry: registry, Preflight: NewSSARPreflight(c), Verifier: verifier,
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
			plans, err := operationPlans(run, h.recipe)
			if err != nil {
				t.Fatal(err)
			}
			run.Status.Phase = validationv1alpha1.PhaseCleaning
			run.Status.ObservedGeneration = run.Generation
			run.Status.Receipts = []validationv1alpha1.OperationReceipt{{
				OperationID: reconcilerOpUID1,
				RunID:       string(run.UID),
				State:       validationv1alpha1.ReceiptStateIntentRecorded,
				Digest:      plans[0].Digest,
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
			if receipt.Result != "target-namespace-absent" {
				t.Fatalf("absence proof evidence not recorded: %+v", receipt)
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

			t.Run("successful run cleans job before completion", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-success", string(validationv1alpha1.PhaseExecuting))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if countRunJobs(t, c, string(h.run.UID)) != 1 {
					t.Fatal("execution did not create the job")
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
					t.Fatal("run-owned job remains after verified cleanup")
				}
				if len(run.Status.Receipts) != 1 || run.Status.Receipts[0].State != validationv1alpha1.ReceiptStateCleanupVerified {
					t.Fatalf("cleanup evidence missing: %+v", run.Status.Receipts)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if h.executor.executions() != 1 || countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("terminal replay created new effects")
				}
			})

			t.Run("cancel in executing cleans job and completes cancelled", func(t *testing.T) {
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
					t.Fatal("cancelled run left a job")
				}
			})

			t.Run("cancel mid-intent with owned object adopts then cleans", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-cancel-owned-intent", string(validationv1alpha1.PhaseExecuting))
				run := envStoredRun(t, h)
				input := runexec.OperationInput{RunUID: string(run.UID), OperationID: reconcilerOpUID1, Type: envOperationType, Namespaces: []runexec.NamespacePrecondition{{Name: "unguard"}}}
				operation, err := h.executor.Prepare(context.Background(), input)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := h.executor.machine.CreateJob(context.Background(), operation.Object.(*batchv1.Job)); err != nil {
					t.Fatal(err)
				}
				run.Status.Receipts = []validationv1alpha1.OperationReceipt{{OperationID: reconcilerOpUID1, RunID: string(run.UID), State: validationv1alpha1.ReceiptStateIntentRecorded, Digest: envOperationDigest(h)}}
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
				if countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("adopted dangling-intent job remains after cleanup")
				}
				receipt, found := receiptByOperationID(&stored.Status, reconcilerOpUID1)
				if !found || receipt.State != validationv1alpha1.ReceiptStateCleanupVerified {
					t.Fatalf("dangling intent evidence %+v", stored.Status.Receipts)
				}
			})

			t.Run("cancel mid-intent proven absent completes without mutation", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-cancel-absent-intent", string(validationv1alpha1.PhaseExecuting))
				run := envStoredRun(t, h)
				run.Status.Receipts = []validationv1alpha1.OperationReceipt{{OperationID: reconcilerOpUID1, RunID: string(run.UID), State: validationv1alpha1.ReceiptStateIntentRecorded, Digest: envOperationDigest(h)}}
				if err := c.Status().Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				run.Spec.Cancel = true
				if err := c.Update(context.Background(), run); err != nil {
					t.Fatal(err)
				}
				executionsBefore := h.executor.executions()
				for range 8 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
				}
				stored := envStoredRun(t, h)
				if stored.Status.Phase != validationv1alpha1.PhaseCompleted || stored.Status.Outcome != validationv1alpha1.OutcomeCancelled {
					t.Fatalf("cancel mid-intent absent terminal state %+v", stored.Status)
				}
				receipt, found := receiptByOperationID(&stored.Status, reconcilerOpUID1)
				if !found || receipt.State != validationv1alpha1.ReceiptStateCleanupVerified {
					t.Fatalf("proven-absent intent evidence %+v", stored.Status.Receipts)
				}
				if h.executor.executions() != executionsBefore || countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("never-created operation mutated the cluster during cancellation")
				}
			})

			t.Run("approval wait expiry cancels with zero executor objects", func(t *testing.T) {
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
				if h.executor.executions() != 0 || countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("expired unapproved run produced executor objects")
				}
			})

			t.Run("late cancel does not change outcome fixed at cleanup verification", func(t *testing.T) {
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
				h := newEnvReconcileHarnessWithOperationCount(t, c, "run-receipt-reserve", string(validationv1alpha1.PhasePreparing), "", 57)
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				run := envStoredRun(t, h)
				condition, ok := getCondition(&run.Status, ConditionBudgetReserved)
				if !ok || condition.Status != apicommon.ConditionFalse || condition.Reason != "ReceiptsExceedResidualReserve" {
					t.Fatalf("receipt reserve denial missing: %+v", run.Status.Conditions)
				}
				if h.executor.executions() != 0 || countRunJobs(t, c, string(h.run.UID)) != 0 {
					t.Fatal("receipt-reserve denial produced executor effects")
				}
			})

			t.Run("foreign residual overflow records representatives and total", func(t *testing.T) {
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
			if h.executor.executions() != 1 || countRunJobs(t, c, string(h.run.UID)) != 1 {
				t.Fatalf("approved run effects executions=%d jobs=%d", h.executor.executions(), countRunJobs(t, c, string(h.run.UID)))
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
					{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"validationruns/status"}, Verbs: []string{"update"}},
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
				Reader: restrictedClient, Writer: restrictedClient, Config: h.reconciler.config, Registry: h.reconciler.registry,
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
			if h.executor.executions() != 0 {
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
	for _, scope := range []string{"unguard", "kimera-system"} {
		for _, verb := range leaseVerbs {
			cases = append(cases, struct {
				name    string
				missing missingGrant
			}{name: scope + "-lease-" + verb, missing: missingGrant{scope: scope, verb: verb, resource: "leases"}})
		}
	}
	for _, resource := range []string{"targetquarantines", "emergencycontrols"} {
		for _, verb := range []string{"get", "list", "watch"} {
			cases = append(cases, struct {
				name    string
				missing missingGrant
			}{name: resource + "-" + verb, missing: missingGrant{scope: "cluster", verb: verb, resource: resource}})
		}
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
							{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"validationruns/status"}, Verbs: []string{"update"}},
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
						leaseRole := &rbacv1.Role{
							ObjectMeta: metav1.ObjectMeta{Name: role.Name, Namespace: namespace},
							Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: verbs}},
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
						Reader: restrictedClient, Writer: restrictedClient, Config: h.reconciler.config, Registry: h.reconciler.registry,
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
					if h.executor.executions() != 0 {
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
				Reader: wrapped, Writer: c, Config: h.reconciler.config, Registry: h.reconciler.registry,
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
			wrapped := interceptor.NewClient(c, interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, underlying client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				updates++
				if subResourceName == "status" && conflicts > 0 {
					conflicts--
					return apierrors.NewConflict(schema.GroupResource{Group: validationv1alpha1.Group, Resource: "validationruns"}, obj.GetName(), errors.New("injected conflict"))
				}
				return underlying.Status().Update(ctx, obj, opts...)
			}})
			reconciler := NewReconciler(ReconcilerDependencies{
				Reader: wrapped, Writer: wrapped, Config: h.reconciler.config, Registry: h.reconciler.registry,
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
			if len(run.Status.Receipts) != 1 || h.executor.executions() != 1 || countRunJobs(t, c, string(h.run.UID)) != 1 {
				t.Fatalf("conflict produced duplicate or missing effects receipts=%d executions=%d jobs=%d", len(run.Status.Receipts), h.executor.executions(), countRunJobs(t, c, string(h.run.UID)))
			}
		})
	}
}
