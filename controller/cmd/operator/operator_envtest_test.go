//go:build envtest

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlconfig "sigs.k8s.io/controller-runtime/pkg/config"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval/approvaltest"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func operatorEnvScheme(t *testing.T) *runtime.Scheme {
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

func TestEnvtestOperatorManagerClosedProductionRegistry(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.New(env.Config, client.Options{Scheme: operatorEnvScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			for _, namespace := range []string{"kimera-system", "unguard"} {
				obj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
				if err := c.Create(ctx, obj); err != nil {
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
			recipe := &validationv1alpha1.ValidationRecipe{
				ObjectMeta: metav1.ObjectMeta{Name: "operator-smoke-recipe"},
				Spec: validationv1alpha1.ValidationRecipeSpec{
					Version:              "validation-recipe/v2",
					Preconditions:        []string{"namespace_exists"},
					TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard"}},
					Risk:                 "read_only",
					ExpectedSignals:      []string{"namespace_assessed"},
					EvidenceRequirements: []string{"observation_reference"},
					Cleanup:              "none",
					RequiredCapabilities: []string{},
					Operations:           []validationv1alpha1.RecipeOperation{{Type: "production_smoke", Parameters: []apicommon.Parameter{}}},
					Budgets:              &validationv1alpha1.RecipeBudgets{Operations: 1, Mutations: 1, WallClockSeconds: 900, Concurrency: 1},
				},
			}
			digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Create(ctx, recipe); err != nil {
				t.Fatal(err)
			}
			run := &validationv1alpha1.ValidationRun{
				ObjectMeta: metav1.ObjectMeta{Name: "operator-smoke-run", Namespace: "kimera-system"},
				Spec: validationv1alpha1.ValidationRunSpec{
					RecipeRef: recipe.Name, RecipeDigest: digest, PlanDigest: strings.Repeat("b", 64),
					Target:   validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}}},
					Deadline: apicommon.Timestamp(time.Now().UTC().Add(time.Hour).Format(time.RFC3339)),
				},
			}
			if err := c.Create(ctx, run); err != nil {
				t.Fatal(err)
			}
			run.Status.Phase = validationv1alpha1.PhasePreparing
			run.Status.ObservedGeneration = run.Generation
			if err := c.Status().Update(ctx, run); err != nil {
				t.Fatal(err)
			}
			keypair := approvaltest.GenerateKey(t)
			bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: keypair, Issuer: "issuer-alpha"}}, nil)
			bundlePath := filepath.Join(t.TempDir(), "trust-bundle.json")
			if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := operatorconfig.Config{
				OperatorNamespace: "kimera-system", ClusterUID: string(kubeSystem.UID),
				ManagedNamespaces:    []operatorconfig.NamespaceIdentity{{Name: "unguard", UID: string(unguard.UID)}},
				Ceilings:             operatorconfig.Ceilings{Operations: 4, Mutations: 4, WallClockSeconds: 3600, Concurrency: 1},
				ApprovalAwaitTimeout: time.Minute, CleanupRetryWindow: 300 * time.Millisecond, ObservationWindow: 50 * time.Millisecond,
				TrustBundlePath: bundlePath,
				RunnerServiceAccounts: map[string]string{
					"api-observer": "kimera-runner-api-observer", "boundary-probe": "kimera-runner-boundary-probe",
					"connectivity-probe": "kimera-runner-connectivity-probe", "measurement": "kimera-runner-measurement",
				},
			}
			scheme, err := buildScheme()
			if err != nil {
				t.Fatal(err)
			}
			skipNameValidation := true
			// The envtest manager reuses the production options — including the namespace-restricted
			// cache — adding only test-only controller-name validation behavior, because
			// controller-runtime keeps controller names process-global after a stopped test manager.
			options := managerOptions(scheme, cfg.OperatorNamespace)
			options.Controller = ctrlconfig.Controller{SkipNameValidation: &skipNameValidation}
			mgr, err := ctrl.NewManager(env.Config, options)
			if err != nil {
				t.Fatal(err)
			}
			if err := configureOperator(mgr, env.Config, cfg); err != nil {
				t.Fatal(err)
			}
			managerCtx, cancel := context.WithCancel(ctx)
			managerErr := make(chan error, 1)
			go func() {
				managerErr <- mgr.Start(managerCtx)
			}()
			defer func() {
				cancel()
				select {
				case err := <-managerErr:
					if err != nil {
						t.Errorf("operator manager exited with error: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Error("operator manager did not stop")
				}
			}()
			key := client.ObjectKeyFromObject(run)
			deadline := time.Now().Add(10 * time.Second)
			for {
				stored := &validationv1alpha1.ValidationRun{}
				if err := c.Get(ctx, key, stored); err != nil {
					t.Fatal(err)
				}
				if stored.Status.Phase == validationv1alpha1.PhaseCompleted || stored.Status.Phase == validationv1alpha1.PhaseManualRecoveryRequired {
					// Closed-registry evidence: the unregistered operation never executes, the
					// terminal cause is validation-failure, and the run funnels to held manual
					// recovery because a recipe the registry cannot validate makes the owned-kind
					// set unknowable, so post-cleanup cleanliness is unprovable and must never
					// complete vacuously. Operator disposal is the deletion path.
					if stored.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
						dump, _ := json.MarshalIndent(stored.Status, "", "  ")
						t.Fatalf("closed-registry terminal phase %s", dump)
					}
					if stored.Status.TerminalCause != validationv1alpha1.TerminalCauseValidationFailure {
						t.Fatalf("closed-registry terminal cause %q, want validation-failure", stored.Status.TerminalCause)
					}
					if stored.Status.FixedCompletionOutcome != validationv1alpha1.OutcomeCleanupFailed {
						t.Fatalf("closed-registry fixed outcome %q, want CleanupFailed", stored.Status.FixedCompletionOutcome)
					}
					if stored.Status.CleanupFailure == nil || stored.Status.CleanupFailure.Reason != validationv1alpha1.CleanupFailurePostCleanupProofUnproven {
						t.Fatalf("closed-registry cleanup failure %+v, want post-cleanup-proof-unproven", stored.Status.CleanupFailure)
					}
					execution, ok := operatorCondition(&stored.Status, "ExecutionComplete")
					if !ok || execution.Reason != "OperationTypeUnregistered" {
						t.Fatalf("closed-registry execution condition %+v", stored.Status.Conditions)
					}
					if len(stored.Status.Receipts) != 0 {
						t.Fatalf("closed-registry denial recorded %d receipts", len(stored.Status.Receipts))
					}
					break
				}
				select {
				case err := <-managerErr:
					t.Fatalf("operator manager stopped before reconciliation: %v", err)
				default:
				}
				if time.Now().After(deadline) {
					t.Fatalf("operator did not complete closed-registry denial; status %+v", stored.Status)
				}
				time.Sleep(50 * time.Millisecond)
			}
			eventDeadline := time.Now().Add(2 * time.Second)
			var events *corev1.EventList
			for {
				events = &corev1.EventList{}
				if err := c.List(ctx, events, client.InNamespace("kimera-system")); err != nil {
					t.Fatal(err)
				}
				seen := false
				for _, event := range events.Items {
					if event.Reason == "ValidationRunPhase" {
						seen = true
						break
					}
				}
				if seen {
					break
				}
				if time.Now().After(eventDeadline) {
					t.Fatalf("operator emitted no legacy core phase event: %+v", events.Items)
				}
				time.Sleep(25 * time.Millisecond)
			}
			jobs := &batchv1.JobList{}
			if err := c.List(ctx, jobs, client.InNamespace("unguard")); err != nil {
				t.Fatal(err)
			}
			if len(jobs.Items) != 0 {
				t.Fatalf("closed production registry created %d jobs", len(jobs.Items))
			}
		})
	}
}

func operatorCondition(status *validationv1alpha1.ValidationRunStatus, condType string) (apicommon.Condition, bool) {
	for _, condition := range status.Conditions {
		if condition.Type == condType {
			return condition, true
		}
	}
	return apicommon.Condition{}, false
}

func TestEnvtestEmergencyControlWatchRetriggerSuspendedRun(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.New(env.Config, client.Options{Scheme: operatorEnvScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			for _, namespace := range []string{"kimera-system", "unguard"} {
				obj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
				if err := c.Create(ctx, obj); err != nil {
					t.Fatal(err)
				}
			}
			control := &validationv1alpha1.EmergencyControl{ObjectMeta: metav1.ObjectMeta{Name: "global"}}
			control.Spec.GlobalSuspend = true
			if err := c.Create(ctx, control); err != nil {
				t.Fatal(err)
			}
			kubeSystem := &corev1.Namespace{}
			if err := c.Get(ctx, client.ObjectKey{Name: "kube-system"}, kubeSystem); err != nil {
				t.Fatal(err)
			}
			unguard := &corev1.Namespace{}
			if err := c.Get(ctx, client.ObjectKey{Name: "unguard"}, unguard); err != nil {
				t.Fatal(err)
			}
			recipe := &validationv1alpha1.ValidationRecipe{
				ObjectMeta: metav1.ObjectMeta{Name: "operator-suspend-recipe"},
				Spec: validationv1alpha1.ValidationRecipeSpec{
					Version: "validation-recipe/v2", Preconditions: []string{"namespace_exists"}, TargetSelector: validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard"}},
					Risk: "ephemeral_workload", ExpectedSignals: []string{"namespace_assessed"}, EvidenceRequirements: []string{"observation_reference"}, Cleanup: "delete_owned",
					RequiredCapabilities: []string{}, Operations: []validationv1alpha1.RecipeOperation{{Type: "production_smoke", Parameters: []apicommon.Parameter{}}},
					Budgets: &validationv1alpha1.RecipeBudgets{Operations: 1, Mutations: 1, WallClockSeconds: 900, Concurrency: 1},
				},
			}
			digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Create(ctx, recipe); err != nil {
				t.Fatal(err)
			}
			run := &validationv1alpha1.ValidationRun{
				ObjectMeta: metav1.ObjectMeta{Name: "operator-suspend-run", Namespace: "kimera-system"},
				Spec: validationv1alpha1.ValidationRunSpec{
					RecipeRef: recipe.Name, RecipeDigest: digest, PlanDigest: strings.Repeat("b", 64),
					Target:   validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}}},
					Deadline: apicommon.Timestamp(time.Now().UTC().Add(time.Hour).Format(time.RFC3339)),
				},
			}
			if err := c.Create(ctx, run); err != nil {
				t.Fatal(err)
			}
			run.Status.Phase = validationv1alpha1.PhaseExecuting
			run.Status.ObservedGeneration = run.Generation
			if err := c.Status().Update(ctx, run); err != nil {
				t.Fatal(err)
			}
			keypair := approvaltest.GenerateKey(t)
			bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: keypair, Issuer: "issuer-alpha"}}, nil)
			bundlePath := filepath.Join(t.TempDir(), "trust-bundle.json")
			if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := operatorconfig.Config{
				OperatorNamespace: "kimera-system", ClusterUID: string(kubeSystem.UID), ManagedNamespaces: []operatorconfig.NamespaceIdentity{{Name: "unguard", UID: string(unguard.UID)}},
				Ceilings: operatorconfig.Ceilings{Operations: 4, Mutations: 4, WallClockSeconds: 3600, Concurrency: 1}, ApprovalAwaitTimeout: time.Minute,
				CleanupRetryWindow: 300 * time.Millisecond, ObservationWindow: 50 * time.Millisecond, TrustBundlePath: bundlePath,
				RunnerServiceAccounts: map[string]string{"api-observer": "kimera-runner-api-observer"},
			}
			scheme, err := buildScheme()
			if err != nil {
				t.Fatal(err)
			}
			skipNameValidation := true
			options := managerOptions(scheme, cfg.OperatorNamespace)
			options.Controller = ctrlconfig.Controller{SkipNameValidation: &skipNameValidation}
			mgr, err := ctrl.NewManager(env.Config, options)
			if err != nil {
				t.Fatal(err)
			}
			if err := configureOperator(mgr, env.Config, cfg); err != nil {
				t.Fatal(err)
			}
			managerCtx, cancel := context.WithCancel(ctx)
			managerErr := make(chan error, 1)
			go func() { managerErr <- mgr.Start(managerCtx) }()
			defer func() {
				cancel()
				select {
				case err := <-managerErr:
					if err != nil {
						t.Errorf("operator manager exited with error: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Error("operator manager did not stop")
				}
			}()

			key := client.ObjectKeyFromObject(run)
			finalizerSeen := false
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
				stored := &validationv1alpha1.ValidationRun{}
				if err := c.Get(ctx, key, stored); err != nil {
					t.Fatal(err)
				}
				if len(stored.Finalizers) != 0 {
					finalizerSeen = true
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if !finalizerSeen {
				t.Fatal("suspended run finalizer was not reconciled")
			}
			storedControl := &validationv1alpha1.EmergencyControl{}
			if err := c.Get(ctx, client.ObjectKey{Name: "global"}, storedControl); err != nil {
				t.Fatal(err)
			}
			storedControl.Spec.GlobalSuspend = false
			if err := c.Update(ctx, storedControl); err != nil {
				t.Fatal(err)
			}
			progressed := false
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
				stored := &validationv1alpha1.ValidationRun{}
				if err := c.Get(ctx, key, stored); err != nil {
					t.Fatal(err)
				}
				if stored.Status.Phase != validationv1alpha1.PhaseExecuting {
					progressed = true
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if !progressed {
				t.Fatal("EmergencyControl update did not retrigger the suspended run")
			}
		})
	}
}
