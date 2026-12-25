//go:build envtest

package runreconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func replaceEnvRecipe(t *testing.T, h *envReconcileHarness, mutate func(spec *validationv1alpha1.ValidationRecipeSpec)) {
	t.Helper()
	ctx := context.Background()
	current := &validationv1alpha1.ValidationRecipe{}
	if err := h.client.Get(ctx, client.ObjectKey{Name: h.recipe.Name}, current); err != nil {
		t.Fatalf("read recipe for replacement: %v", err)
	}
	replacement := current.DeepCopy()
	mutate(&replacement.Spec)
	replacement.ObjectMeta = metav1.ObjectMeta{Name: current.Name}
	if err := h.client.Delete(ctx, current); err != nil {
		t.Fatalf("delete pinned recipe: %v", err)
	}
	err := wait.PollUntilContextTimeout(ctx, 50*time.Millisecond, 10*time.Second, true, func(ctx context.Context) (bool, error) {
		err := h.client.Get(ctx, client.ObjectKey{Name: current.Name}, &validationv1alpha1.ValidationRecipe{})
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	})
	if err != nil {
		t.Fatalf("deleted recipe did not disappear: %v", err)
	}
	if err := h.client.Create(ctx, replacement); err != nil {
		t.Fatalf("create replacement recipe: %v", err)
	}
	h.recipe = replacement
}

func assertRecipeDigestFailure(t *testing.T, run *validationv1alpha1.ValidationRun, conditionType string) {
	t.Helper()
	condition, found := getCondition(&run.Status, conditionType)
	if !found {
		t.Fatalf("%s condition absent: %+v", conditionType, run.Status.Conditions)
	}
	if condition.Status != apicommon.ConditionFalse || condition.Reason != "RecipeDigestMismatch" {
		t.Fatalf("%s condition %+v, want False/RecipeDigestMismatch", conditionType, condition)
	}
	if run.Status.TerminalCause != validationv1alpha1.TerminalCausePreparationFailure {
		t.Fatalf("terminalCause %q, want PreparationFailure", run.Status.TerminalCause)
	}
}

func TestEnvtestExecutingRecipeReplacementFailsClosed(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvReconcileHarness(t, c, "run-recipe-exec", string(validationv1alpha1.PhaseExecuting))
			replaceEnvRecipe(t, h, func(spec *validationv1alpha1.ValidationRecipeSpec) {
				spec.Operations = append(spec.Operations, spec.Operations[0])
			})
			if err := envReconcile(t, h); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			run := envStoredRun(t, h)
			if h.handler.executions() != 0 {
				t.Fatalf("replacement recipe executed %d operations under the old approval", h.handler.executions())
			}
			if outputs := countOperationOutputs(t, c); outputs != 0 {
				t.Fatalf("replacement recipe wrote %d output objects", outputs)
			}
			assertRecipeDigestFailure(t, run, ConditionTargetsVerified)
		})
	}
}

func TestEnvtestObservingRecipeReplacementFailsClosed(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := newEnvHarnessConfiguredEvidence(t, c, "run-recipe-observe", string(validationv1alpha1.PhaseExecuting), "", 1,
				validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}}}, "read_only",
				[]string{"observation_reference", "bundle_reference"})
			driveToPhase(t, h, validationv1alpha1.PhaseObserving, 6)
			executions := h.handler.executions()
			replaceEnvRecipe(t, h, func(spec *validationv1alpha1.ValidationRecipeSpec) {
				spec.EvidenceRequirements = []string{"observation_reference"}
			})
			if err := envReconcile(t, h); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			run := envStoredRun(t, h)
			if h.handler.executions() != executions {
				t.Fatalf("observing replacement changed execution count %d -> %d", executions, h.handler.executions())
			}
			assertRecipeDigestFailure(t, run, ConditionEvidenceComplete)
			if condition, found := getCondition(&run.Status, ConditionEvidenceComplete); found && condition.Status == apicommon.ConditionTrue {
				t.Fatalf("replacement recipe relaxed evidence to True: %+v", condition)
			}
			if run.Status.Outcome == validationv1alpha1.OutcomeSucceeded {
				t.Fatalf("replacement recipe produced success: %+v", run.Status)
			}
		})
	}
}

// envSettle drives the machine across the cleanup retry window until the run completes. The
// bound also covers the passes after a manual-recovery entry that create quarantines.
func envSettle(t *testing.T, h *envReconcileHarness) *validationv1alpha1.ValidationRun {
	t.Helper()
	for range 20 {
		if envStoredRun(t, h).Status.Phase == validationv1alpha1.PhaseCompleted {
			break
		}
		h.advance(200 * time.Millisecond)
		// A replaced recipe makes manual recovery return its validation failure every pass.
		if err := envReconcile(t, h); err != nil {
			var validation *validationFailure
			if !errors.As(err, &validation) {
				t.Fatalf("reconcile: %v", err)
			}
		}
	}
	return envStoredRun(t, h)
}

func envQuarantineCount(t *testing.T, c client.Client) int {
	t.Helper()
	quarantines := &validationv1alpha1.TargetQuarantineList{}
	if err := c.List(context.Background(), quarantines); err != nil {
		t.Fatal(err)
	}
	return len(quarantines.Items)
}

// TestEnvtestUnloadableRecipeWithoutEffects covers runs that never executed. The residue
// case runs last because it is the only one that may quarantine the shared namespace.
func TestEnvtestUnloadableRecipeWithoutEffects(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(spec *validationv1alpha1.ValidationRunSpec)
		residue bool
	}{
		{name: "wrong-digest", mutate: func(spec *validationv1alpha1.ValidationRunSpec) { spec.RecipeDigest = strings.Repeat("c", 64) }},
		{name: "absent-recipe", mutate: func(spec *validationv1alpha1.ValidationRunSpec) { spec.RecipeRef = "no-such-recipe" }},
		{name: "foreign-residue", mutate: func(spec *validationv1alpha1.ValidationRunSpec) { spec.RecipeRef = "no-such-recipe" }, residue: true},
	}
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					h := newEnvReconcileHarness(t, c, "seed-"+tc.name, "")
					run := &validationv1alpha1.ValidationRun{
						ObjectMeta: metav1.ObjectMeta{Name: "run-" + tc.name, Namespace: h.run.Namespace},
						Spec:       *h.run.Spec.DeepCopy(),
					}
					tc.mutate(&run.Spec)
					if err := c.Create(context.Background(), run); err != nil {
						t.Fatal(err)
					}
					h.run, h.key = run, client.ObjectKeyFromObject(run)
					var residue types.UID
					if tc.residue {
						job := foreignResidualJob("foreign-residual-fallback", "unguard", string(run.UID), "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5")
						if err := c.Create(context.Background(), job); err != nil {
							t.Fatal(err)
						}
						residue = job.UID
					}
					stored := envSettle(t, h)
					if h.handler.executions() != 0 {
						t.Fatalf("executed %d operations", h.handler.executions())
					}
					if tc.residue {
						failure := stored.Status.CleanupFailure
						if stored.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || failure == nil || failure.Reason != validationv1alpha1.CleanupFailurePostCleanupResidue {
							t.Fatalf("fallback scan missed foreign residue: %+v", stored.Status)
						}
						if len(stored.Status.Receipts) != 1 || stored.Status.Receipts[0].TargetUID != string(residue) {
							t.Fatalf("residue evidence %+v, want uid %s", stored.Status.Receipts, residue)
						}
						return
					}
					if stored.Status.Phase != validationv1alpha1.PhaseCompleted || stored.Status.Outcome != validationv1alpha1.OutcomeFailed {
						t.Fatalf("phase %s outcome %s, want Completed/Failed: %+v", stored.Status.Phase, stored.Status.Outcome, stored.Status.Conditions)
					}
					if len(stored.Status.Receipts) != 0 {
						t.Fatalf("receipts %+v", stored.Status.Receipts)
					}
					if count := envQuarantineCount(t, c); count != 0 {
						t.Fatalf("a run that executed nothing created %d quarantines", count)
					}
				})
			}
		})
	}
}

func TestEnvtestRecipeReplacementAfterEffectsNeverSucceeds(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			for _, phase := range []validationv1alpha1.RunPhase{validationv1alpha1.PhaseObserving, validationv1alpha1.PhaseCleanupVerified} {
				t.Run(string(phase), func(t *testing.T) {
					cleanOperationOutputs(t, c)
					h := newEnvReconcileHarness(t, c, "run-effects-"+strings.ToLower(string(phase)), string(validationv1alpha1.PhaseExecuting))
					run := driveToPhase(t, h, phase, 12)
					if h.handler.executions() != 1 || len(run.Status.Receipts) != 1 {
						t.Fatalf("no actual effect before replacement: %+v", run.Status.Receipts)
					}
					replaceEnvRecipe(t, h, func(spec *validationv1alpha1.ValidationRecipeSpec) {
						spec.Operations = append(spec.Operations, spec.Operations[0])
					})
					stored := envSettle(t, h)
					if stored.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || stored.Status.Outcome != "" {
						t.Fatalf("phase %s outcome %q, want ManualRecoveryRequired", stored.Status.Phase, stored.Status.Outcome)
					}
				})
			}
		})
	}
}
