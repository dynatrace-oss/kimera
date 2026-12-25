//go:build envtest

package runreconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval/approvaltest"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

const inventedUID = "99999999-9999-4999-8999-999999999999"

// zeroEffectRun replaces the harness run with a fresh statusless run of a mutated spec.
func zeroEffectRun(t *testing.T, h *envReconcileHarness, name string, mutate func(spec *validationv1alpha1.ValidationRunSpec)) {
	t.Helper()
	run := &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: h.run.Namespace},
		Spec:       *h.run.Spec.DeepCopy(),
	}
	mutate(&run.Spec)
	if err := h.client.Create(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	h.run, h.key = run, client.ObjectKeyFromObject(run)
}

func wrongWorkloadUID(spec *validationv1alpha1.ValidationRunSpec) {
	spec.Target.Namespaces[0].Workloads[0].UID = inventedUID
}

func TestEnvtestZeroEffectValidationFailureNeverQuarantines(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(spec *validationv1alpha1.ValidationRunSpec)
		outcome validationv1alpha1.RunOutcome
		approve bool
		expire  bool
	}{
		{name: "wrong-uid", mutate: wrongWorkloadUID, outcome: validationv1alpha1.OutcomeFailed, approve: true},
		{name: "wrong-uid-never-approved", mutate: wrongWorkloadUID, outcome: validationv1alpha1.OutcomeCancelled, expire: true},
		{name: "absent-workload", mutate: func(spec *validationv1alpha1.ValidationRunSpec) {
			spec.Target.Namespaces[0].Workloads[0].Name = "no-such-workload"
		}, outcome: validationv1alpha1.OutcomeFailed, approve: true},
		{name: "wrong-uid-and-digest", mutate: func(spec *validationv1alpha1.ValidationRunSpec) {
			wrongWorkloadUID(spec)
			spec.RecipeDigest = strings.Repeat("c", 64)
		}, outcome: validationv1alpha1.OutcomeFailed},
		{name: "cancelled", mutate: func(spec *validationv1alpha1.ValidationRunSpec) {
			wrongWorkloadUID(spec)
			spec.Cancel = true
		}, outcome: validationv1alpha1.OutcomeCancelled},
		{name: "expired", mutate: func(spec *validationv1alpha1.ValidationRunSpec) {
			wrongWorkloadUID(spec)
			spec.Deadline = apicommon.Timestamp(time.Now().UTC().Add(-time.Hour).Format(time.RFC3339))
		}, outcome: validationv1alpha1.OutcomeTimedOut},
		{name: "unmanaged-workload", mutate: func(spec *validationv1alpha1.ValidationRunSpec) {
			spec.Target.Namespaces[0].Name = "default"
		}, outcome: validationv1alpha1.OutcomeFailed},
		{name: "unmanaged-namespace", mutate: func(spec *validationv1alpha1.ValidationRunSpec) {
			spec.Target.Namespaces[0] = validationv1alpha1.NamespaceTarget{Name: "default"}
		}, outcome: validationv1alpha1.OutcomeFailed},
	}
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			deployment := createLockTargetDeployment(t, c, "target-zero-effect")
			seed := func(t *testing.T, name string) *envReconcileHarness {
				return newEnvHarnessConfigured(t, c, "seed-"+name, "", "", 1, lockWorkloadTarget(deployment), "read_only")
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					h := seed(t, tc.name)
					zeroEffectRun(t, h, "run-"+tc.name, func(spec *validationv1alpha1.ValidationRunSpec) {
						tc.mutate(spec)
						if tc.approve {
							spec.ApprovalRef = "approval-" + tc.name
						}
					})
					if tc.approve {
						approveEnvRun(t, h)
					}
					if tc.expire {
						for range 3 {
							if err := envReconcile(t, h); err != nil {
								t.Fatal(err)
							}
						}
						h.advance(h.reconciler.config.ApprovalAwaitTimeout + time.Minute)
					}
					stored := envSettle(t, h)
					if stored.Status.Phase != validationv1alpha1.PhaseCompleted || stored.Status.Outcome != tc.outcome {
						t.Fatalf("phase %s outcome %s, want Completed/%s: %+v", stored.Status.Phase, stored.Status.Outcome, tc.outcome, stored.Status.Conditions)
					}
					if tc.approve {
						condition, found := getCondition(&stored.Status, ConditionTargetsVerified)
						if !found || condition.Reason != "TargetDrift" {
							t.Fatalf("run did not fail on the pinned target: %+v", stored.Status.Conditions)
						}
					}
					if len(stored.Status.Receipts) != 0 || h.handler.executions() != 0 {
						t.Fatalf("effects recorded: %+v", stored.Status.Receipts)
					}
					if count := envQuarantineCount(t, c); count != 0 {
						t.Fatalf("a run that executed nothing created %d quarantines", count)
					}
				})
			}
			for _, tc := range []struct {
				name      string
				namespace string
			}{{name: "deleted", namespace: "unguard"}, {name: "deleted-unmanaged", namespace: "default"}} {
				t.Run(tc.name, func(t *testing.T) {
					h := seed(t, tc.name)
					zeroEffectRun(t, h, "run-"+tc.name, func(spec *validationv1alpha1.ValidationRunSpec) {
						wrongWorkloadUID(spec)
						spec.Target.Namespaces[0].Name = tc.namespace
					})
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
					if err := c.Delete(context.Background(), envStoredRun(t, h)); err != nil {
						t.Fatal(err)
					}
					for range 20 {
						h.advance(200 * time.Millisecond)
						if err := envReconcile(t, h); err != nil {
							t.Fatal(err)
						}
					}
					err := c.Get(context.Background(), h.key, &validationv1alpha1.ValidationRun{})
					if !apierrors.IsNotFound(err) {
						t.Fatalf("deleted run still present (%v): %+v", err, envStoredRun(t, h).Status)
					}
					if count := envQuarantineCount(t, c); count != 0 {
						t.Fatalf("deletion created %d quarantines", count)
					}
				})
			}
		})
	}
}

// approveEnvRun signs an approval matching the run exactly, so it reaches live target checks.
func approveEnvRun(t *testing.T, h *envReconcileHarness) {
	t.Helper()
	now := time.Now().UTC()
	targets := []string{}
	for _, workload := range h.run.Spec.Target.Namespaces[0].Workloads {
		targets = append(targets, workload.UID)
	}
	payload := approvalTestPayload(now.Add(time.Hour))
	payload["cluster_uid"] = h.reconciler.config.ClusterUID
	payload["namespace_uids"] = []string{h.reconciler.config.ManagedNamespaces[0].UID}
	payload["target_uids"] = targets
	payload["recipe_digest"] = h.run.Spec.RecipeDigest
	payload["plan_digest"] = h.run.Spec.PlanDigest
	payload["nonce"] = "zero-effect-approval-nonce-" + h.run.Name
	payload["nbf"] = now.Add(-time.Hour).Format(time.RFC3339)
	payload["iat"] = now.Add(-time.Minute).Format(time.RFC3339)
	object := &validationv1alpha1.ValidationApproval{
		ObjectMeta: metav1.ObjectMeta{Name: h.run.Spec.ApprovalRef, Namespace: h.run.Namespace},
		Spec:       validationv1alpha1.ValidationApprovalSpec{Receipt: approvaltest.Sign(t, h.keypair, payload)},
	}
	if err := h.client.Create(context.Background(), object); err != nil {
		t.Fatal(err)
	}
}

// TestEnvtestPostCleanupStaysFailClosed covers what must still reach manual recovery.
func TestEnvtestPostCleanupStaysFailClosed(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			requireRecovery := func(t *testing.T, h *envReconcileHarness, reason validationv1alpha1.CleanupFailureReason) {
				t.Helper()
				stored := envSettle(t, h)
				failure := stored.Status.CleanupFailure
				if stored.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired || failure == nil || failure.Reason != reason {
					t.Fatalf("status %+v, want ManualRecoveryRequired/%s", stored.Status, reason)
				}
			}
			seed := func(t *testing.T, name, deployment string) (*envReconcileHarness, *appsv1.Deployment) {
				target := createLockTargetDeployment(t, c, deployment)
				return newEnvHarnessConfigured(t, c, "seed-"+name, "", "", 1, lockWorkloadTarget(target), "read_only"), target
			}
			t.Run("post-effect-drift", func(t *testing.T) {
				target := createLockTargetDeployment(t, c, "target-post-effect")
				h := newEnvHarnessConfigured(t, c, "run-post-effect", string(validationv1alpha1.PhaseExecuting), "", 1, lockWorkloadTarget(target), "read_only")
				run := driveToPhase(t, h, validationv1alpha1.PhaseCleanupVerified, 12)
				if len(run.Status.Receipts) != 1 {
					t.Fatalf("no effect before drift: %+v", run.Status.Receipts)
				}
				if err := c.Delete(context.Background(), target); err != nil {
					t.Fatal(err)
				}
				requireRecovery(t, h, validationv1alpha1.CleanupFailurePostCleanupPinnedTargetDrift)
			})
			t.Run("foreign-residue", func(t *testing.T) {
				h, _ := seed(t, "residue", "target-residue")
				zeroEffectRun(t, h, "run-residue", func(spec *validationv1alpha1.ValidationRunSpec) {
					wrongWorkloadUID(spec)
					spec.RecipeRef = "no-such-recipe"
				})
				job := foreignResidualJob("foreign-residual-drift", "unguard", string(h.run.UID), "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee6")
				if err := c.Create(context.Background(), job); err != nil {
					t.Fatal(err)
				}
				requireRecovery(t, h, validationv1alpha1.CleanupFailurePostCleanupResidue)
			})
			t.Run("transient-target-read", func(t *testing.T) {
				h, _ := seed(t, "transient", "target-transient")
				zeroEffectRun(t, h, "run-transient", func(spec *validationv1alpha1.ValidationRunSpec) {
					wrongWorkloadUID(spec)
					spec.Cancel = true
				})
				h.reconciler.reader = interceptor.NewClient(c, interceptor.Funcs{
					Get: func(ctx context.Context, w client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if _, pinned := obj.(*unstructured.Unstructured); pinned && key.Name == "target-transient" {
							return errors.New("target read unavailable")
						}
						return w.Get(ctx, key, obj, opts...)
					},
				})
				requireRecovery(t, h, validationv1alpha1.CleanupFailurePostCleanupProofUnproven)
			})
		})
	}
}
