//go:build envtest

package runreconcile

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func setEmergencyControl(t *testing.T, c client.Client, suspended bool) {
	t.Helper()
	control := &validationv1alpha1.EmergencyControl{}
	err := c.Get(context.Background(), client.ObjectKey{Name: "global"}, control)
	if err != nil {
		control = &validationv1alpha1.EmergencyControl{ObjectMeta: metav1.ObjectMeta{Name: "global"}}
		control.Spec.GlobalSuspend = suspended
		if err := c.Create(context.Background(), control); err != nil {
			t.Fatal(err)
		}
		return
	}
	control.Spec.GlobalSuspend = suspended
	if err := c.Update(context.Background(), control); err != nil {
		t.Fatal(err)
	}
}

func TestEnvtestEmergencyControlSuspend(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("D-E1 absent control halts mutation forward progression but not read-only runs", func(t *testing.T) {
				mutation := newEnvMutationHarness(t, c, "run-e1-absent-mutation", string(validationv1alpha1.PhaseAccepted), namespaceRunTarget())
				control := &validationv1alpha1.EmergencyControl{ObjectMeta: metav1.ObjectMeta{Name: "global"}}
				if err := c.Delete(context.Background(), control); err != nil {
					t.Fatal(err)
				}
				result, err := mutation.reconciler.Reconcile(context.Background(), mutation.key)
				if err != nil {
					t.Fatal(err)
				}
				if result.Requeue || result.RequeueAfter <= 0 || result.RequeueAfter > 30*time.Second {
					t.Fatalf("absent EmergencyControl scheduled hot or unbounded forward work: %+v", result)
				}
				if phase := envStoredRun(t, mutation).Status.Phase; phase != validationv1alpha1.PhaseAccepted {
					t.Fatalf("mutation run without EmergencyControl phase %s, want Accepted", phase)
				}
				mutation.advance(61 * time.Minute)
				result, err = mutation.reconciler.Reconcile(context.Background(), mutation.key)
				if err != nil {
					t.Fatal(err)
				}
				if !result.Requeue && result.RequeueAfter == 0 {
					t.Fatalf("suspended run did not schedule deadline-driven cleanup: %+v", result)
				}
				if phase := envStoredRun(t, mutation).Status.Phase; phase != validationv1alpha1.PhaseCleaning {
					t.Fatalf("expired suspended run phase %s, want Cleaning", phase)
				}
				readOnly := newEnvReconcileHarness(t, c, "run-e1-absent-readonly", string(validationv1alpha1.PhaseAccepted))
				if err := envReconcile(t, readOnly); err != nil {
					t.Fatal(err)
				}
				if phase := envStoredRun(t, readOnly).Status.Phase; phase != validationv1alpha1.PhaseAwaitingApproval {
					t.Fatalf("read-only run without EmergencyControl phase %s, want AwaitingApproval", phase)
				}
			})

			t.Run("D-E2 global suspend suppresses forward edges and effect points", func(t *testing.T) {
				setEmergencyControl(t, c, true)
				accepted := newEnvMutationHarness(t, c, "run-e2-accepted", string(validationv1alpha1.PhaseAccepted), namespaceRunTarget())
				if err := envReconcile(t, accepted); err != nil {
					t.Fatal(err)
				}
				if phase := envStoredRun(t, accepted).Status.Phase; phase != validationv1alpha1.PhaseAccepted {
					t.Fatalf("T1 fired under global suspend: %s", phase)
				}

				awaiting := newEnvHarnessConfigured(t, c, "run-e2-awaiting", string(validationv1alpha1.PhaseAwaitingApproval), "approval-e2", 1, namespaceRunTarget(), "ephemeral_workload")
				suspendedCtx := withEmergencySuspendFact(context.Background(), true)
				if err := awaiting.reconciler.writeDecision(suspendedCtx, awaiting.key, TransitionFacts{ApprovalSatisfied: true}, nil); err != nil {
					t.Fatal(err)
				}
				if phase := envStoredRun(t, awaiting).Status.Phase; phase != validationv1alpha1.PhaseAwaitingApproval {
					t.Fatalf("T4 fired under global suspend: %s", phase)
				}

				preparing := newEnvMutationHarness(t, c, "run-e2-preparing", string(validationv1alpha1.PhasePreparing), namespaceRunTarget())
				for range 2 {
					if err := envReconcile(t, preparing); err != nil {
						t.Fatal(err)
					}
				}
				if phase := envStoredRun(t, preparing).Status.Phase; phase != validationv1alpha1.PhasePreparing {
					t.Fatalf("T6 fired under global suspend: %s", phase)
				}
				assertNoExecutorEffects(t, preparing)

				setEmergencyControl(t, c, false)
				executing := newEnvMutationHarness(t, c, "run-e2-executing", string(validationv1alpha1.PhaseExecuting), namespaceRunTarget())
				setEmergencyControl(t, c, true)
				// Track-end execution completes synchronously, so no natural mid-flight hold
				// exists; the edge suppression proof uses the direct decision seam exactly as
				// the T4 row above.
				if err := executing.reconciler.writeDecision(suspendedCtx, executing.key, TransitionFacts{ExecutionFinished: true, ObservationFinished: true}, nil); err != nil {
					t.Fatal(err)
				}
				if phase := envStoredRun(t, executing).Status.Phase; phase != validationv1alpha1.PhaseExecuting {
					t.Fatalf("T9 fired under global suspend: %s", phase)
				}

				storedPreparing := envStoredRun(t, preparing)
				storedPreparing.Spec.Cancel = true
				if err := c.Update(context.Background(), storedPreparing); err != nil {
					t.Fatal(err)
				}
				for range 3 {
					if err := envReconcile(t, preparing); err != nil {
						t.Fatal(err)
					}
				}
				if phase := envStoredRun(t, preparing).Status.Phase; phase != validationv1alpha1.PhaseCompleted {
					t.Fatalf("suspended preparing run did not clean up after cancellation: %s", phase)
				}
			})

			t.Run("D-E3 cancellation and manual recovery continue under global suspend", func(t *testing.T) {
				setEmergencyControl(t, c, true)
				cancelled := newEnvMutationHarness(t, c, "run-e3-cancel", string(validationv1alpha1.PhaseExecuting), namespaceRunTarget())
				stored := envStoredRun(t, cancelled)
				stored.Spec.Cancel = true
				if err := c.Update(context.Background(), stored); err != nil {
					t.Fatal(err)
				}
				for range 3 {
					if err := envReconcile(t, cancelled); err != nil {
						t.Fatal(err)
					}
				}
				stored = envStoredRun(t, cancelled)
				if stored.Status.Phase != validationv1alpha1.PhaseCompleted || stored.Status.Outcome != validationv1alpha1.OutcomeCancelled {
					t.Fatalf("cancel under global suspend phase=%s outcome=%q", stored.Status.Phase, stored.Status.Outcome)
				}

				deployment := createLockTargetDeployment(t, c, "target-e3-mrr")
				recovery := seedManualRecoveryRun(t, c, "run-e3-mrr", lockWorkloadTarget(deployment), "CleanupForeignObjectResidual")
				reconcileMRRAssurance(t, recovery)
				recovery.advance(11 * time.Minute)
				for range 3 {
					if err := envReconcile(t, recovery); err != nil {
						t.Fatal(err)
					}
				}
				stored = envStoredRun(t, recovery)
				if stored.Status.Phase != validationv1alpha1.PhaseCompleted || stored.Status.Outcome != validationv1alpha1.OutcomeCleanupFailed {
					t.Fatalf("manual recovery under global suspend phase=%s outcome=%q", stored.Status.Phase, stored.Status.Outcome)
				}
			})

			t.Run("D-E4 read-only runs continue under global suspend", func(t *testing.T) {
				setEmergencyControl(t, c, true)
				readOnly := newEnvReconcileHarness(t, c, "run-e4-readonly", string(validationv1alpha1.PhaseAccepted))
				if err := envReconcile(t, readOnly); err != nil {
					t.Fatal(err)
				}
				if phase := envStoredRun(t, readOnly).Status.Phase; phase != validationv1alpha1.PhaseAwaitingApproval {
					t.Fatalf("read-only run halted under global suspend: %s", phase)
				}
			})
		})
	}
}
