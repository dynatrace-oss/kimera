//go:build envtest

package runreconcile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	crenvtest "sigs.k8s.io/controller-runtime/pkg/envtest"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

const testCleanupFinalizer = "validation.kimera.dev/run-cleanup"

func seedCleanupFinalizer(t *testing.T, c client.Client, key client.ObjectKey) {
	t.Helper()
	run := &validationv1alpha1.ValidationRun{}
	if err := c.Get(context.Background(), key, run); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(run.Finalizers, testCleanupFinalizer) {
		return
	}
	run.Finalizers = append(run.Finalizers, testCleanupFinalizer)
	if err := c.Update(context.Background(), run); err != nil {
		t.Fatal(err)
	}
}

func driveDeletionReconcile(t *testing.T, h *envReconcileHarness, maxSteps int) (gone, completionWritten bool) {
	t.Helper()
	for range maxSteps {
		current := &validationv1alpha1.ValidationRun{}
		err := h.client.Get(context.Background(), h.key, current)
		if apierrors.IsNotFound(err) {
			return true, completionWritten
		}
		if err != nil {
			t.Fatal(err)
		}
		if current.Status.Phase == validationv1alpha1.PhaseCompleted || current.Status.Outcome != "" {
			completionWritten = true
		}
		if _, err := h.reconciler.Reconcile(context.Background(), h.key); err != nil {
			t.Fatal(err)
		}
	}
	current := &validationv1alpha1.ValidationRun{}
	err := h.client.Get(context.Background(), h.key, current)
	if apierrors.IsNotFound(err) {
		return true, completionWritten
	}
	if err != nil {
		t.Fatal(err)
	}
	if current.Status.Phase == validationv1alpha1.PhaseCompleted || current.Status.Outcome != "" {
		completionWritten = true
	}
	return false, completionWritten
}

func deleteStoredRun(t *testing.T, h *envReconcileHarness) {
	t.Helper()
	if err := h.client.Delete(context.Background(), envStoredRun(t, h)); err != nil {
		t.Fatal(err)
	}
}

func waitFinalizerPolicyActive(t *testing.T, restrictedClient client.Client, key client.ObjectKey) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		probe := &validationv1alpha1.ValidationRun{}
		if err := restrictedClient.Get(context.Background(), key, probe); err != nil {
			t.Fatal(err)
		}
		probe.Finalizers = slices.DeleteFunc(probe.Finalizers, func(value string) bool { return value == testCleanupFinalizer })
		err := restrictedClient.Update(context.Background(), probe, client.DryRunAll)
		if err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
			return
		}
		if err != nil {
			t.Fatalf("finalizer policy activation probe failed outside admission: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatal("finalizer admission policy did not become active within the probe deadline")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestEnvtestDeletionCleanupFinalizer(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("D-DEL1 executing deletion cleans and removes finalizer", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-del-executing", string(validationv1alpha1.PhaseExecuting))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				stored := envStoredRun(t, h)
				if !slices.Contains(stored.Finalizers, testCleanupFinalizer) {
					t.Fatalf("finalizer absent before first executor effect: %+v", stored.Finalizers)
				}
				if countRunJobs(t, c, string(h.run.UID)) != 1 {
					t.Fatal("test setup did not create the executor job")
				}
				deleteStoredRun(t, h)
				gone, completionWritten := driveDeletionReconcile(t, h, 20)
				if !gone {
					t.Fatal("deletion-pending run did not complete cleanup and delete")
				}
				if completionWritten {
					t.Fatal("deletion path wrote a completion outcome")
				}
				if count := countRunJobs(t, c, string(h.run.UID)); count != 0 {
					t.Fatalf("cleanup left %d run-labeled jobs", count)
				}
			})

			t.Run("D-DEL2 awaiting approval deletion verifies and writes no outcome", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-del-awaiting", string(validationv1alpha1.PhaseAwaitingApproval))
				seedCleanupFinalizer(t, c, h.key)
				deleteStoredRun(t, h)
				gone, completionWritten := driveDeletionReconcile(t, h, 20)
				if !gone {
					t.Fatal("deletion-pending approval-phase run did not delete")
				}
				if completionWritten {
					t.Fatal("approval-phase deletion wrote a completion outcome")
				}
				if count := countRunJobs(t, c, string(h.run.UID)); count != 0 {
					t.Fatalf("approval-phase deletion left %d run-labeled jobs", count)
				}
			})

			t.Run("D-DEL3 deletion cleanup failure funnels to held manual recovery", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-del-cleanup-fails", string(validationv1alpha1.PhaseExecuting))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				h.executor.complete = false
				seedCleanupFinalizer(t, c, h.key)
				wrapped := interceptor.NewClient(c, interceptor.Funcs{Delete: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if _, ok := obj.(*batchv1.Job); ok {
						return errors.New("injected job delete failure")
					}
					return underlying.Delete(ctx, obj, opts...)
				}})
				h.executor.machine = runexec.NewJobMachine(c, wrapped, h.reconciler.config.RunnerServiceAccounts)
				deleteStoredRun(t, h)
				var stored *validationv1alpha1.ValidationRun
				for range 8 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
					h.advance(150 * time.Millisecond)
					stored = &validationv1alpha1.ValidationRun{}
					err := c.Get(context.Background(), h.key, stored)
					if apierrors.IsNotFound(err) {
						t.Fatal("deletion-pending cleanup failure deleted the run object")
					}
					if err != nil {
						t.Fatal(err)
					}
					if stored.Status.Phase == validationv1alpha1.PhaseManualRecoveryRequired {
						break
					}
				}
				if stored == nil || stored.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
					t.Fatalf("deletion cleanup failure phase %+v", stored)
				}
				if stored.DeletionTimestamp == nil || !slices.Contains(stored.Finalizers, testCleanupFinalizer) {
					t.Fatalf("manual recovery run does not hold deletion and finalizer state: %+v", stored.ObjectMeta)
				}
				if len(stored.Status.Receipts) == 0 {
					t.Fatal("manual recovery run lacks durable operation receipt evidence")
				}
				if count := countRunJobs(t, c, string(h.run.UID)); count != 1 {
					t.Fatalf("injected cleanup failure changed job count to %d", count)
				}
			})

			t.Run("D-DEL5 restart continues deletion cleanup idempotently", func(t *testing.T) {
				h := newEnvReconcileHarness(t, c, "run-del-restart", string(validationv1alpha1.PhaseExecuting))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				h.executor.complete = false
				seedCleanupFinalizer(t, c, h.key)
				deleteStoredRun(t, h)
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				h.reconciler = NewReconciler(ReconcilerDependencies{
					Reader: c, Writer: c, Config: h.reconciler.config, Registry: h.reconciler.registry,
					Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
					NewOperationID: h.reconciler.newOperationID,
				})
				gone, completionWritten := driveDeletionReconcile(t, h, 20)
				if !gone {
					t.Fatal("restarted controller did not finish deletion cleanup")
				}
				if completionWritten {
					t.Fatal("restart deletion path wrote a completion outcome")
				}
				if count := countRunJobs(t, c, string(h.run.UID)); count != 0 {
					t.Fatalf("restart cleanup left %d run-labeled jobs", count)
				}
			})
			t.Run("D-DEL4 restricted identity cannot remove finalizer", func(t *testing.T) {
				testenv.InstallAdmissionPair(t, c, "kimera-run-finalizer.validation.kimera.dev")
				h := newEnvReconcileHarness(t, c, "run-del-vap-denial", string(validationv1alpha1.PhaseManualRecoveryRequired))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				stored := envStoredRun(t, h)
				if !slices.Contains(stored.Finalizers, testCleanupFinalizer) {
					t.Fatalf("finalizer absent before deletion-pending denial proof: %+v", stored.Finalizers)
				}
				deleteStoredRun(t, h)
				role := &rbacv1.ClusterRole{
					ObjectMeta: metav1.ObjectMeta{Name: "kimera-finalizer-denial-envtest"},
					Rules: []rbacv1.PolicyRule{
						{APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"validationruns"}, Verbs: []string{"get", "update"}},
					},
				}
				if err := c.Create(context.Background(), role); err != nil {
					t.Fatal(err)
				}
				binding := &rbacv1.ClusterRoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: "kimera-finalizer-denial-envtest"},
					RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
					Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "finalizer-restricted"}},
				}
				if err := c.Create(context.Background(), binding); err != nil {
					t.Fatal(err)
				}
				user, err := env.AddUser(crenvtest.User{Name: "finalizer-restricted"}, env.Config)
				if err != nil {
					t.Fatal(err)
				}
				restrictedClient, err := client.NewWithWatch(user.Config(), client.Options{Scheme: envtestScheme(t)})
				if err != nil {
					t.Fatal(err)
				}
				waitFinalizerPolicyActive(t, restrictedClient, h.key)
				foreign := &validationv1alpha1.ValidationRun{}
				if err := restrictedClient.Get(context.Background(), h.key, foreign); err != nil {
					t.Fatal(err)
				}
				foreign.Finalizers = slices.DeleteFunc(foreign.Finalizers, func(value string) bool { return value == testCleanupFinalizer })
				err = restrictedClient.Update(context.Background(), foreign)
				if err == nil {
					t.Fatal("restricted identity removed the cleanup finalizer")
				}
				if !strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
					t.Fatalf("finalizer removal denial is not the installed policy: %v", err)
				}
				stored = envStoredRun(t, h)
				if !slices.Contains(stored.Finalizers, testCleanupFinalizer) {
					t.Fatal("finalizer missing after denied removal")
				}
			})

		})
	}
}
