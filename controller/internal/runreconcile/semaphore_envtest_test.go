//go:build envtest

package runreconcile

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func semaphoreSlotKey(index int) client.ObjectKey {
	return client.ObjectKey{Namespace: "kimera-system", Name: fmt.Sprintf("kimera-ms-%02d", index)}
}

func countSemaphoreLeases(t *testing.T, c client.Client) int {
	t.Helper()
	leases := &coordinationv1.LeaseList{}
	if err := c.List(context.Background(), leases, client.InNamespace("kimera-system")); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, lease := range leases.Items {
		if strings.HasPrefix(lease.Name, "kimera-ms-") {
			count++
		}
	}
	return count
}

type executingPhaseObserver struct {
	violation atomic.Bool
	cancel    context.CancelFunc
	done      chan struct{}
	once      sync.Once
}

func startExecutingPhaseObserver(c client.Client, keys []client.ObjectKey) *executingPhaseObserver {
	ctx, cancel := context.WithCancel(context.Background())
	observer := &executingPhaseObserver{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(observer.done)
		ticker := time.NewTicker(2 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				executing := 0
				for _, key := range keys {
					run := &validationv1alpha1.ValidationRun{}
					if err := c.Get(context.Background(), key, run); err == nil && run.Status.Phase == validationv1alpha1.PhaseExecuting {
						executing++
					}
				}
				if executing > 1 {
					observer.violation.Store(true)
				}
			}
		}
	}()
	return observer
}

func (o *executingPhaseObserver) stop() {
	o.once.Do(o.cancel)
	<-o.done
}

func assertSemaphoreHeldBy(t *testing.T, c client.Client, runUID string) {
	t.Helper()
	lease := storedLease(t, c, semaphoreSlotKey(0))
	if leaseHolder(lease) != runUID {
		t.Fatalf("semaphore holder %q, want %q", leaseHolder(lease), runUID)
	}
}

func semaphoreIndexOf(ops []string, prefix string) int {
	for index, operation := range ops {
		if strings.HasPrefix(operation, prefix) {
			return index
		}
	}
	return -1
}

func TestEnvtestMutationSemaphore(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("D-L6 width one serializes three disjoint mutation runs", func(t *testing.T) {
				targets := []validationv1alpha1.RunTarget{}
				runs := make([]*envReconcileHarness, 3)
				keys := make([]client.ObjectKey, 3)
				for index, suffix := range []string{"a", "b", "c"} {
					deployment := createLockTargetDeployment(t, c, "target-sem-"+suffix)
					targets = append(targets, lockWorkloadTarget(deployment))
					runs[index] = newEnvMutationHarness(t, c, "run-sem-"+suffix, string(validationv1alpha1.PhasePreparing), targets[index])
					keys[index] = runs[index].key
				}
				observer := startExecutingPhaseObserver(c, keys)
				defer observer.stop()

				reconcileIntoExecuting(t, runs[0])
				assertSemaphoreHeldBy(t, c, string(runs[0].run.UID))
				for _, waiting := range runs[1:] {
					for range 2 {
						if err := envReconcile(t, waiting); err != nil {
							t.Fatal(err)
						}
					}
					if phase := envStoredRun(t, waiting).Status.Phase; phase != validationv1alpha1.PhasePreparing {
						t.Fatalf("waiting run %s entered %s while the semaphore was held", waiting.key.Name, phase)
					}
					assertNoExecutorEffects(t, waiting)
				}
				reconcileMutationComplete(t, runs[0])
				if countSemaphoreLeases(t, c) != 0 {
					t.Fatal("completed first run retained a semaphore slot")
				}

				reconcileIntoExecuting(t, runs[1])
				assertSemaphoreHeldBy(t, c, string(runs[1].run.UID))
				for range 2 {
					if err := envReconcile(t, runs[2]); err != nil {
						t.Fatal(err)
					}
				}
				if phase := envStoredRun(t, runs[2]).Status.Phase; phase != validationv1alpha1.PhasePreparing {
					t.Fatalf("third run entered %s while the second semaphore holder was live", phase)
				}
				reconcileMutationComplete(t, runs[1])
				reconcileIntoExecuting(t, runs[2])
				assertSemaphoreHeldBy(t, c, string(runs[2].run.UID))
				reconcileMutationComplete(t, runs[2])

				for _, h := range runs {
					if phase := envStoredRun(t, h).Status.Phase; phase != validationv1alpha1.PhaseCompleted {
						t.Fatalf("run %s phase %s, want Completed", h.key.Name, phase)
					}
				}
				observer.stop()
				if observer.violation.Load() {
					t.Fatal("observer saw two mutation runs in Executing concurrently")
				}
				if countSemaphoreLeases(t, c) != 0 {
					t.Fatal("semaphore slots remain after all runs completed")
				}
			})

			t.Run("D-L6 ordering acquires semaphore first and fully releases it", func(t *testing.T) {
				foreignDeployment := createLockTargetDeployment(t, c, "target-sem-order")
				foreignTarget := lockWorkloadTarget(foreignDeployment)
				foreignRun := newEnvMutationHarness(t, c, "run-sem-order-foreign", string(validationv1alpha1.PhasePreparing), foreignTarget)
				competitor := newEnvMutationHarness(t, c, "run-sem-order-waiting", string(validationv1alpha1.PhasePreparing), foreignTarget)
				targetKey := workloadLockKey(foreignDeployment)
				holder := string(foreignRun.run.UID)
				foreignLease := &coordinationv1.Lease{
					ObjectMeta: metav1.ObjectMeta{Namespace: targetKey.Namespace, Name: targetKey.Name},
					Spec:       coordinationv1.LeaseSpec{HolderIdentity: &holder},
				}
				if err := c.Create(context.Background(), foreignLease); err != nil {
					t.Fatal(err)
				}

				var opsMu sync.Mutex
				ops := []string{}
				record := func(operation string, obj client.Object) {
					if !strings.HasPrefix(obj.GetName(), "kimera-ms-") && !strings.HasPrefix(obj.GetName(), "kimera-tl-") {
						return
					}
					opsMu.Lock()
					defer opsMu.Unlock()
					ops = append(ops, operation+":"+obj.GetNamespace()+"/"+obj.GetName())
				}
				wrapped := interceptor.NewClient(c, interceptor.Funcs{
					Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
						record("create", obj)
						return underlying.Create(ctx, obj, opts...)
					},
					Delete: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						record("delete", obj)
						return underlying.Delete(ctx, obj, opts...)
					},
				})
				competitor.reconciler = NewReconciler(ReconcilerDependencies{
					Reader: wrapped, Writer: wrapped, Config: competitor.reconciler.config, Registry: competitor.reconciler.registry, Catalog: competitor.catalog,
					Preflight: competitor.reconciler.preflight, Verifier: competitor.reconciler.approval.verifier, Clock: competitor.reconciler.clock,
					NewOperationID: competitor.reconciler.newOperationID,
				})
				if err := envReconcile(t, competitor); err != nil {
					t.Fatal(err)
				}
				opsMu.Lock()
				sequence := append([]string{}, ops...)
				opsMu.Unlock()
				semCreate := semaphoreIndexOf(sequence, "create:kimera-system/kimera-ms-00")
				targetCreate := semaphoreIndexOf(sequence, "create:unguard/"+targetKey.Name)
				semDelete := semaphoreIndexOf(sequence, "delete:kimera-system/kimera-ms-00")
				ordered := semCreate != -1 && targetCreate != -1 && semDelete != -1 && semCreate < targetCreate && targetCreate < semDelete
				if !ordered {
					t.Fatalf("guard acquisition order operations %v", sequence)
				}
				if countSemaphoreLeases(t, c) != 0 {
					t.Fatal("target contention left a semaphore slot held")
				}
				if leaseHolder(storedLease(t, c, targetKey)) != holder {
					t.Fatal("competitor displaced the live foreign target-lock holder")
				}

				storedForeign := envStoredRun(t, foreignRun)
				storedForeign.Status.Phase = validationv1alpha1.PhaseCompleted
				storedForeign.Status.Outcome = validationv1alpha1.OutcomeSucceeded
				storedForeign.Status.FixedCompletionOutcome = validationv1alpha1.OutcomeSucceeded
				if err := c.Status().Update(context.Background(), storedForeign); err != nil {
					t.Fatal(err)
				}
				reconcileIntoExecuting(t, competitor)
				assertSemaphoreHeldBy(t, c, string(competitor.run.UID))
				if holder := leaseHolder(storedLease(t, c, targetKey)); holder != string(competitor.run.UID) {
					t.Fatalf("target lock holder %q, want competitor %q", holder, competitor.run.UID)
				}
				reconcileMutationComplete(t, competitor)
				if countSemaphoreLeases(t, c) != 0 {
					t.Fatal("competitor retained a semaphore slot after completion")
				}
			})
		})
	}
}
