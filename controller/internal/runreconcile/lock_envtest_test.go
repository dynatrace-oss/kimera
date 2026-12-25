//go:build envtest

package runreconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	crenvtest "sigs.k8s.io/controller-runtime/pkg/envtest"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

const testWorkloadLockPrefix = "kimera-tl-w-"

func createLockTargetDeployment(t *testing.T, c client.Client, name string) *appsv1.Deployment {
	t.Helper()
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "unguard"}}
	if err := c.Create(context.Background(), namespace); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	labels := map[string]string{"app": name}
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "unguard"},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name:  "pause",
					Image: "example.com/pause@sha256:" + strings.Repeat("c", 64),
				}}},
			},
		},
	}
	if err := c.Create(context.Background(), deployment); err != nil {
		t.Fatal(err)
	}
	return deployment
}

func lockWorkloadTarget(deployment *appsv1.Deployment) validationv1alpha1.RunTarget {
	return validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{
		Name: deployment.Namespace,
		Workloads: []validationv1alpha1.WorkloadRef{{
			Kind: "Deployment",
			Name: deployment.Name,
			UID:  string(deployment.UID),
		}},
	}}}
}

func namespaceRunTarget() validationv1alpha1.RunTarget {
	return validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}}}
}

func workloadLockKey(deployment *appsv1.Deployment) client.ObjectKey {
	return client.ObjectKey{Namespace: deployment.Namespace, Name: testWorkloadLockPrefix + string(deployment.UID)}
}

func namespaceLockKey(t *testing.T, c client.Client) client.ObjectKey {
	t.Helper()
	namespace := &corev1.Namespace{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: "unguard"}, namespace); err != nil {
		t.Fatal(err)
	}
	return client.ObjectKey{Namespace: namespace.Name, Name: "kimera-tl-ns-" + string(namespace.UID)}
}

func storedLease(t *testing.T, c client.Client, key client.ObjectKey) *coordinationv1.Lease {
	t.Helper()
	lease := &coordinationv1.Lease{}
	if err := c.Get(context.Background(), key, lease); err != nil {
		t.Fatalf("read lease %s/%s: %v", key.Namespace, key.Name, err)
	}
	return lease
}

func leaseExists(t *testing.T, c client.Client, key client.ObjectKey) bool {
	t.Helper()
	lease := &coordinationv1.Lease{}
	err := c.Get(context.Background(), key, lease)
	if err == nil {
		return true
	}
	if apierrors.IsNotFound(err) {
		return false
	}
	t.Fatal(err)
	return false
}

func countPrefixedLeases(t *testing.T, c client.Client, namespace, prefix string) int {
	t.Helper()
	leases := &coordinationv1.LeaseList{}
	if err := c.List(context.Background(), leases, client.InNamespace(namespace)); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, lease := range leases.Items {
		if strings.HasPrefix(lease.Name, prefix) {
			count++
		}
	}
	return count
}

func leaseHolder(lease *coordinationv1.Lease) string {
	if lease.Spec.HolderIdentity == nil {
		return ""
	}
	return *lease.Spec.HolderIdentity
}

func reconcileIntoExecuting(t *testing.T, h *envReconcileHarness) {
	t.Helper()
	for range 6 {
		if err := envReconcile(t, h); err != nil {
			t.Fatal(err)
		}
		if envStoredRun(t, h).Status.Phase == validationv1alpha1.PhaseExecuting {
			return
		}
	}
	t.Fatalf("run %s did not enter Executing: %+v", h.key.Name, envStoredRun(t, h).Status)
}

func reconcileMutationComplete(t *testing.T, h *envReconcileHarness) {
	t.Helper()
	for range 18 {
		run := envStoredRun(t, h)
		if run.Status.Phase == validationv1alpha1.PhaseCompleted {
			return
		}
		if run.Status.Phase == validationv1alpha1.PhaseObserving {
			h.advance(100 * time.Millisecond)
		}
		if err := envReconcile(t, h); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatalf("run %s did not complete: %+v", h.key.Name, envStoredRun(t, h).Status)
}

func assertNoExecutorEffects(t *testing.T, h *envReconcileHarness) {
	t.Helper()
	if h.handler.executions() != 0 || countRunJobs(t, h.client, string(h.run.UID)) != 0 {
		t.Fatalf("waiting run %s produced executor effects", h.key.Name)
	}
}

func waitLockPolicyActive(t *testing.T, restrictedClient client.Client, key client.ObjectKey) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		probe := &coordinationv1.Lease{}
		if err := restrictedClient.Get(context.Background(), key, probe); err != nil {
			t.Fatal(err)
		}
		foreign := "foreign-lock-probe"
		probe.Spec.HolderIdentity = &foreign
		err := restrictedClient.Update(context.Background(), probe, client.DryRunAll)
		if err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
			return
		}
		if err != nil {
			t.Fatalf("lock policy activation probe failed outside admission: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatal("lock admission policy did not become active within the probe deadline")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func proveCrossScopeOrder(t *testing.T, c client.WithWatch, namespaceFirst bool) {
	t.Helper()
	suffix := "workload-first"
	if namespaceFirst {
		suffix = "namespace-first"
	}
	deployment := createLockTargetDeployment(t, c, "target-xscope-"+suffix)
	var first, second *envReconcileHarness
	var firstLock, secondLock client.ObjectKey
	if namespaceFirst {
		first = newEnvMutationHarness(t, c, "run-xscope-ns-first", string(validationv1alpha1.PhasePreparing), namespaceRunTarget())
		second = newEnvMutationHarness(t, c, "run-xscope-wl-second", string(validationv1alpha1.PhasePreparing), lockWorkloadTarget(deployment))
		firstLock = namespaceLockKey(t, c)
		secondLock = workloadLockKey(deployment)
	} else {
		first = newEnvMutationHarness(t, c, "run-xscope-wl-first", string(validationv1alpha1.PhasePreparing), lockWorkloadTarget(deployment))
		second = newEnvMutationHarness(t, c, "run-xscope-ns-second", string(validationv1alpha1.PhasePreparing), namespaceRunTarget())
		firstLock = workloadLockKey(deployment)
		secondLock = namespaceLockKey(t, c)
	}
	reconcileIntoExecuting(t, first)
	firstLease := storedLease(t, c, firstLock)
	if leaseHolder(firstLease) != string(first.run.UID) {
		t.Fatalf("first-scope lease holder %q, want %q", leaseHolder(firstLease), first.run.UID)
	}
	for range 3 {
		if err := envReconcile(t, second); err != nil {
			t.Fatal(err)
		}
	}
	if phase := envStoredRun(t, second).Status.Phase; phase != validationv1alpha1.PhasePreparing {
		t.Fatalf("cross-scope competitor entered %s while first scope held the lock", phase)
	}
	assertNoExecutorEffects(t, second)
	if leaseExists(t, c, secondLock) {
		t.Fatal("cross-scope competitor left its own lock while waiting")
	}
	if leaseHolder(storedLease(t, c, firstLock)) != string(first.run.UID) {
		t.Fatal("cross-scope contender displaced the first holder")
	}
	reconcileMutationComplete(t, first)
	if leaseExists(t, c, firstLock) {
		t.Fatal("completed first-scope run retained its lock")
	}
	reconcileIntoExecuting(t, second)
	if holder := leaseHolder(storedLease(t, c, secondLock)); holder != string(second.run.UID) {
		t.Fatalf("second-scope lease holder %q, want %q", holder, second.run.UID)
	}
	reconcileMutationComplete(t, second)
	if countPrefixedLeases(t, c, "unguard", "kimera-tl-") != 0 {
		t.Fatal("target locks remain after both cross-scope runs completed")
	}
}

func TestEnvtestTargetLockExclusion(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("D-L1 same workload serializes mutation runs", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-shared")
				target := lockWorkloadTarget(deployment)
				first := newEnvMutationHarness(t, c, "run-lock-first", string(validationv1alpha1.PhasePreparing), target)
				second := newEnvMutationHarness(t, c, "run-lock-second", string(validationv1alpha1.PhasePreparing), target)
				reconcileIntoExecuting(t, first)
				key := workloadLockKey(deployment)
				lease := storedLease(t, c, key)
				if leaseHolder(lease) != string(first.run.UID) {
					t.Fatalf("workload lease holder %q, want first run %q", leaseHolder(lease), first.run.UID)
				}
				for range 3 {
					if err := envReconcile(t, second); err != nil {
						t.Fatal(err)
					}
				}
				if phase := envStoredRun(t, second).Status.Phase; phase != validationv1alpha1.PhasePreparing {
					t.Fatalf("competing run entered %s while the first holder was live", phase)
				}
				assertNoExecutorEffects(t, second)
				if holder := leaseHolder(storedLease(t, c, key)); holder != string(first.run.UID) {
					t.Fatalf("competing run displaced the live holder to %q", holder)
				}
				reconcileMutationComplete(t, first)
				if leaseExists(t, c, key) {
					t.Fatal("completed first run retained the workload lock")
				}
				reconcileIntoExecuting(t, second)
				if holder := leaseHolder(storedLease(t, c, key)); holder != string(second.run.UID) {
					t.Fatalf("post-release lease holder %q, want second run %q", holder, second.run.UID)
				}
				reconcileMutationComplete(t, second)
				if countPrefixedLeases(t, c, "unguard", "kimera-tl-") != 0 {
					t.Fatal("target locks remain after both same-workload runs completed")
				}
			})

			t.Run("D-L2 namespace first blocks overlapping workload", func(t *testing.T) {
				proveCrossScopeOrder(t, c, true)
			})

			t.Run("D-L2 workload first blocks overlapping namespace", func(t *testing.T) {
				proveCrossScopeOrder(t, c, false)
			})

			t.Run("D-L3 restart adopts own lock without duplicate execution", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-restart")
				h := newEnvMutationHarness(t, c, "run-lock-restart", string(validationv1alpha1.PhasePreparing), lockWorkloadTarget(deployment))
				failures := 1
				injected := errors.New("injected post-acquisition crash")
				wrapped := interceptor.NewClient(c, interceptor.Funcs{SubResourcePatch: func(ctx context.Context, underlying client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
					if subResourceName == "status" && failures > 0 {
						failures--
						return injected
					}
					return underlying.Status().Patch(ctx, obj, patch, opts...)
				}})
				h.reconciler = NewReconciler(ReconcilerDependencies{
					Reader: wrapped, Writer: wrapped, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
					Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
					NewOperationID: h.reconciler.newOperationID,
				})
				if err := envReconcile(t, h); err == nil || !errors.Is(err, injected) {
					t.Fatalf("post-acquisition crash injection did not fire: %v", err)
				}
				key := workloadLockKey(deployment)
				before := storedLease(t, c, key)
				if leaseHolder(before) != string(h.run.UID) {
					t.Fatalf("crash-boundary lease holder %q, want %q", leaseHolder(before), h.run.UID)
				}
				if phase := envStoredRun(t, h).Status.Phase; phase != validationv1alpha1.PhasePreparing {
					t.Fatalf("crash boundary advanced phase to %s", phase)
				}
				h.reconciler = NewReconciler(ReconcilerDependencies{
					Reader: c, Writer: c, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
					Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
					NewOperationID: h.reconciler.newOperationID,
				})
				reconcileIntoExecuting(t, h)
				after := storedLease(t, c, key)
				if after.UID != before.UID || leaseHolder(after) != string(h.run.UID) {
					t.Fatalf("restart replaced rather than adopted lease before=%s after=%s holder=%q", before.UID, after.UID, leaseHolder(after))
				}
				reconcileMutationComplete(t, h)
				if h.handler.executions() != 1 {
					t.Fatalf("restart execution count %d, want exactly one", h.handler.executions())
				}
			})

			t.Run("D-L4 terminal holder lease is taken over only after completion", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-takeover")
				target := lockWorkloadTarget(deployment)
				holderRun := newEnvMutationHarness(t, c, "run-lock-holder", string(validationv1alpha1.PhasePreparing), target)
				competitor := newEnvMutationHarness(t, c, "run-lock-takeover", string(validationv1alpha1.PhasePreparing), target)
				reconcileIntoExecuting(t, holderRun)
				key := workloadLockKey(deployment)
				before := storedLease(t, c, key)
				if leaseHolder(before) != string(holderRun.run.UID) {
					t.Fatalf("initial lease holder %q, want %q", leaseHolder(before), holderRun.run.UID)
				}
				for range 3 {
					if err := envReconcile(t, competitor); err != nil {
						t.Fatal(err)
					}
				}
				if leaseHolder(storedLease(t, c, key)) != string(holderRun.run.UID) {
					t.Fatal("competitor took over a live non-terminal holder lease")
				}
				stored := envStoredRun(t, holderRun)
				stored.Status.Phase = validationv1alpha1.PhaseCompleted
				stored.Status.Outcome = validationv1alpha1.OutcomeSucceeded
				stored.Status.FixedCompletionOutcome = validationv1alpha1.OutcomeSucceeded
				if err := c.Status().Update(context.Background(), stored); err != nil {
					t.Fatal(err)
				}
				reconcileIntoExecuting(t, competitor)
				after := storedLease(t, c, key)
				if leaseHolder(after) != string(competitor.run.UID) {
					t.Fatalf("stale lease holder %q, want competitor %q", leaseHolder(after), competitor.run.UID)
				}
				reconcileMutationComplete(t, competitor)
			})

			t.Run("D-L5 restricted identity cannot mutate a held target lock", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-lock-vap")
				h := newEnvMutationHarness(t, c, "run-lock-vap", string(validationv1alpha1.PhasePreparing), lockWorkloadTarget(deployment))
				reconcileIntoExecuting(t, h)
				testenv.InstallAdmissionPair(t, c, "kimera-lock-objects.validation.kimera.dev")
				key := workloadLockKey(deployment)
				held := storedLease(t, c, key)
				role := &rbacv1.ClusterRole{
					ObjectMeta: metav1.ObjectMeta{Name: "kimera-lock-denial-envtest"},
					Rules:      []rbacv1.PolicyRule{{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: []string{"get", "update", "delete"}}},
				}
				if err := c.Create(context.Background(), role); err != nil {
					t.Fatal(err)
				}
				binding := &rbacv1.ClusterRoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: "kimera-lock-denial-envtest"},
					RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
					Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "lock-restricted"}},
				}
				if err := c.Create(context.Background(), binding); err != nil {
					t.Fatal(err)
				}
				user, err := env.AddUser(crenvtest.User{Name: "lock-restricted"}, env.Config)
				if err != nil {
					t.Fatal(err)
				}
				restrictedClient, err := client.NewWithWatch(user.Config(), client.Options{Scheme: envtestScheme(t)})
				if err != nil {
					t.Fatal(err)
				}
				waitLockPolicyActive(t, restrictedClient, key)
				foreign := &coordinationv1.Lease{}
				if err := restrictedClient.Get(context.Background(), key, foreign); err != nil {
					t.Fatal(err)
				}
				foreignHolder := "foreign-lock-writer"
				foreign.Spec.HolderIdentity = &foreignHolder
				err = restrictedClient.Update(context.Background(), foreign)
				if err == nil {
					t.Fatal("restricted identity updated a held target lock")
				}
				if !strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
					t.Fatalf("lock update denial is not the installed policy: %v", err)
				}
				err = restrictedClient.Delete(context.Background(), foreign)
				if err == nil {
					t.Fatal("restricted identity deleted a held target lock")
				}
				if !strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
					t.Fatalf("lock delete denial is not the installed policy: %v", err)
				}
				after := storedLease(t, c, key)
				if after.UID != held.UID || leaseHolder(after) != string(h.run.UID) {
					t.Fatalf("held lock changed under denied writes: %+v", after)
				}
				if phase := envStoredRun(t, h).Status.Phase; phase != validationv1alpha1.PhaseExecuting {
					t.Fatalf("holding run phase changed to %s under foreign lock writes", phase)
				}
			})
		})
	}
}
