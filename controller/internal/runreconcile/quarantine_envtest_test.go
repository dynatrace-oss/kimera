//go:build envtest

package runreconcile

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

const unrelatedQuarantineRunUID = "99999999-9999-4999-8999-999999999999"

func workloadQuarantineKey(workloadUID string) client.ObjectKey {
	return client.ObjectKey{Name: "tq-w-" + workloadUID}
}

func namespaceQuarantineKey(namespaceUID string) client.ObjectKey {
	return client.ObjectKey{Name: "tq-ns-" + namespaceUID}
}

func managedIdentity(t *testing.T, h *envReconcileHarness, name string) operatorconfig.NamespaceIdentity {
	t.Helper()
	for _, identity := range h.reconciler.config.ManagedNamespaces {
		if identity.Name == name {
			return identity
		}
	}
	t.Fatalf("managed namespace %s missing", name)
	return operatorconfig.NamespaceIdentity{}
}

func reconcileCompletionDeleteOrder(t *testing.T, c client.WithWatch, h *envReconcileHarness) []string {
	t.Helper()
	deletionOrder := []string{}
	orderedClient := interceptor.NewClient(c, interceptor.Funcs{Delete: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
		switch obj.(type) {
		case *validationv1alpha1.TargetQuarantine:
			deletionOrder = append(deletionOrder, "quarantine")
		case *coordinationv1.Lease:
			deletionOrder = append(deletionOrder, "lease")
		}
		return underlying.Delete(ctx, obj, opts...)
	}})
	ordered := NewReconciler(ReconcilerDependencies{
		Reader: c, Writer: orderedClient, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
		Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
		NewOperationID: h.reconciler.newOperationID,
	})
	if _, err := ordered.Reconcile(context.Background(), h.key); err != nil {
		t.Fatal(err)
	}
	return deletionOrder
}

func assertQuarantineLiftedBeforeLeaseRelease(t *testing.T, deletionOrder []string) {
	t.Helper()
	lastQuarantine, firstLease := -1, -1
	for index, kind := range deletionOrder {
		if kind == "quarantine" {
			lastQuarantine = index
		}
		if kind == "lease" && firstLease == -1 {
			firstLease = index
		}
	}
	if lastQuarantine == -1 || firstLease == -1 || lastQuarantine > firstLease {
		t.Fatalf("completion released exclusion in order %v, want every owned quarantine delete before lease release", deletionOrder)
	}
}

func storedQuarantine(t *testing.T, c client.Client, key client.ObjectKey) *validationv1alpha1.TargetQuarantine {
	t.Helper()
	quarantine := &validationv1alpha1.TargetQuarantine{}
	if err := c.Get(context.Background(), key, quarantine); err != nil {
		t.Fatalf("read targetquarantine %s: %v", key.Name, err)
	}
	return quarantine
}

func countQuarantines(t *testing.T, c client.Client) int {
	t.Helper()
	quarantines := &validationv1alpha1.TargetQuarantineList{}
	if err := c.List(context.Background(), quarantines); err != nil {
		t.Fatal(err)
	}
	return len(quarantines.Items)
}

func seedManualRecoveryRun(t *testing.T, c client.WithWatch, name string, target validationv1alpha1.RunTarget, reason string) *envReconcileHarness {
	t.Helper()
	h := newEnvMutationHarness(t, c, name, string(validationv1alpha1.PhaseManualRecoveryRequired), target)
	stored := envStoredRun(t, h)
	setCondition(&stored.Status, stored.Generation, ConditionCleanupVerified, apicommon.ConditionFalse, reason, "durable cleanup failure evidence", h.now)
	if err := c.Status().Update(context.Background(), stored); err != nil {
		t.Fatal(err)
	}
	return h
}

func reconcileMRRAssurance(t *testing.T, h *envReconcileHarness) {
	t.Helper()
	for range 2 {
		if err := envReconcile(t, h); err != nil {
			t.Fatal(err)
		}
	}
}

func workloadQuarantineObject(t *testing.T, c client.Client, deploymentName, workloadUID, namespace, runName, runUID string) *validationv1alpha1.TargetQuarantine {
	t.Helper()
	namespaceObject := &corev1.Namespace{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: namespace}, namespaceObject); err != nil {
		t.Fatal(err)
	}
	return &validationv1alpha1.TargetQuarantine{
		ObjectMeta: metav1.ObjectMeta{
			Name: workloadQuarantineKey(workloadUID).Name,
			Labels: map[string]string{
				"kimera.dev/quarantine-target":        "w",
				"kimera.dev/quarantine-namespace-uid": string(namespaceObject.UID),
			},
		},
		Spec: validationv1alpha1.TargetQuarantineSpec{
			Target: validationv1alpha1.QuarantineTarget{Workload: &validationv1alpha1.QuarantineWorkloadTarget{
				Kind: "Deployment", Name: deploymentName, UID: workloadUID, Namespace: namespace, NamespaceUID: string(namespaceObject.UID),
			}},
			RunRef:       validationv1alpha1.QuarantineRunRef{Name: runName, UID: runUID},
			FailureClass: validationv1alpha1.QuarantineFailureForeignReplacement,
			Reason:       "foreign replacement evidence",
		},
	}
}

func namespaceQuarantineObject(namespace, namespaceUID, runName, runUID string) *validationv1alpha1.TargetQuarantine {
	return &validationv1alpha1.TargetQuarantine{
		ObjectMeta: metav1.ObjectMeta{
			Name: namespaceQuarantineKey(namespaceUID).Name,
			Labels: map[string]string{
				"kimera.dev/quarantine-target":        "ns",
				"kimera.dev/quarantine-namespace-uid": namespaceUID,
			},
		},
		Spec: validationv1alpha1.TargetQuarantineSpec{
			Target:       validationv1alpha1.QuarantineTarget{Namespace: &validationv1alpha1.QuarantineNamespaceTarget{Name: namespace, UID: namespaceUID}},
			RunRef:       validationv1alpha1.QuarantineRunRef{Name: runName, UID: runUID},
			FailureClass: validationv1alpha1.QuarantineFailureForeignReplacement,
			Reason:       "foreign replacement evidence",
		},
	}
}

func createQuarantine(t *testing.T, c client.Client, quarantine *validationv1alpha1.TargetQuarantine) {
	t.Helper()
	if err := c.Create(context.Background(), quarantine); err != nil {
		t.Fatal(err)
	}
}

func createOwnedGuardLeases(t *testing.T, c client.Client, target validationv1alpha1.RunTarget, h *envReconcileHarness) {
	t.Helper()
	holder := string(h.run.UID)
	for _, namespace := range target.Namespaces {
		identity := managedIdentity(t, h, namespace.Name)
		if len(namespace.Workloads) == 0 {
			lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: namespace.Name, Name: "kimera-tl-ns-" + identity.UID}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}}
			if err := c.Create(context.Background(), lease); err != nil {
				t.Fatal(err)
			}
		}
		for _, workload := range namespace.Workloads {
			lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: namespace.Name, Name: "kimera-tl-w-" + workload.UID}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}}
			if err := c.Create(context.Background(), lease); err != nil {
				t.Fatal(err)
			}
		}
	}
	semaphore := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{Namespace: "kimera-system", Name: "kimera-ms-00"}, Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder}}
	if err := c.Create(context.Background(), semaphore); err != nil {
		t.Fatal(err)
	}
}

func countGuardLeases(t *testing.T, c client.Client) int {
	t.Helper()
	leases := &coordinationv1.LeaseList{}
	if err := c.List(context.Background(), leases); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, lease := range leases.Items {
		if strings.HasPrefix(lease.Name, "kimera-tl-") || strings.HasPrefix(lease.Name, "kimera-ms-") {
			count++
		}
	}
	return count
}

func assertRunWaitsInPreparing(t *testing.T, h *envReconcileHarness) {
	t.Helper()
	for range 2 {
		if err := envReconcile(t, h); err != nil {
			t.Fatal(err)
		}
	}
	if phase := envStoredRun(t, h).Status.Phase; phase != validationv1alpha1.PhasePreparing {
		t.Fatalf("quarantined run phase %s, want Preparing", phase)
	}
	assertNoExecutorEffects(t, h)
	if count := countGuardLeases(t, h.client); count != 0 {
		t.Fatalf("quarantined waiting run holds %d guard leases", count)
	}
}

func createRunLabeledJob(t *testing.T, c client.Client, namespace, name, runUID string) {
	t.Helper()
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Labels: map[string]string{runexec.LabelRunID: runUID}},
		Spec: batchv1.JobSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			Containers:    []corev1.Container{{Name: "probe", Image: "busybox", Command: []string{"true"}}},
		}}},
	}
	if err := c.Create(context.Background(), job); err != nil {
		t.Fatal(err)
	}
}

func TestEnvtestQuarantineAndRecovery(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envtestScheme(t)})
			if err != nil {
				t.Fatal(err)
			}

			t.Run("D-Q1 workload target creates the exact workload quarantine object", func(t *testing.T) {
				// Singular namespace-scope validation makes mixed multi-namespace targets
				// statically invalid in revision 1; the exact-identity proof splits by scope.
				deployment := createLockTargetDeployment(t, c, "target-q1-mixed")
				target := validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{
					{Name: "unguard", Workloads: []validationv1alpha1.WorkloadRef{{Kind: "Deployment", Name: deployment.Name, UID: string(deployment.UID)}}},
				}}
				before := countQuarantines(t, c)
				h := seedManualRecoveryRun(t, c, "run-q1-mixed", target, "CleanupForeignObjectResidual")
				reconcileMRRAssurance(t, h)
				unguard := managedIdentity(t, h, "unguard")

				workload := storedQuarantine(t, c, workloadQuarantineKey(string(deployment.UID)))
				if workload.Spec.Target.Workload == nil || workload.Spec.Target.Workload.Kind != "Deployment" || workload.Spec.Target.Workload.Name != deployment.Name || workload.Spec.Target.Workload.UID != string(deployment.UID) || workload.Spec.Target.Workload.Namespace != "unguard" || workload.Spec.Target.Workload.NamespaceUID != unguard.UID {
					t.Fatalf("workload quarantine identity wrong: %+v", workload.Spec.Target)
				}
				if workload.Spec.RunRef.Name != h.key.Name || workload.Spec.RunRef.UID != string(h.run.UID) || workload.Spec.FailureClass != validationv1alpha1.QuarantineFailureForeignReplacement {
					t.Fatalf("workload quarantine evidence wrong: %+v", workload.Spec)
				}
				if workload.Labels["kimera.dev/quarantine-target"] != "w" || workload.Labels["kimera.dev/quarantine-namespace-uid"] != unguard.UID {
					t.Fatalf("workload quarantine labels wrong: %+v", workload.Labels)
				}
				if workload.Status.ObservedGeneration != workload.Generation || workload.Generation == 0 {
					t.Fatalf("workload quarantine status observedGeneration=%d generation=%d", workload.Status.ObservedGeneration, workload.Generation)
				}
				if countQuarantines(t, c)-before != 1 {
					t.Fatalf("workload target created %d quarantines, want exactly one", countQuarantines(t, c)-before)
				}
			})

			t.Run("D-Q1 namespace target creates the exact namespace quarantine object", func(t *testing.T) {
				target := validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}}}
				before := countQuarantines(t, c)
				h := seedManualRecoveryRun(t, c, "run-q1-ns", target, "CleanupForeignObjectResidual")
				reconcileMRRAssurance(t, h)
				unguard := managedIdentity(t, h, "unguard")
				namespace := storedQuarantine(t, c, namespaceQuarantineKey(unguard.UID))
				if namespace.Spec.Target.Namespace == nil || namespace.Spec.Target.Namespace.Name != "unguard" || namespace.Spec.Target.Namespace.UID != unguard.UID {
					t.Fatalf("namespace quarantine identity wrong: %+v", namespace.Spec.Target)
				}
				if namespace.Status.ObservedGeneration != namespace.Generation || namespace.Generation == 0 {
					t.Fatalf("namespace quarantine status observedGeneration=%d generation=%d", namespace.Status.ObservedGeneration, namespace.Generation)
				}
				if countQuarantines(t, c)-before != 1 {
					t.Fatalf("namespace target created %d quarantines, want exactly one", countQuarantines(t, c)-before)
				}
				// The namespace quarantine key is a production singleton per namespace:
				// later subtests exercise foreign-occupant variants of the same object,
				// so this assurance artifact is released once its evidence is pinned.
				if err := c.Delete(context.Background(), namespace); err != nil {
					t.Fatal(err)
				}
			})

			t.Run("D-Q2 release waits for durable quarantine assurance", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-q2-order")
				target := lockWorkloadTarget(deployment)
				h := seedManualRecoveryRun(t, c, "run-q2-order", target, "CleanupForeignObjectResidual")
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				createOwnedGuardLeases(t, c, target, h)
				injected := false
				var opsMu sync.Mutex
				ops := []string{}
				record := func(operation string) {
					opsMu.Lock()
					defer opsMu.Unlock()
					ops = append(ops, operation)
				}
				wrapped := interceptor.NewClient(c, interceptor.Funcs{
					Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
						if _, ok := obj.(*validationv1alpha1.TargetQuarantine); ok {
							record("create-tq:" + obj.GetName())
							if !injected {
								injected = true
								return fmt.Errorf("injected quarantine create failure")
							}
						}
						return underlying.Create(ctx, obj, opts...)
					},
					Delete: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						if strings.HasPrefix(obj.GetName(), "kimera-tl-") || strings.HasPrefix(obj.GetName(), "kimera-ms-") {
							record("delete-lease:" + obj.GetName())
						}
						return underlying.Delete(ctx, obj, opts...)
					},
				})
				h.reconciler = NewReconciler(ReconcilerDependencies{
					Reader: wrapped, Writer: wrapped, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
					Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
					NewOperationID: h.reconciler.newOperationID,
				})
				if err := envReconcile(t, h); err == nil {
					t.Fatal("injected quarantine write failure was not surfaced")
				}
				if countGuardLeases(t, c) == 0 {
					t.Fatal("failed quarantine assurance released guard infrastructure")
				}
				opsMu.Lock()
				ops = nil
				opsMu.Unlock()
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				storedQuarantine(t, c, workloadQuarantineKey(string(deployment.UID)))
				if countGuardLeases(t, c) != 0 {
					t.Fatal("guard infrastructure remains after successful quarantine assurance")
				}
				opsMu.Lock()
				sequence := append([]string{}, ops...)
				opsMu.Unlock()
				createIndex := semaphoreIndexOf(sequence, "create-tq:")
				deleteIndex := semaphoreIndexOf(sequence, "delete-lease:")
				if createIndex == -1 || deleteIndex == -1 || createIndex > deleteIndex {
					t.Fatalf("quarantine/lease release order wrong: %v", sequence)
				}
			})

			t.Run("D-Q3 exact quarantine scope blocks matching mutation runs", func(t *testing.T) {
				unguard := &corev1.Namespace{}
				if err := c.Get(context.Background(), client.ObjectKey{Name: "unguard"}, unguard); err != nil {
					t.Fatal(err)
				}
				t.Run("workload quarantine blocks workload run", func(t *testing.T) {
					deployment := createLockTargetDeployment(t, c, "target-q3-workload")
					createQuarantine(t, c, workloadQuarantineObject(t, c, deployment.Name, string(deployment.UID), "unguard", "older-run", unrelatedQuarantineRunUID))
					h := newEnvMutationHarness(t, c, "run-q3-workload", string(validationv1alpha1.PhasePreparing), lockWorkloadTarget(deployment))
					assertRunWaitsInPreparing(t, h)
				})
				t.Run("namespace quarantine blocks workload inside namespace", func(t *testing.T) {
					deployment := createLockTargetDeployment(t, c, "target-q3-in-ns")
					createQuarantine(t, c, namespaceQuarantineObject("unguard", string(unguard.UID), "older-run", unrelatedQuarantineRunUID))
					h := newEnvMutationHarness(t, c, "run-q3-in-ns", string(validationv1alpha1.PhasePreparing), lockWorkloadTarget(deployment))
					assertRunWaitsInPreparing(t, h)
					if err := c.Delete(context.Background(), storedQuarantine(t, c, namespaceQuarantineKey(string(unguard.UID)))); err != nil {
						t.Fatal(err)
					}
				})
				t.Run("workload quarantine blocks namespace-scope run", func(t *testing.T) {
					deployment := createLockTargetDeployment(t, c, "target-q3-ns-scope")
					createQuarantine(t, c, workloadQuarantineObject(t, c, deployment.Name, string(deployment.UID), "unguard", "older-run", unrelatedQuarantineRunUID))
					h := newEnvMutationHarness(t, c, "run-q3-ns-scope", string(validationv1alpha1.PhasePreparing), namespaceRunTarget())
					assertRunWaitsInPreparing(t, h)
				})
			})

			t.Run("D-Q4 quarantine evaluation precedes every guard write", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-q4-order")
				createQuarantine(t, c, workloadQuarantineObject(t, c, deployment.Name, string(deployment.UID), "unguard", "older-run", unrelatedQuarantineRunUID))
				h := newEnvMutationHarness(t, c, "run-q4-order", string(validationv1alpha1.PhasePreparing), lockWorkloadTarget(deployment))
				var opsMu sync.Mutex
				guardWrites := 0
				wrapped := interceptor.NewClient(c, interceptor.Funcs{
					Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
						if strings.HasPrefix(obj.GetName(), "kimera-tl-") || strings.HasPrefix(obj.GetName(), "kimera-ms-") {
							opsMu.Lock()
							guardWrites++
							opsMu.Unlock()
						}
						return underlying.Create(ctx, obj, opts...)
					},
					Delete: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						if strings.HasPrefix(obj.GetName(), "kimera-tl-") || strings.HasPrefix(obj.GetName(), "kimera-ms-") {
							opsMu.Lock()
							guardWrites++
							opsMu.Unlock()
						}
						return underlying.Delete(ctx, obj, opts...)
					},
				})
				h.reconciler = NewReconciler(ReconcilerDependencies{
					Reader: wrapped, Writer: wrapped, Config: h.reconciler.config, Registry: h.reconciler.registry, Catalog: h.catalog,
					Preflight: h.reconciler.preflight, Verifier: h.reconciler.approval.verifier, Clock: h.reconciler.clock,
					NewOperationID: h.reconciler.newOperationID,
				})
				for range 2 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
				}
				opsMu.Lock()
				writes := guardWrites
				opsMu.Unlock()
				if writes != 0 {
					t.Fatalf("quarantined run performed %d guard writes before evaluation", writes)
				}
			})

			t.Run("D-Q5 T19 completes as CleanupFailed and lifts only owned quarantine", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-q5-resume")
				target := lockWorkloadTarget(deployment)
				h := seedManualRecoveryRun(t, c, "run-q5-resume", target, "CleanupForeignObjectResidual")
				reconcileMRRAssurance(t, h)
				ownedKey := workloadQuarantineKey(string(deployment.UID))
				storedQuarantine(t, c, ownedKey)
				unrelatedDeployment := createLockTargetDeployment(t, c, "target-q5-unrelated")
				unrelated := workloadQuarantineObject(t, c, unrelatedDeployment.Name, string(unrelatedDeployment.UID), "unguard", "older-run", unrelatedQuarantineRunUID)
				createQuarantine(t, c, unrelated)

				h.advance(11 * time.Minute)
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				stored := envStoredRun(t, h)
				if stored.Status.Phase != validationv1alpha1.PhaseCleaning {
					t.Fatalf("resumed phase %s, want Cleaning", stored.Status.Phase)
				}
				condition, ok := getCondition(&stored.Status, ConditionCleanupVerified)
				if !ok || condition.Reason != "RecoveryResumed" {
					t.Fatalf("recovery passage evidence missing: %+v", stored.Status.Conditions)
				}
				if countGuardLeases(t, c) == 0 {
					t.Fatal("T19 resumed without re-acquiring guard infrastructure")
				}
				storedQuarantine(t, c, ownedKey)

				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				stored = envStoredRun(t, h)
				if stored.Status.Phase != validationv1alpha1.PhaseCleanupVerified {
					t.Fatalf("post-resume phase %s, want CleanupVerified", stored.Status.Phase)
				}
				assertQuarantineLiftedBeforeLeaseRelease(t, reconcileCompletionDeleteOrder(t, c, h))
				stored = envStoredRun(t, h)
				if stored.Status.Phase != validationv1alpha1.PhaseCompleted || stored.Status.Outcome != validationv1alpha1.OutcomeCleanupFailed {
					t.Fatalf("terminal state phase=%s outcome=%q, want Completed/CleanupFailed", stored.Status.Phase, stored.Status.Outcome)
				}
				if countGuardLeases(t, c) != 0 {
					t.Fatal("completed recovery retained guard infrastructure")
				}
				if err := c.Get(context.Background(), ownedKey, &validationv1alpha1.TargetQuarantine{}); !apierrors.IsNotFound(err) {
					t.Fatalf("owned quarantine was not lifted: %v", err)
				}
				storedQuarantine(t, c, workloadQuarantineKey(string(unrelatedDeployment.UID)))
			})

			t.Run("D-Q5 foreign quarantine blocks originating T19 resume", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-q5-foreign")
				target := lockWorkloadTarget(deployment)
				h := seedManualRecoveryRun(t, c, "run-q5-foreign", target, "CleanupForeignObjectResidual")
				reconcileMRRAssurance(t, h)
				unguard := &corev1.Namespace{}
				if err := c.Get(context.Background(), client.ObjectKey{Name: "unguard"}, unguard); err != nil {
					t.Fatal(err)
				}
				foreign := namespaceQuarantineObject("unguard", string(unguard.UID), "older-run", unrelatedQuarantineRunUID)
				createQuarantine(t, c, foreign)

				h.advance(11 * time.Minute)
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				stored := envStoredRun(t, h)
				if stored.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
					t.Fatalf("foreign-quarantined resume phase %s, want ManualRecoveryRequired", stored.Status.Phase)
				}
				condition, ok := getCondition(&stored.Status, ConditionCleanupVerified)
				if !ok || condition.Reason != "RecoveryQuarantineBlocked" {
					t.Fatalf("foreign quarantine blocking evidence missing: %+v", stored.Status.Conditions)
				}
				if countGuardLeases(t, c) != 0 {
					t.Fatal("foreign-quarantined resume acquired guard infrastructure")
				}

				if err := c.Delete(context.Background(), storedQuarantine(t, c, namespaceQuarantineKey(string(unguard.UID)))); err != nil {
					t.Fatal(err)
				}
				h.advance(11 * time.Minute)
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				stored = envStoredRun(t, h)
				if stored.Status.Phase != validationv1alpha1.PhaseCleaning {
					t.Fatalf("own-quarantine-exempt resume phase %s, want Cleaning", stored.Status.Phase)
				}
				for range 2 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
				}
				if countGuardLeases(t, c) != 0 {
					t.Fatal("completed foreign-quarantine probe retained guard infrastructure")
				}
			})

			t.Run("D-Q5 post-recovery residue re-escalates to manual recovery", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-q5-reescape")
				target := lockWorkloadTarget(deployment)
				h := seedManualRecoveryRun(t, c, "run-q5-reescape", target, "CleanupForeignObjectResidual")
				reconcileMRRAssurance(t, h)
				h.advance(11 * time.Minute)
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				createRunLabeledJob(t, c, "unguard", "q5-residual", string(h.run.UID))
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				stored := envStoredRun(t, h)
				if stored.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
					t.Fatalf("residual post-recovery phase %s, want ManualRecoveryRequired", stored.Status.Phase)
				}
				storedQuarantine(t, c, workloadQuarantineKey(string(deployment.UID)))

				residual := &batchv1.Job{}
				if err := c.Get(context.Background(), client.ObjectKey{Namespace: "unguard", Name: "q5-residual"}, residual); err != nil {
					t.Fatal(err)
				}
				if err := c.Delete(context.Background(), residual, client.PropagationPolicy(metav1.DeletePropagationBackground)); err != nil {
					t.Fatal(err)
				}
				deleted := false
				for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
					probe := &batchv1.Job{}
					err := c.Get(context.Background(), client.ObjectKey{Namespace: "unguard", Name: "q5-residual"}, probe)
					if apierrors.IsNotFound(err) {
						deleted = true
						break
					}
					if err != nil {
						t.Fatal(err)
					}
					time.Sleep(10 * time.Millisecond)
				}
				if !deleted {
					t.Fatal("residual job was not deleted within the probe deadline")
				}
				h.advance(11 * time.Minute)
				phases := []string{}
				for range 3 {
					if err := envReconcile(t, h); err != nil {
						t.Fatal(err)
					}
					phases = append(phases, string(envStoredRun(t, h).Status.Phase))
				}
				storedAfterRecovery := envStoredRun(t, h)
				if phase := storedAfterRecovery.Status.Phase; phase != validationv1alpha1.PhaseCompleted {
					t.Fatalf("re-escalated run did not converge after residue removal: %s phases=%v conditions=%+v", phase, phases, storedAfterRecovery.Status.Conditions)
				}
			})

			t.Run("D-Q5 deletion-pending MRR resumes and releases deletion", func(t *testing.T) {
				deployment := createLockTargetDeployment(t, c, "target-q5-delete")
				target := lockWorkloadTarget(deployment)
				h := seedManualRecoveryRun(t, c, "run-q5-delete", target, "CleanupForeignObjectResidual")
				reconcileMRRAssurance(t, h)
				h.advance(11 * time.Minute)
				stored := envStoredRun(t, h)
				if err := c.Delete(context.Background(), stored); err != nil {
					t.Fatal(err)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				storedAfterResume := envStoredRun(t, h)
				if phase := storedAfterResume.Status.Phase; phase != validationv1alpha1.PhaseCleaning {
					t.Fatalf("deletion-pending resume phase %s, want Cleaning; deletion=%v conditions=%+v", phase, storedAfterResume.DeletionTimestamp != nil, storedAfterResume.Status.Conditions)
				}
				if err := envReconcile(t, h); err != nil {
					t.Fatal(err)
				}
				if phase := envStoredRun(t, h).Status.Phase; phase != validationv1alpha1.PhaseCleanupVerified {
					t.Fatalf("deletion-pending cleanup phase %s, want CleanupVerified", phase)
				}
				assertQuarantineLiftedBeforeLeaseRelease(t, reconcileCompletionDeleteOrder(t, c, h))
				if err := c.Get(context.Background(), h.key, &validationv1alpha1.ValidationRun{}); !apierrors.IsNotFound(err) {
					t.Fatalf("deletion-pending recovered run was not released: %v", err)
				}
			})
		})
	}
}
