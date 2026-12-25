package runcontrol

import (
	"context"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
)

const (
	lockTestRunUID    = "11111111-1111-4111-8111-111111111111"
	lockTestOtherUID  = "22222222-2222-4222-8222-222222222222"
	lockTestTargetUID = "33333333-3333-4333-8333-333333333333"
	lockTestNsUID     = "44444444-4444-4444-8444-444444444444"
)

func lockTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func lockTestSet() []TargetLock {
	return []TargetLock{{Namespace: "unguard", Name: WorkloadLockPrefix + lockTestTargetUID, Form: lockFormWorkload, TargetUID: lockTestTargetUID, NamespaceUID: lockTestNsUID}}
}

func lockTestManager(t *testing.T, objects ...client.Object) (*TargetLockManager, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(lockTestScheme(t)).WithObjects(objects...).Build()
	return NewTargetLockManager(c, c, "kimera-system", func() time.Time { return time.Unix(100, 0) }), c
}

func holderLease(namespace, name, holder string) *coordinationv1.Lease {
	return &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: &holder},
	}
}

func holderRun(uid string, phase validationv1alpha1.RunPhase) *validationv1alpha1.ValidationRun {
	return &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kimera-system", Name: "holder-" + uid[:8], UID: types.UID(uid)},
		Status:     validationv1alpha1.ValidationRunStatus{Phase: phase},
	}
}

func readLockLease(t *testing.T, c client.Client, key client.ObjectKey) *coordinationv1.Lease {
	t.Helper()
	lease := &coordinationv1.Lease{}
	if err := c.Get(context.Background(), key, lease); err != nil {
		t.Fatal(err)
	}
	return lease
}

func TestTargetLockSetShapeAndOrdering(t *testing.T) {
	target := validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{
		{Name: "zeta"},
		{Name: "alpha", Workloads: []validationv1alpha1.WorkloadRef{{UID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}, {UID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}}},
	}}
	set, err := TargetLockSet(target, []operatorconfig.NamespaceIdentity{{Name: "zeta", UID: "zzzzzzzz"}, {Name: "alpha", UID: "aaaaaaaa"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(set) != 3 {
		t.Fatalf("lock count %d, want 3", len(set))
	}
	if set[0].Namespace != "alpha" || set[0].TargetUID != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" || set[1].TargetUID != "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" {
		t.Fatalf("canonical ordering wrong: %+v", set)
	}
	if set[2].Namespace != "zeta" || set[2].Form != lockFormNamespace || set[2].Name != NamespaceLockPrefix+"zzzzzzzz" {
		t.Fatalf("namespace lock wrong: %+v", set[2])
	}
	if _, err := TargetLockSet(target, nil); err == nil {
		t.Fatal("missing namespace identity accepted")
	}
}

func TestTargetLockBackoffBoundsAndDeterminism(t *testing.T) {
	first := TargetLockBackoff(lockTestRunUID)
	if first != TargetLockBackoff(lockTestRunUID) {
		t.Fatal("lock backoff is not deterministic")
	}
	if first < 100*time.Millisecond || first >= 500*time.Millisecond {
		t.Fatalf("lock backoff %s outside bounded range", first)
	}
}

func TestTargetLockAcquireAdoptsOwnLease(t *testing.T) {
	set := lockTestSet()
	existing := holderLease("unguard", set[0].Name, lockTestRunUID)
	manager, c := lockTestManager(t, existing)
	acquisition, err := manager.Acquire(context.Background(), set, lockTestRunUID)
	if err != nil || !acquisition.Held {
		t.Fatalf("own lease adoption failed: %+v err=%v", acquisition, err)
	}
	after := readLockLease(t, c, client.ObjectKey{Namespace: set[0].Namespace, Name: set[0].Name})
	if after.UID != existing.UID {
		t.Fatal("adoption replaced the existing lease object")
	}
}

func TestTargetLockLiveHolderContends(t *testing.T) {
	set := lockTestSet()
	existing := holderLease("unguard", set[0].Name, lockTestOtherUID)
	manager, c := lockTestManager(t, existing, holderRun(lockTestOtherUID, validationv1alpha1.PhaseExecuting))
	acquisition, err := manager.Acquire(context.Background(), set, lockTestRunUID)
	if err != nil {
		t.Fatal(err)
	}
	if acquisition.Held || acquisition.Reason != LockWaitContended {
		t.Fatalf("live holder acquisition %+v, want contention", acquisition)
	}
	after := readLockLease(t, c, client.ObjectKey{Namespace: set[0].Namespace, Name: set[0].Name})
	if *after.Spec.HolderIdentity != lockTestOtherUID {
		t.Fatal("live foreign holder lease was displaced")
	}
}

func TestTargetLockTerminalHolderIsTakenOver(t *testing.T) {
	set := lockTestSet()
	existing := holderLease("unguard", set[0].Name, lockTestOtherUID)
	manager, c := lockTestManager(t, existing, holderRun(lockTestOtherUID, validationv1alpha1.PhaseCompleted))
	acquisition, err := manager.Acquire(context.Background(), set, lockTestRunUID)
	if err != nil || !acquisition.Held {
		t.Fatalf("stale takeover failed: %+v err=%v", acquisition, err)
	}
	after := readLockLease(t, c, client.ObjectKey{Namespace: set[0].Namespace, Name: set[0].Name})
	if *after.Spec.HolderIdentity != lockTestRunUID {
		t.Fatalf("stale takeover did not replace holder safely: %+v", after)
	}
}

func TestTargetLockMalformedHolderBlocksWithoutDelete(t *testing.T) {
	set := lockTestSet()
	malformed := "not-a-run"
	existing := holderLease("unguard", set[0].Name, malformed)
	manager, c := lockTestManager(t, existing)
	acquisition, err := manager.Acquire(context.Background(), set, lockTestRunUID)
	if err != nil {
		t.Fatal(err)
	}
	if acquisition.Held || acquisition.Reason != LockWaitForeign {
		t.Fatalf("malformed holder acquisition %+v, want foreign wait", acquisition)
	}
	after := readLockLease(t, c, client.ObjectKey{Namespace: set[0].Namespace, Name: set[0].Name})
	if *after.Spec.HolderIdentity != malformed {
		t.Fatal("malformed foreign lease was deleted")
	}
}

func TestCrossScopeConflictReleasesCreatedWorkloadLock(t *testing.T) {
	set := lockTestSet()
	namespaceLock := holderLease("unguard", NamespaceLockPrefix+lockTestNsUID, lockTestOtherUID)
	manager, c := lockTestManager(t, namespaceLock, holderRun(lockTestOtherUID, validationv1alpha1.PhaseExecuting))
	acquisition, err := manager.Acquire(context.Background(), set, lockTestRunUID)
	if err != nil {
		t.Fatal(err)
	}
	if acquisition.Held || acquisition.Reason != LockWaitContended {
		t.Fatalf("cross-scope acquisition %+v, want contention", acquisition)
	}
	workloadLease := &coordinationv1.Lease{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: set[0].Namespace, Name: set[0].Name}, workloadLease); err == nil {
		t.Fatal("contended workload lock remained after all-or-nothing backoff")
	}
}

func TestTargetLockReleaseOnlyOwnHolders(t *testing.T) {
	set := lockTestSet()
	own := holderLease("unguard", set[0].Name, lockTestRunUID)
	foreign := holderLease("unguard", "kimera-tl-w-foreign", lockTestOtherUID)
	manager, c := lockTestManager(t, own, foreign)
	if err := manager.Release(context.Background(), set, lockTestRunUID); err != nil {
		t.Fatal(err)
	}
	probe := &coordinationv1.Lease{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: own.Namespace, Name: own.Name}, probe); err == nil {
		t.Fatal("own lock was not released")
	}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: foreign.Namespace, Name: foreign.Name}, probe); err != nil {
		t.Fatalf("foreign lock was touched: %v", err)
	}
}
