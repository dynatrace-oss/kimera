package runcontrol

import (
	"context"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

func semaphoreTestManager(t *testing.T, objects ...client.Object) (*MutationSemaphore, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(lockTestScheme(t)).WithObjects(objects...).Build()
	return NewMutationSemaphore(c, c, "kimera-system", func() time.Time { return time.Unix(100, 0) }), c
}

func TestMutationSemaphoreRejectsInvalidWidth(t *testing.T) {
	manager, _ := semaphoreTestManager(t)
	for _, width := range []uint32{0, MaxMutationSlots + 1} {
		if _, err := manager.Acquire(context.Background(), width, lockTestRunUID); err == nil {
			t.Fatalf("width %d accepted", width)
		}
	}
}

func TestMutationSemaphoreWidthOneContends(t *testing.T) {
	existing := holderLease("kimera-system", SemaphoreSlotName(0), lockTestOtherUID)
	manager, _ := semaphoreTestManager(t, existing, holderRun(lockTestOtherUID, validationv1alpha1.PhaseExecuting))
	acquisition, err := manager.Acquire(context.Background(), 1, lockTestRunUID)
	if err != nil {
		t.Fatal(err)
	}
	if acquisition.Held || acquisition.Reason != LockWaitContended {
		t.Fatalf("width-one acquisition %+v, want contention", acquisition)
	}
}

func TestMutationSemaphoreProbesAscendingSlots(t *testing.T) {
	existing := holderLease("kimera-system", SemaphoreSlotName(0), lockTestOtherUID)
	manager, c := semaphoreTestManager(t, existing, holderRun(lockTestOtherUID, validationv1alpha1.PhaseExecuting))
	acquisition, err := manager.Acquire(context.Background(), 2, lockTestRunUID)
	if err != nil || !acquisition.Held {
		t.Fatalf("width-two acquisition %+v err=%v", acquisition, err)
	}
	lease := readLockLease(t, c, client.ObjectKey{Namespace: "kimera-system", Name: SemaphoreSlotName(1)})
	if *lease.Spec.HolderIdentity != lockTestRunUID {
		t.Fatalf("second slot holder %q, want %q", *lease.Spec.HolderIdentity, lockTestRunUID)
	}
	if _, err := manager.Acquire(context.Background(), 0, lockTestRunUID); err == nil {
		t.Fatal("zero width accepted after successful acquisition")
	}
}

func TestMutationSemaphoreReleaseSweepsOnlyOwnedSlots(t *testing.T) {
	ownZero := holderLease("kimera-system", SemaphoreSlotName(0), lockTestRunUID)
	ownReducedWidth := holderLease("kimera-system", SemaphoreSlotName(MaxMutationSlots-1), lockTestRunUID)
	foreign := holderLease("kimera-system", SemaphoreSlotName(1), lockTestOtherUID)
	target := holderLease("kimera-system", WorkloadLockPrefix+lockTestTargetUID, lockTestRunUID)
	manager, c := semaphoreTestManager(t, ownZero, ownReducedWidth, foreign, target)
	if err := manager.Release(context.Background(), lockTestRunUID); err != nil {
		t.Fatal(err)
	}
	probe := &coordinationv1.Lease{}
	for _, key := range []client.ObjectKey{
		{Namespace: "kimera-system", Name: ownZero.Name},
		{Namespace: "kimera-system", Name: ownReducedWidth.Name},
	} {
		if err := c.Get(context.Background(), key, probe); err == nil {
			t.Fatalf("owned semaphore slot %s remains", key.Name)
		}
	}
	for _, key := range []client.ObjectKey{
		{Namespace: "kimera-system", Name: foreign.Name},
		{Namespace: "kimera-system", Name: target.Name},
	} {
		if err := c.Get(context.Background(), key, probe); err != nil {
			t.Fatalf("non-semaphore or foreign lease %s was touched: %v", key.Name, err)
		}
	}
}
