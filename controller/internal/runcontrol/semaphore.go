package runcontrol

import (
	"context"
	"fmt"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/internal/kubeerr"
)

const (
	SemaphoreLockPrefix = "kimera-ms-"
	MaxMutationSlots    = 16
	lockFormSemaphore   = "ms"
)

// MutationSemaphore owns the cluster-wide mutation slot leases.
type MutationSemaphore struct {
	leases            *TargetLockManager
	operatorNamespace string
}

func NewMutationSemaphore(reader client.Reader, writer client.Client, operatorNamespace string, clock func() time.Time) *MutationSemaphore {
	return &MutationSemaphore{leases: NewTargetLockManager(reader, writer, operatorNamespace, clock), operatorNamespace: operatorNamespace}
}

func SemaphoreSlotName(index int) string {
	return fmt.Sprintf("%s%02d", SemaphoreLockPrefix, index)
}

// Acquire probes configured slots in ascending order and returns after the first held slot.
func (s *MutationSemaphore) Acquire(ctx context.Context, width uint32, runUID string) (LockAcquisition, error) {
	if width == 0 || width > MaxMutationSlots {
		return LockAcquisition{}, fmt.Errorf("acquire mutation semaphore: width %d outside 1..%d", width, MaxMutationSlots)
	}
	for index := 0; index < int(width); index++ {
		name := SemaphoreSlotName(index)
		slot := TargetLock{Namespace: s.operatorNamespace, Name: name, Form: lockFormSemaphore, TargetUID: name}
		attempt, err := s.leases.acquireOne(ctx, slot, runUID)
		if err != nil {
			return LockAcquisition{}, err
		}
		if attempt.held {
			return LockAcquisition{Held: true}, nil
		}
		if attempt.reason == LockWaitForeign {
			return LockAcquisition{Held: false, Reason: LockWaitForeign}, nil
		}
	}
	return LockAcquisition{Held: false, Reason: LockWaitContended}, nil
}

// Release removes every semaphore slot held by the run, including slots outside the current width.
func (s *MutationSemaphore) Release(ctx context.Context, runUID string) error {
	leases := &coordinationv1.LeaseList{}
	if err := s.leases.reader.List(ctx, leases, client.InNamespace(s.operatorNamespace)); err != nil {
		return fmt.Errorf("list mutation semaphore slots: %w", kubeerr.Wrap(err, leaseOperation("list", s.operatorNamespace, "")))
	}
	for index := range leases.Items {
		lease := &leases.Items[index]
		if !strings.HasPrefix(lease.Name, SemaphoreLockPrefix) || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != runUID {
			continue
		}
		if err := s.leases.deleteLease(ctx, lease); err != nil {
			return fmt.Errorf("release mutation semaphore slot %s: %w", lease.Name, err)
		}
	}
	return nil
}
