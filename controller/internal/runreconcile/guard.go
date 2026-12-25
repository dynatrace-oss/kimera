package runreconcile

import (
	"context"
	"errors"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
)

// acquireGuardInfrastructure implements coarse-to-fine acquisition with full release on failure.
func (r *Reconciler) acquireGuardInfrastructure(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, lockSet []runcontrol.TargetLock) (runcontrol.LockAcquisition, error) {
	runUID := string(run.UID)
	semaphoreAcquisition, err := r.semaphore.Acquire(ctx, effectiveMutationSlots(r.config.MutationSlots), runUID)
	if err != nil {
		return runcontrol.LockAcquisition{}, err
	}
	if !semaphoreAcquisition.Held {
		if semaphoreAcquisition.Reason == runcontrol.LockWaitForeign && r.events != nil {
			r.events.Eventf(runEventReference(key), nil, "Warning", string(semaphoreAcquisition.Reason), "AcquireMutationSemaphore", "Foreign semaphore-slot integrity evidence blocks acquisition.")
		}
		return semaphoreAcquisition, nil
	}
	acquisition, err := r.targetLocks.Acquire(ctx, lockSet, runUID)
	if err != nil {
		releaseErr := r.semaphore.Release(ctx, runUID)
		return runcontrol.LockAcquisition{}, errors.Join(err, releaseErr)
	}
	if !acquisition.Held {
		if releaseErr := r.semaphore.Release(ctx, runUID); releaseErr != nil {
			return runcontrol.LockAcquisition{}, fmt.Errorf("release mutation semaphore after target-lock contention: %w", releaseErr)
		}
		if acquisition.Reason == runcontrol.LockWaitForeign && r.events != nil {
			r.events.Eventf(runEventReference(key), nil, "Warning", string(acquisition.Reason), "AcquireTargetLocks", "Foreign target-lock integrity evidence blocks acquisition.")
		}
	}
	return acquisition, nil
}
