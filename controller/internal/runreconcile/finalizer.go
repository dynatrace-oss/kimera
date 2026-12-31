package runreconcile

import (
	"context"
	"errors"
	"fmt"
	"slices"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

const finalizerUpdateConflicts = 8

var errFinalizerConflictExhausted = errors.New("validationrun finalizer conflict retry budget exhausted")

func hasCleanupFinalizer(run *validationv1alpha1.ValidationRun) bool {
	return slices.Contains(run.Finalizers, validationv1alpha1.RunCleanupFinalizer)
}

func withoutCleanupFinalizer(finalizers []string) []string {
	return slices.DeleteFunc(slices.Clone(finalizers), func(value string) bool {
		return value == validationv1alpha1.RunCleanupFinalizer
	})
}

func runUpdateOperation(key client.ObjectKey) permdeny.Operation {
	return permdeny.Operation{Verb: "update", Group: validationv1alpha1.Group, Resource: "validationruns", Namespace: key.Namespace, Name: key.Name}
}

// ensureCleanupFinalizer establishes the deletion guard before any lifecycle or executor write.
func (r *Reconciler) ensureCleanupFinalizer(ctx context.Context, key client.ObjectKey) error {
	var lastConflict error
	for range finalizerUpdateConflicts {
		current := &validationv1alpha1.ValidationRun{}
		if err := r.reader.Get(ctx, key, current); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("read validationrun before finalizer add: %w", wrapAPIError(err, runGetOperation(key)))
		}
		if current.DeletionTimestamp != nil || hasCleanupFinalizer(current) {
			return nil
		}
		current.Finalizers = append(current.Finalizers, validationv1alpha1.RunCleanupFinalizer)
		err := r.writer.Update(ctx, current)
		if err == nil {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("add validationrun cleanup finalizer: %w", wrapAPIError(err, runUpdateOperation(key)))
		}
		lastConflict = err
	}
	return fmt.Errorf("add validationrun cleanup finalizer: %w: %w", errFinalizerConflictExhausted, lastConflict)
}

// removeCleanupFinalizer removes only the controller's own finalizer with fresh-read conflict retry.
func (r *Reconciler) removeCleanupFinalizer(ctx context.Context, key client.ObjectKey) error {
	var lastConflict error
	for range finalizerUpdateConflicts {
		current := &validationv1alpha1.ValidationRun{}
		if err := r.reader.Get(ctx, key, current); err != nil {
			if apierrors.IsNotFound(err) {
				return nil
			}
			return fmt.Errorf("read validationrun before finalizer removal: %w", wrapAPIError(err, runGetOperation(key)))
		}
		if !hasCleanupFinalizer(current) {
			return nil
		}
		current.Finalizers = withoutCleanupFinalizer(current.Finalizers)
		err := r.writer.Update(ctx, current)
		if err == nil {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("remove validationrun cleanup finalizer: %w", wrapAPIError(err, runUpdateOperation(key)))
		}
		lastConflict = err
	}
	return fmt.Errorf("remove validationrun cleanup finalizer: %w: %w", errFinalizerConflictExhausted, lastConflict)
}

func (r *Reconciler) completeDeletion(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	if err := r.liftOwnedQuarantine(ctx, run); err != nil {
		return reconcileResult{}, err
	}
	if err := r.releaseGuardInfrastructure(ctx, run); err != nil {
		return reconcileResult{}, err
	}
	if err := r.removeCleanupFinalizer(ctx, key); err != nil {
		return reconcileResult{}, err
	}
	return reconcileResult{}, nil
}

// liftOwnedQuarantine skips runs that never executed: they own no quarantine, and the lift
// shape cannot be built for an unmanaged namespace.
func (r *Reconciler) liftOwnedQuarantine(ctx context.Context, run *validationv1alpha1.ValidationRun) error {
	if neverExecuted(&run.Status) {
		return nil
	}
	return r.quarantine.LiftOwned(ctx, run, r.config.ManagedNamespaces)
}

// releaseGuardInfrastructure is the cleanup-proven lock and semaphore release point.
func (r *Reconciler) releaseGuardInfrastructure(ctx context.Context, run *validationv1alpha1.ValidationRun) error {
	lockSet, err := runcontrol.TargetLockSet(run.Spec.Target, r.config.ManagedNamespaces)
	if err != nil {
		return nil
	}
	if err := r.targetLocks.Release(ctx, lockSet, string(run.UID)); err != nil {
		return fmt.Errorf("release target lock set: %w", err)
	}
	if err := r.semaphore.Release(ctx, string(run.UID)); err != nil {
		return fmt.Errorf("release mutation semaphore: %w", err)
	}
	return nil
}
