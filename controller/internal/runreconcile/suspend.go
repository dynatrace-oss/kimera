package runreconcile

import (
	"context"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

const defaultEmergencyControlName = "global"

type emergencySuspendContextKey struct{}

func emergencyControlName(configured string) string {
	if configured == "" {
		return defaultEmergencyControlName
	}
	return configured
}

func forwardSuspendPhase(phase validationv1alpha1.RunPhase) bool {
	switch phase {
	case validationv1alpha1.PhaseAccepted, validationv1alpha1.PhaseAwaitingApproval, validationv1alpha1.PhasePreparing, validationv1alpha1.PhaseExecuting:
		return true
	default:
		return false
	}
}

func withEmergencySuspendFact(ctx context.Context, active bool) context.Context {
	if !active {
		return ctx
	}
	return context.WithValue(ctx, emergencySuspendContextKey{}, true)
}

func emergencySuspendActive(ctx context.Context) bool {
	active, _ := ctx.Value(emergencySuspendContextKey{}).(bool)
	return active
}

func forwardProgressionSuspended(ctx context.Context, run *validationv1alpha1.ValidationRun) bool {
	return run.Spec.Suspend || emergencySuspendActive(ctx)
}

const suspendedForwardMaxRequeue = 30 * time.Second

// suspendedForwardResult distinguishes a pure suspend hold from cancel, deletion or deadline routing.
func suspendedForwardResult(ctx context.Context, run *validationv1alpha1.ValidationRun, now time.Time) (reconcileResult, bool) {
	if !forwardProgressionSuspended(ctx, run) || run.Spec.Cancel || run.DeletionTimestamp != nil {
		return reconcileResult{}, false
	}
	deadline, err := time.Parse(time.RFC3339, string(run.Spec.Deadline))
	if err != nil || !now.Before(deadline) {
		return reconcileResult{}, false
	}
	remaining := deadline.Sub(now)
	if remaining > suspendedForwardMaxRequeue {
		remaining = suspendedForwardMaxRequeue
	}
	return reconcileResult{RequeueAfter: remaining}, true
}

// withEmergencyControlFact resolves the mutation-scoped global suspend fact directly.
func (r *Reconciler) withEmergencyControlFact(ctx context.Context, run *validationv1alpha1.ValidationRun) context.Context {
	if !forwardSuspendPhase(run.Status.Phase) {
		return ctx
	}
	mutation := true
	if recipe, err := r.loadRecipe(ctx, run); err == nil {
		mutation = mutationClassified(recipe)
	}
	if !mutation {
		return ctx
	}
	control := &validationv1alpha1.EmergencyControl{}
	name := emergencyControlName(r.config.EmergencyControlName)
	if err := r.reader.Get(ctx, client.ObjectKey{Name: name}, control); err != nil {
		if r.events != nil {
			r.events.Eventf(runEventReference(client.ObjectKeyFromObject(run)), nil, "Warning", "EmergencyControlUnavailable", "ReadEmergencyControl", "Configured EmergencyControl %q is absent or unreadable; mutation forward progression is denied.", name)
		}
		return withEmergencySuspendFact(ctx, true)
	}
	return withEmergencySuspendFact(ctx, control.Spec.GlobalSuspend)
}
