package runreconcile

import (
	"context"
	"time"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const pendingApprovalRequeue = 30 * time.Second

func (r *Reconciler) reconcileAccepted(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	recipe, env, err := r.loadRunContext(ctx, run)
	if err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
	}
	if err := validateRunStatic(run, recipe, env); err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
	}
	if _, err := effectiveRunCeilings(run, recipe, r.config); err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionBudgetReserved)
	}
	now := r.clock()
	err = r.writeDecision(ctx, key, TransitionFacts{StaticValid: true}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
		appendPatchCondition(patch, current.Generation, ConditionTargetsVerified, apicommon.ConditionTrue, "StaticValidationPassed", "Static recipe and target validation passed.", now)
		appendPatchCondition(patch, current.Generation, ConditionBudgetReserved, apicommon.ConditionTrue, "BudgetValidated", "Run budget overrides lower the approved ceilings.", now)
	})
	if result, held := suspendedForwardResult(ctx, run, r.clock()); held {
		return result, err
	}
	return reconcileResult{Requeue: true}, err
}

func (r *Reconciler) reconcileAwaitingApproval(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	now := r.clock()
	approvalDeadline := run.CreationTimestamp.Add(r.config.ApprovalAwaitTimeout)
	waitExpired := !now.Before(approvalDeadline)
	recipe, env, err := r.loadRunContext(ctx, run)
	if err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
	}
	if err := validateRunStatic(run, recipe, env); err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
	}
	facts, err := validateApprovalFacts(run, recipe, env, r.config)
	if err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
	}
	if !waitExpired {
		if err := r.preflight.Check(ctx, planAccessRequirements(run, recipe, r.config.OperatorNamespace)); err != nil {
			return r.validationFailureResult(ctx, key, err, ConditionPermissionsVerified)
		}
	}
	// Suspend suppresses exactly one effect here: new nonce consumption. Verification,
	// denial classification and wait-expiry classification are fact assembly and run
	// lifecycle bookkeeping, so they proceed while suspended.
	outcome, err := r.approval.reconcileApprovalMode(ctx, run, facts, approvalConsumptionAllowed(ctx, run, waitExpired))
	if err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionPermissionsVerified)
	}
	if outcome.Denied {
		reason := outcome.Reason
		if reason == "" {
			reason = "ApprovalDenied"
		}
		err := r.writeDecision(ctx, key, TransitionFacts{ApprovalDenied: true}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
			appendPatchCondition(patch, current.Generation, ConditionApprovalVerified, apicommon.ConditionFalse, reason, "Approval verification denied.", now)
		})
		if err == nil && r.events != nil {
			r.events.Eventf(runEventReference(key), nil, "Warning", reason, "VerifyApproval", "Approval verification denied.")
		}
		return reconcileResult{Requeue: true}, err
	}
	if outcome.Satisfied {
		err = r.writeDecision(ctx, key, TransitionFacts{ApprovalSatisfied: true}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
			appendPatchCondition(patch, current.Generation, ConditionApprovalVerified, apicommon.ConditionTrue, "ConsumptionVerified", "Approval consumption verified.", now)
			appendPatchCondition(patch, current.Generation, ConditionPermissionsVerified, apicommon.ConditionTrue, "PreflightAllowed", "Exact permission preflights passed.", now)
		})
		if result, held := suspendedForwardResult(ctx, run, r.clock()); held {
			return result, err
		}
		return reconcileResult{Requeue: true}, err
	}
	if waitExpired {
		return reconcileResult{Requeue: true}, r.writeDecision(ctx, key, TransitionFacts{ApprovalWaitExpired: true}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
			appendPatchCondition(patch, current.Generation, ConditionApprovalVerified, apicommon.ConditionFalse, "ApprovalWaitExpired", "The approval wait expired before consumption.", now)
		})
	}
	remaining := approvalDeadline.Sub(now)
	if remaining <= 0 || remaining > pendingApprovalRequeue {
		remaining = pendingApprovalRequeue
	}
	return reconcileResult{RequeueAfter: remaining}, nil
}

func (r *Reconciler) reconcilePreparing(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	recipe, env, err := r.loadRunContext(ctx, run)
	if err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
	}
	if _, err := validateRunPreparation(run, recipe, env, r.config, r.registry); err != nil {
		return r.validationFailureResult(ctx, key, err, preparationCondition(err))
	}
	if err := VerifyPinnedTargets(ctx, r.reader, run.Spec.Target); err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
	}
	if err := r.preflight.Check(ctx, planAccessRequirements(run, recipe, r.config.OperatorNamespace)); err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionPermissionsVerified)
	}
	mutationRun := mutationClassified(recipe)
	if mutationRun {
		lockSet, err := runcontrol.TargetLockSet(run.Spec.Target, r.config.ManagedNamespaces)
		if err != nil {
			return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
		}
		blocked, err := r.quarantine.Blocks(ctx, run.Spec.Target, r.config.ManagedNamespaces)
		if err != nil {
			return reconcileResult{}, err
		}
		if blocked {
			return reconcileResult{RequeueAfter: runcontrol.TargetLockBackoff(string(run.UID))}, nil
		}
		acquisition, err := r.acquireGuardInfrastructure(ctx, key, run, lockSet)
		if err != nil {
			return reconcileResult{}, err
		}
		if !acquisition.Held {
			return reconcileResult{RequeueAfter: runcontrol.TargetLockBackoff(string(run.UID))}, nil
		}
	}
	now := r.clock()
	err = r.writeDecision(ctx, key, TransitionFacts{PreparationReady: true}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
		appendPatchCondition(patch, current.Generation, ConditionTargetsVerified, apicommon.ConditionTrue, "TargetsPinned", "Environment and pinned target identity verified.", now)
		appendPatchCondition(patch, current.Generation, ConditionBudgetReserved, apicommon.ConditionTrue, "BudgetReserved", "Effective run budget is within the approved ceilings.", now)
		if mutationRun {
			appendPatchCondition(patch, current.Generation, ConditionTargetLocked, apicommon.ConditionTrue, "TargetLocksAcquired", "The complete target lock set is held.", now)
		}
	})
	if result, held := suspendedForwardResult(ctx, run, r.clock()); held {
		return result, err
	}
	return reconcileResult{Requeue: true}, err
}

func preparationCondition(err error) string {
	if validation, ok := err.(*validationFailure); ok {
		switch validation.Reason {
		case "BudgetExceedsRecipe", "ReceiptsExceedResidualReserve":
			return ConditionBudgetReserved
		case "OperationTypeUnregistered", "RecipeOperationMissing", "OperationDigestDuplicate":
			return ConditionExecutionComplete
		}
	}
	return ConditionTargetsVerified
}

func mutationClassified(recipe *validationv1alpha1.ValidationRecipe) bool {
	return recipe.Spec.Risk != "read_only"
}

func effectiveMutationSlots(value uint32) uint32 {
	if value == 0 {
		return 1
	}
	return value
}

func approvalConsumptionAllowed(ctx context.Context, run *validationv1alpha1.ValidationRun, waitExpired bool) bool {
	return !waitExpired && !run.Spec.Suspend && !emergencySuspendActive(ctx)
}

func planAccessRequirements(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe, operatorNamespace string) []AccessRequirement {
	requirements := []AccessRequirement{}
	for _, namespace := range run.Spec.Target.Namespaces {
		for _, entry := range []struct {
			group    string
			resource string
		}{
			{"batch", "jobs"},
			{"", "pods"},
		} {
			for _, verb := range []string{"get", "list", "watch", "create", "delete"} {
				requirements = append(requirements, AccessRequirement{Group: entry.group, Resource: entry.resource, Verb: verb, Namespace: namespace.Name})
			}
		}
		requirements = append(requirements, AccessRequirement{Resource: "pods/log", Verb: "get", Namespace: namespace.Name})
	}
	if !mutationClassified(recipe) {
		return requirements
	}
	leaseVerbs := []string{"create", "get", "list", "update", "delete"}
	for _, namespace := range run.Spec.Target.Namespaces {
		for _, verb := range leaseVerbs {
			requirements = append(requirements, AccessRequirement{Group: "coordination.k8s.io", Resource: "leases", Verb: verb, Namespace: namespace.Name})
		}
	}
	for _, verb := range leaseVerbs {
		requirements = append(requirements, AccessRequirement{Group: "coordination.k8s.io", Resource: "leases", Verb: verb, Namespace: operatorNamespace})
	}
	for _, resource := range []string{"targetquarantines", "emergencycontrols"} {
		for _, verb := range []string{"get", "list", "watch"} {
			requirements = append(requirements, AccessRequirement{Group: validationv1alpha1.Group, Resource: resource, Verb: verb})
		}
	}
	return requirements
}

func (r *Reconciler) reconcileObserving(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	entered := r.clock()
	if condition, ok := getCondition(&run.Status, ConditionExecutionComplete); ok {
		if instant, err := time.Parse(time.RFC3339, string(condition.LastTransitionTime)); err == nil {
			entered = instant
		}
	}
	elapsed := r.clock().Sub(entered)
	if elapsed < r.config.ObservationWindow {
		return reconcileResult{RequeueAfter: r.config.ObservationWindow - elapsed}, nil
	}
	now := r.clock()
	return reconcileResult{Requeue: true}, r.writeDecision(ctx, key, TransitionFacts{ObservationFinished: true}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
		appendPatchCondition(patch, current.Generation, ConditionEvidenceComplete, apicommon.ConditionFalse, "EvidenceIncomplete", "Required evidence was incomplete at the bounded observation window; evidence interpretation is INCONCLUSIVE.", now)
	})
}
