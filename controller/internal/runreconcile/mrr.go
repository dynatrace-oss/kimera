package runreconcile

import (
	"context"
	"fmt"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
)

const defaultRecoveryResumeInterval = 10 * time.Minute

func effectiveRecoveryResumeInterval(value time.Duration) time.Duration {
	if value == 0 {
		return defaultRecoveryResumeInterval
	}
	return value
}

// quarantineFailureEvidence reads the machine-owned cleanup failure fact. Condition display
// text is never evidence. A missing fact is a legacy-classified evidence state before
// migration and invalid for every new transition: construction fails closed with static text.
func quarantineFailureEvidence(status *validationv1alpha1.ValidationRunStatus) (validationv1alpha1.QuarantineFailureClass, string) {
	if status.CleanupFailure == nil {
		return validationv1alpha1.QuarantineFailureVerificationIncomplete, "verification-incomplete/legacy-evidence-unmapped"
	}
	return status.CleanupFailure.Class, string(status.CleanupFailure.Class) + "/" + string(status.CleanupFailure.Reason)
}

func (r *Reconciler) assureQuarantine(ctx context.Context, run *validationv1alpha1.ValidationRun) error {
	class, reason := quarantineFailureEvidence(&run.Status)
	objects, err := runcontrol.QuarantineObjects(run, r.config.ManagedNamespaces, class, reason)
	if err != nil {
		return fmt.Errorf("build target quarantine set: %w", err)
	}
	if err := r.quarantine.Ensure(ctx, objects); err != nil {
		return err
	}
	return nil
}

// recoveryResumeEligible implements the T19 eligibility scan. A missing cleanup fact, the
// unjournaled-output reason, or any intent-recorded receipt with a nonempty result closes the
// automatic resume path: the receipt result is immutable once filled, so ineligibility from
// durable unjournaled classification is permanent and the post-classification automatic
// resume count is exactly zero.
func recoveryResumeEligible(status *validationv1alpha1.ValidationRunStatus) bool {
	if status.CleanupFailure == nil {
		return false
	}
	if status.CleanupFailure.Reason == validationv1alpha1.CleanupFailureOperationOutputUnjournaled {
		return false
	}
	for _, receipt := range status.Receipts {
		if receipt.State == validationv1alpha1.ReceiptStateIntentRecorded && receipt.Result != "" {
			return false
		}
	}
	return true
}

func recoveryResumeDue(run *validationv1alpha1.ValidationRun, now time.Time, interval time.Duration) (bool, time.Duration) {
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok {
		return true, 0
	}
	last, err := time.Parse(time.RFC3339, string(condition.LastTransitionTime))
	if err != nil {
		return false, interval
	}
	elapsed := now.Sub(last)
	if elapsed >= interval {
		return true, 0
	}
	return false, interval - elapsed
}

// reconcileManualRecovery converges quarantine assurance, release, and the interval-gated T19 resume.
func (r *Reconciler) reconcileManualRecovery(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	if err := r.assureQuarantine(ctx, run); err != nil {
		return reconcileResult{}, err
	}
	if !recoveryResumeEligible(&run.Status) {
		// An ineligible run receives no resume write, no transition into Cleaning and no timed
		// resume requeue in this evaluation. Quarantine stays in force; operator action or the
		// explicit break-glass path is required.
		if err := r.releaseGuardInfrastructure(ctx, run); err != nil {
			return reconcileResult{}, err
		}
		return reconcileResult{}, nil
	}
	interval := effectiveRecoveryResumeInterval(r.config.RecoveryResumeInterval)
	due, remaining := recoveryResumeDue(run, r.clock(), interval)
	if !due {
		if err := r.releaseGuardInfrastructure(ctx, run); err != nil {
			return reconcileResult{}, err
		}
		return reconcileResult{RequeueAfter: remaining}, nil
	}
	blocked, err := r.quarantine.BlocksExceptRun(ctx, run.Spec.Target, r.config.ManagedNamespaces, string(run.UID))
	if err != nil {
		return reconcileResult{}, err
	}
	if blocked {
		if err := r.releaseGuardInfrastructure(ctx, run); err != nil {
			return reconcileResult{}, err
		}
		if err := r.writePhaseCondition(ctx, key, ConditionCleanupVerified, apicommon.ConditionUnknown, "RecoveryQuarantineBlocked", "Recovery cannot resume while quarantine owned by another run blocks the target."); err != nil {
			return reconcileResult{}, err
		}
		return reconcileResult{RequeueAfter: interval}, nil
	}

	recipe, err := r.loadRecipe(ctx, run)
	if err != nil {
		return reconcileResult{}, fmt.Errorf("load recovery recipe context: %w", err)
	}
	if mutationClassified(recipe) {
		lockSet, err := runcontrol.TargetLockSet(run.Spec.Target, r.config.ManagedNamespaces)
		if err != nil {
			return reconcileResult{}, fmt.Errorf("build recovery target lock set: %w", err)
		}
		acquisition, err := r.acquireGuardInfrastructure(ctx, key, run, lockSet)
		if err != nil {
			return reconcileResult{}, err
		}
		if !acquisition.Held {
			if err := r.writePhaseCondition(ctx, key, ConditionCleanupVerified, apicommon.ConditionUnknown, "RecoveryAcquisitionPending", "Recovery cannot resume until the complete guard set is held."); err != nil {
				return reconcileResult{}, err
			}
			return reconcileResult{RequeueAfter: interval}, nil
		}
	}
	now := r.clock()
	return reconcileResult{Requeue: true}, r.writeDecision(ctx, key, TransitionFacts{RecoveryResumeRequested: true}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
		appendPatchCondition(patch, current.Generation, ConditionCleanupVerified, apicommon.ConditionUnknown, recoveryResumedReason, "Manual recovery cleanup resumed under re-acquired target guards.", now)
	})
}
