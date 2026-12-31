package planreconcile

import (
	"time"

	v1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
)

// RetainedChange is the lab exception that keeps a verified change applied.
// It counts only when every field is set.
type RetainedChange struct {
	Owner             string
	ExpiresAt         time.Time
	RecoveryProcedure string
}

func (r RetainedChange) complete() bool {
	return r.Owner != "" && !r.ExpiresAt.IsZero() && r.RecoveryProcedure != ""
}

// PlanFacts is the input to EvaluatePlanTransition. Lab and RetainedChange are not on the
// plan type, so they are defined here.
type PlanFacts struct {
	Phase v1alpha1.PlanPhase
	// HasApprovalRef reports spec.approvalRef is set. Empty means propose-only.
	HasApprovalRef bool
	// ApprovalVerified is set only after the receipt verifier accepts the receipt.
	ApprovalVerified   bool
	Lab                bool
	ExecutionFinished  bool
	DirectChangeFailed bool
	Result             v1alpha1.RemediationResult
	Retained           RetainedChange
	RevertDone         bool
	RevertFailed       bool
}

// PlanStep is one transition result. Revert asks the caller to apply the rollback material
// while Phase stays Verifying, because PlanPhase has no revert phase.
type PlanStep struct {
	Phase  v1alpha1.PlanPhase
	Revert bool
}

// EvaluatePlanTransition is the pure remediation phase table. It performs no I/O.
func EvaluatePlanTransition(f PlanFacts) PlanStep {
	switch f.Phase {
	case "", v1alpha1.PlanPhaseAccepted:
		return PlanStep{Phase: v1alpha1.PlanPhaseAwaitingApproval}
	case v1alpha1.PlanPhaseAwaitingApproval:
		if f.HasApprovalRef && f.ApprovalVerified {
			return PlanStep{Phase: v1alpha1.PlanPhaseExecuting}
		}
		return PlanStep{Phase: v1alpha1.PlanPhaseAwaitingApproval}
	case v1alpha1.PlanPhaseExecuting:
		if f.RevertFailed {
			return PlanStep{Phase: v1alpha1.PlanPhaseManualRecoveryRequired}
		}
		if f.DirectChangeFailed {
			return PlanStep{Phase: v1alpha1.PlanPhaseVerifying, Revert: true}
		}
		if !f.ExecutionFinished {
			return PlanStep{Phase: v1alpha1.PlanPhaseExecuting}
		}
		return PlanStep{Phase: v1alpha1.PlanPhaseVerifying}
	case v1alpha1.PlanPhaseVerifying:
		if f.RevertFailed {
			return PlanStep{Phase: v1alpha1.PlanPhaseManualRecoveryRequired}
		}
		if needsRevert(f) {
			if f.RevertDone {
				return PlanStep{Phase: v1alpha1.PlanPhaseCompleted}
			}
			return PlanStep{Phase: v1alpha1.PlanPhaseVerifying, Revert: true}
		}
		if f.Result == v1alpha1.RemediationVerified {
			return PlanStep{Phase: v1alpha1.PlanPhaseCompleted}
		}
		return PlanStep{Phase: v1alpha1.PlanPhaseVerifying}
	default:
		return PlanStep{Phase: f.Phase}
	}
}

// needsRevert covers failed, ineffective and regressive changes, and lab VERIFIED runs.
func needsRevert(f PlanFacts) bool {
	switch {
	case f.DirectChangeFailed:
		return true
	case f.Result == v1alpha1.RemediationIneffective, f.Result == v1alpha1.RemediationRegressed:
		return true
	case f.Result == v1alpha1.RemediationVerified && f.Lab:
		return !f.Retained.complete()
	default:
		return false
	}
}
