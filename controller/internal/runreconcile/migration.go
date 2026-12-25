package runreconcile

import (
	"context"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

// exactPassageReasons are the only composed forms the post-005D cleanup-reason chokepoint can
// emit. The migration compares these constants exactly and never matches substrings.
var exactPassageReasons = map[string]bool{
	"RecoveryResumed":                    true,
	"RecoveryResumedCleanupRetryPending": true,
	"RecoveryResumedCleanupUndetermined": true,
	"RecoveryResumedPostCleanupUnproven": true,
}

// legacyCleanupFailureReasons maps exact unprefixed legacy base reasons to structural reasons.
var legacyCleanupFailureReasons = map[string]validationv1alpha1.CleanupFailureReason{
	"CleanupForeignObjectResidual":     validationv1alpha1.CleanupFailureForeignObjectResidual,
	"CleanupResidualEvidence":          validationv1alpha1.CleanupFailureResidualEvidenceIncomplete,
	"CleanupExecutorContractViolation": validationv1alpha1.CleanupFailureExecutorContractViolation,
	"CleanupPreparePolicyDenied":       validationv1alpha1.CleanupFailurePreparePolicyDenied,
	"CleanupPrepareDefinite":           validationv1alpha1.CleanupFailurePrepareDefinite,
	"CleanupRetryPending":              validationv1alpha1.CleanupFailureProofRetryExhausted,
	"CleanupUndetermined":              validationv1alpha1.CleanupFailureDanglingIntentObservationUnknown,
	"PostCleanupReceiptRegression":     validationv1alpha1.CleanupFailurePostCleanupReceiptRegression,
	"PostCleanupPinnedTargetDrift":     validationv1alpha1.CleanupFailurePostCleanupPinnedTargetDrift,
	"PostCleanupResidue":               validationv1alpha1.CleanupFailurePostCleanupResidue,
	"PostCleanupUnproven":              validationv1alpha1.CleanupFailurePostCleanupProofUnproven,
}

// exactPassageEvidence reports the exact post-recovery Cleaning passage proof.
func exactPassageEvidence(status *validationv1alpha1.ValidationRunStatus) bool {
	condition, ok := getCondition(status, ConditionCleanupVerified)
	return ok && exactPassageReasons[condition.Reason]
}

// legacyProofOutcome extracts the encoded outcome of an exact CleanupComplete<Outcome> proof.
func legacyProofOutcome(reason string) (validationv1alpha1.RunOutcome, bool) {
	if !strings.HasPrefix(reason, cleanupCompleteReasonPrefix) {
		return "", false
	}
	outcome := validationv1alpha1.RunOutcome(strings.TrimPrefix(reason, cleanupCompleteReasonPrefix))
	if knownOutcome(outcome) {
		return outcome, true
	}
	return "", false
}

// legacyApprovalDenialReasons is the exact closed inventory of legacy machine-owned approval
// denial reasons: the direct denial call sites in approval.go, the verifier sentinel mapping
// and the generic ApprovalDenied fallback. ApprovalWaitExpired is wait-expiry bookkeeping,
// never denial evidence, and no unlisted, malformed or substring form maps.
var legacyApprovalDenialReasons = map[string]bool{
	"NonceConsumptionMismatch": true, "NonceConsumed": true, "ReceiptRevoked": true, "NonceRecordForeign": true,
	"ApprovalDenied":   true,
	"MalformedReceipt": true, "UnknownKey": true, "RevokedKey": true, "KeyOutsideValidity": true,
	"InvalidSignature": true, "IssuerMismatch": true, "AudienceMismatch": true, "NotYetValid": true,
	"Expired": true, "NonceStateUnverifiable": true, "ClusterMismatch": true, "NamespaceMismatch": true,
	"TargetMismatch": true, "RecipeDigestMismatch": true, "PlanDigestMismatch": true,
	"InsufficientRisk": true, "BudgetExceedsCeiling": true,
}

// legacyTerminalCause scans the stored condition array in order and returns the first exact
// terminal-cause mapping. No unlisted, empty, malformed or substring form maps.
func legacyTerminalCause(status *validationv1alpha1.ValidationRunStatus) validationv1alpha1.TerminalCause {
	for _, condition := range status.Conditions {
		if condition.Status != apicommon.ConditionFalse || condition.Reason == "" {
			continue
		}
		switch condition.Type {
		case ConditionApprovalVerified:
			if legacyApprovalDenialReasons[condition.Reason] {
				return validationv1alpha1.TerminalCauseApprovalDenial
			}
		case ConditionTargetsVerified, ConditionBudgetReserved:
			if cause, ok := validationReasonCause(condition.Reason); ok {
				return cause
			}
		case ConditionExecutionComplete:
			if condition.Reason == "OperationTypeUnregistered" {
				return validationv1alpha1.TerminalCauseValidationFailure
			}
			switch condition.Reason {
			case "OperationFailed", "ReceiptStateUnknown", "ExecutorContractViolation", "PolicyDenied", "OperationPlanInvalid",
				"TargetNamespaceAbsent", "AppliedObjectAbsent", "ForeignObject", "ObservationDefinite", "ObservationUndetermined",
				"OperationOutputUnjournaled", "ResultHandleInvalid":
				return validationv1alpha1.TerminalCauseExecutionFailure
			}
		case ConditionCleanupVerified:
			if _, ok := legacyCleanupFailureReasons[condition.Reason]; ok {
				switch condition.Reason {
				case "CleanupExecutorContractViolation", "CleanupPreparePolicyDenied", "CleanupPrepareDefinite",
					"CleanupForeignObjectResidual", "CleanupResidualEvidence", "PostCleanupReceiptRegression",
					"PostCleanupPinnedTargetDrift", "PostCleanupResidue":
					return validationv1alpha1.TerminalCauseExecutionFailure
				}
			}
		}
	}
	return ""
}

// migrationFacts computes the bounded upgrade backfill for one pre-upgrade object. Empty
// values mean no write. The rules are the exact contract items 1 through 7.
func migrationFacts(status *validationv1alpha1.ValidationRunStatus) (validationv1alpha1.TerminalCause, validationv1alpha1.RunOutcome, *validationv1alpha1.CleanupFailureFact) {
	phase := status.Phase
	if phase == validationv1alpha1.PhaseCompleted {
		return "", "", nil
	}
	passage := phase == validationv1alpha1.PhaseManualRecoveryRequired ||
		(phase == validationv1alpha1.PhaseCleaning && exactPassageEvidence(status))

	var outcome validationv1alpha1.RunOutcome
	if status.FixedCompletionOutcome == "" {
		switch {
		case passage:
			outcome = validationv1alpha1.OutcomeCleanupFailed
		case phase == validationv1alpha1.PhaseCleanupVerified:
			condition, ok := getCondition(status, ConditionCleanupVerified)
			var legacy validationv1alpha1.RunOutcome
			exact := false
			if ok && condition.Status == apicommon.ConditionTrue {
				legacy, exact = legacyProofOutcome(condition.Reason)
			}
			if exact {
				outcome = legacy
			} else {
				outcome = validationv1alpha1.OutcomeCleanupFailed
			}
		}
	}

	var cause validationv1alpha1.TerminalCause
	if status.TerminalCause == "" {
		cause = legacyTerminalCause(status)
		if cause == "" {
			passageFailure := passage
			if !passageFailure && phase == validationv1alpha1.PhaseCleanupVerified {
				if condition, ok := getCondition(status, ConditionCleanupVerified); ok && condition.Status == apicommon.ConditionTrue {
					if proof, exact := legacyProofOutcome(condition.Reason); exact && proof == validationv1alpha1.OutcomeCleanupFailed {
						passageFailure = true
					}
				}
			}
			if passageFailure {
				cause = validationv1alpha1.TerminalCauseExecutionFailure
			}
		}
	}

	var failure *validationv1alpha1.CleanupFailureFact
	if status.CleanupFailure == nil && passage {
		reason := validationv1alpha1.CleanupFailureLegacyEvidenceUnmapped
		if condition, ok := getCondition(status, ConditionCleanupVerified); ok {
			if mapped, exact := legacyCleanupFailureReasons[condition.Reason]; exact {
				reason = mapped
			}
		}
		failure = cleanupFailureFactFor(reason)
	}
	return cause, outcome, failure
}

// migrateTerminalEvidence applies the bounded upgrade migration immediately after the initial
// fresh-object read. It writes at most one patch and reports whether a write committed; the
// caller requeues without consuming another lifecycle fact in that pass.
func (r *Reconciler) migrateTerminalEvidence(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (bool, error) {
	cause, outcome, failure := migrationFacts(&run.Status)
	if cause == "" && outcome == "" && failure == nil {
		return false, nil
	}
	err := r.status.ApplyPatch(ctx, key, func(fresh *validationv1alpha1.ValidationRun) (RunStatusPatch, error) {
		freshCause, freshOutcome, freshFailure := migrationFacts(&fresh.Status)
		patch := RunStatusPatch{}
		if freshCause != "" {
			cause := freshCause
			patch.TerminalCause = &cause
		}
		if freshOutcome != "" {
			outcome := freshOutcome
			patch.FixedCompletionOutcome = &outcome
		}
		if freshFailure != nil {
			patch.CleanupFailure = freshFailure
		}
		return patch, nil
	})
	if err != nil {
		return false, err
	}
	return true, nil
}
