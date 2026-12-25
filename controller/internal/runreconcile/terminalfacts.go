package runreconcile

import (
	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

func knownTerminalCause(cause validationv1alpha1.TerminalCause) bool {
	switch cause {
	case validationv1alpha1.TerminalCauseValidationFailure,
		validationv1alpha1.TerminalCauseApprovalDenial,
		validationv1alpha1.TerminalCausePreparationFailure,
		validationv1alpha1.TerminalCauseBudgetFailure,
		validationv1alpha1.TerminalCauseExecutionFailure:
		return true
	default:
		return false
	}
}

// validationReasonCause is the exact closed reason-to-cause table. An unmapped reason returns
// false; the conformance enumeration proves every terminal-capable reason appears exactly once.
func validationReasonCause(reason string) (validationv1alpha1.TerminalCause, bool) {
	switch reason {
	case "DeadlineMalformed", "OperationDigestDuplicate", "OperationTypeUnregistered", "RecipeOperationMissing",
		"NamespaceNotEligible", "ScopeTargetMismatch", "TargetKindUnsupported", "RecipeSpecInvalid", "OperationParameterInvalid":
		return validationv1alpha1.TerminalCauseValidationFailure, true
	case "RecipeUnavailable", "RecipeDigestMismatch", "ClusterIdentityUnavailable", "ClusterIdentityMismatch",
		"NamespaceNotManaged", "NamespaceMissing", "NamespaceIdentityMismatch", "TargetDrift":
		return validationv1alpha1.TerminalCausePreparationFailure, true
	case "BudgetExceedsRecipe", "RecipeBudgetMissing", "ReceiptsExceedResidualReserve", "RecipeBudgetExceeded":
		return validationv1alpha1.TerminalCauseBudgetFailure, true
	case "TargetNamespaceAbsent":
		return validationv1alpha1.TerminalCauseExecutionFailure, true
	default:
		return "", false
	}
}

// cleanupFailureClass is the fixed class mapping of the cleanup-fact contract.
func cleanupFailureClass(reason validationv1alpha1.CleanupFailureReason) (validationv1alpha1.QuarantineFailureClass, bool) {
	switch reason {
	case validationv1alpha1.CleanupFailureForeignObjectResidual:
		return "foreign-replacement", true
	case validationv1alpha1.CleanupFailurePostCleanupPinnedTargetDrift:
		return "precondition-mismatch", true
	case validationv1alpha1.CleanupFailureProofRetryExhausted,
		validationv1alpha1.CleanupFailureDanglingIntentObservationUnknown,
		validationv1alpha1.CleanupFailureOperationOutputUnjournaled,
		validationv1alpha1.CleanupFailurePostCleanupProofUnproven:
		return "observation-undetermined", true
	case validationv1alpha1.CleanupFailureResidualEvidenceIncomplete,
		validationv1alpha1.CleanupFailureExecutorContractViolation,
		validationv1alpha1.CleanupFailurePreparePolicyDenied,
		validationv1alpha1.CleanupFailurePrepareDefinite,
		validationv1alpha1.CleanupFailurePostCleanupReceiptRegression,
		validationv1alpha1.CleanupFailurePostCleanupResidue,
		validationv1alpha1.CleanupFailureUnknownPhase,
		validationv1alpha1.CleanupFailureLegacyEvidenceUnmapped:
		return "verification-incomplete", true
	default:
		return "", false
	}
}

func knownCleanupFailure(fact *validationv1alpha1.CleanupFailureFact) bool {
	if fact == nil {
		return false
	}
	class, ok := cleanupFailureClass(fact.Reason)
	return ok && class == fact.Class
}

// cleanupFailureFactFor constructs the consistent typed fact for one structural reason.
func cleanupFailureFactFor(reason validationv1alpha1.CleanupFailureReason) *validationv1alpha1.CleanupFailureFact {
	class, ok := cleanupFailureClass(reason)
	if !ok {
		return nil
	}
	return &validationv1alpha1.CleanupFailureFact{Class: class, Reason: reason}
}

// evidenceOutcomeFailureWeight reads the durable inconclusive-evidence fact: interpretation
// of a validation run whose evidence chain is incomplete can never claim success, so the
// fact weights exactly like terminal failure in outcome derivation while never writing a
// terminal cause. Only the concluded False/EvidenceIncomplete condition weights; absent or
// pending evidence is operational, as with cancellation mid-observation.
func evidenceOutcomeFailureWeight(status validationv1alpha1.ValidationRunStatus) bool {
	condition, ok := getCondition(&status, ConditionEvidenceComplete)
	return ok && condition.Status == apicommon.ConditionFalse && condition.Reason == "EvidenceIncomplete"
}

// fixedOutcomeDerivation implements the exact precedence at the cleanup-proof instant:
// failure outranks deadline, deadline outranks cancellation and approval expiry. The
// inconclusive-evidence weight is failure-class: a run whose evidence chain cannot be
// validated never completes as a success, while the fact never writes a terminal cause.
func fixedOutcomeDerivation(terminalCause validationv1alpha1.TerminalCause, deadlinePassed, cancelOrExpiry, evidenceInconclusive bool) validationv1alpha1.RunOutcome {
	switch {
	case terminalCause != "" || evidenceInconclusive:
		return validationv1alpha1.OutcomeFailed
	case deadlinePassed:
		return validationv1alpha1.OutcomeTimedOut
	case cancelOrExpiry:
		return validationv1alpha1.OutcomeCancelled
	default:
		return validationv1alpha1.OutcomeSucceeded
	}
}
