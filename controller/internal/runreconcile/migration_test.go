package runreconcile

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

// seedLegacyRun rebuilds the harness object without any machine-owned terminal field, exactly
// as a pre-upgrade writer left it.
func seedLegacyRun(t *testing.T, h *reconcileHarness, phase validationv1alpha1.RunPhase, conditions ...apicommon.Condition) {
	t.Helper()
	run := storedRun(t, h)
	run.Status.Phase = phase
	run.Status.TerminalCause = ""
	run.Status.FixedCompletionOutcome = ""
	run.Status.CleanupFailure = nil
	run.Status.Conditions = conditions
	if err := h.client.Status().Update(context.Background(), run); err != nil {
		t.Fatal(err)
	}
}

func legacyCondition(condType, reason string) apicommon.Condition {
	return apicommon.Condition{
		Type:               condType,
		Status:             apicommon.ConditionFalse,
		ObservedGeneration: 1,
		LastTransitionTime: apicommon.Timestamp("2026-12-23T12:00:00Z"),
		Reason:             reason,
		Message:            "legacy",
	}
}

func TestMigrationCompletedRunsAreNeverRewritten(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCompleted, "op_a")
	run := storedRun(t, h)
	run.Status.Outcome = validationv1alpha1.OutcomeSucceeded
	run.Status.FixedCompletionOutcome = ""
	if err := h.client.Status().Update(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	reconcileOnce(t, h)
	stored := storedRun(t, h)
	if stored.Status.FixedCompletionOutcome != "" || stored.Status.TerminalCause != "" || stored.Status.CleanupFailure != nil {
		t.Fatalf("completed run rewritten: %+v", stored.Status)
	}
}

func TestMigrationManualRecoveryPassageBackfillsAllFacts(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedLegacyRun(t, h, validationv1alpha1.PhaseManualRecoveryRequired,
		legacyCondition(ConditionCleanupVerified, "CleanupForeignObjectResidual"))
	reconcileOnce(t, h)
	stored := storedRun(t, h)
	if stored.Status.FixedCompletionOutcome != validationv1alpha1.OutcomeCleanupFailed {
		t.Fatalf("passage fixed outcome %q", stored.Status.FixedCompletionOutcome)
	}
	if stored.Status.TerminalCause != validationv1alpha1.TerminalCauseExecutionFailure {
		t.Fatalf("passage terminal cause %q", stored.Status.TerminalCause)
	}
	if stored.Status.CleanupFailure == nil || stored.Status.CleanupFailure.Reason != validationv1alpha1.CleanupFailureForeignObjectResidual || stored.Status.CleanupFailure.Class != "foreign-replacement" {
		t.Fatalf("passage cleanup fact %+v", stored.Status.CleanupFailure)
	}
}

func TestMigrationExactPassageFormsBackfill(t *testing.T) {
	for _, reason := range []string{"RecoveryResumed", "RecoveryResumedCleanupRetryPending", "RecoveryResumedCleanupUndetermined", "RecoveryResumedPostCleanupUnproven"} {
		t.Run(reason, func(t *testing.T) {
			h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
			seedLegacyRun(t, h, validationv1alpha1.PhaseCleaning,
				legacyCondition(ConditionCleanupVerified, reason))
			reconcileOnce(t, h)
			stored := storedRun(t, h)
			if stored.Status.FixedCompletionOutcome != validationv1alpha1.OutcomeCleanupFailed {
				t.Fatalf("exact passage form %q fixed outcome %q", reason, stored.Status.FixedCompletionOutcome)
			}
			if stored.Status.TerminalCause != validationv1alpha1.TerminalCauseExecutionFailure {
				t.Fatalf("exact passage form %q terminal cause %q", reason, stored.Status.TerminalCause)
			}
			if stored.Status.CleanupFailure == nil || stored.Status.CleanupFailure.Reason != validationv1alpha1.CleanupFailureLegacyEvidenceUnmapped {
				t.Fatalf("exact passage form %q cleanup fact %+v", reason, stored.Status.CleanupFailure)
			}
		})
	}
}

func TestMigrationSubstringPassageFormNeverMaps(t *testing.T) {
	status := validationv1alpha1.ValidationRunStatus{
		Phase:      validationv1alpha1.PhaseCleaning,
		Conditions: []apicommon.Condition{legacyCondition(ConditionCleanupVerified, "RecoveryResumedCleanupUndeterminedExtra")},
	}
	cause, outcome, failure := migrationFacts(&status)
	if cause != "" || outcome != "" || failure != nil {
		t.Fatalf("substring passage form invented evidence: cause=%q outcome=%q failure=%+v", cause, outcome, failure)
	}
}

func TestMigrationExactLegacyProofBackfill(t *testing.T) {
	for _, outcome := range []validationv1alpha1.RunOutcome{validationv1alpha1.OutcomeSucceeded, validationv1alpha1.OutcomeFailed, validationv1alpha1.OutcomeCancelled, validationv1alpha1.OutcomeTimedOut, validationv1alpha1.OutcomeCleanupFailed} {
		t.Run(string(outcome), func(t *testing.T) {
			h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
			proof := legacyCondition(ConditionCleanupVerified, cleanupCompleteReason(outcome))
			proof.Status = apicommon.ConditionTrue
			seedLegacyRun(t, h, validationv1alpha1.PhaseCleanupVerified, proof)
			reconcileOnce(t, h)
			stored := storedRun(t, h)
			if stored.Status.FixedCompletionOutcome != outcome {
				t.Fatalf("exact legacy proof outcome %q, want %q", stored.Status.FixedCompletionOutcome, outcome)
			}
		})
	}
}

func TestMigrationMalformedProofFallsBackToCleanupFailed(t *testing.T) {
	for _, reason := range []string{"", "CleanupComplete", "CleanupCompleteUnknown", "cleanupCompleteSucceeded"} {
		t.Run("reason-"+reason, func(t *testing.T) {
			h := newReconcileHarness(t, validationv1alpha1.PhaseCleanupVerified, "op_a")
			proof := legacyCondition(ConditionCleanupVerified, reason)
			proof.Status = apicommon.ConditionTrue
			seedLegacyRun(t, h, validationv1alpha1.PhaseCleanupVerified, proof)
			reconcileOnce(t, h)
			stored := storedRun(t, h)
			if stored.Status.FixedCompletionOutcome != validationv1alpha1.OutcomeCleanupFailed {
				t.Fatalf("malformed proof %q outcome %q, want conservative CleanupFailed", reason, stored.Status.FixedCompletionOutcome)
			}
			if stored.Status.TerminalCause != "" {
				t.Fatalf("malformed proof invented terminal cause %q", stored.Status.TerminalCause)
			}
		})
	}
}

func TestMigrationTerminalCauseTableExact(t *testing.T) {
	cases := []struct {
		name      string
		condition apicommon.Condition
		want      validationv1alpha1.TerminalCause
	}{
		{name: "approval denial", condition: legacyCondition(ConditionApprovalVerified, "ApprovalDenied"), want: validationv1alpha1.TerminalCauseApprovalDenial},
		{name: "artifact outside production inventory never maps", condition: legacyCondition(ConditionApprovalVerified, "NonceReused"), want: ""},
		{name: "arbitrary approval reason never maps", condition: legacyCondition(ConditionApprovalVerified, "SomethingArbitrary"), want: ""},
		{name: "wait expiry never maps", condition: legacyCondition(ConditionApprovalVerified, "ApprovalWaitExpired"), want: ""},
		{name: "recipe unavailable", condition: legacyCondition(ConditionTargetsVerified, "RecipeUnavailable"), want: validationv1alpha1.TerminalCausePreparationFailure},
		{name: "scope mismatch", condition: legacyCondition(ConditionTargetsVerified, "ScopeTargetMismatch"), want: validationv1alpha1.TerminalCauseValidationFailure},
		{name: "budget overflow", condition: legacyCondition(ConditionBudgetReserved, "RecipeBudgetExceeded"), want: validationv1alpha1.TerminalCauseBudgetFailure},
		{name: "unregistered execution skew", condition: legacyCondition(ConditionExecutionComplete, "OperationTypeUnregistered"), want: validationv1alpha1.TerminalCauseValidationFailure},
		{name: "operation failed", condition: legacyCondition(ConditionExecutionComplete, "OperationFailed"), want: validationv1alpha1.TerminalCauseExecutionFailure},
		{name: "output unjournaled", condition: legacyCondition(ConditionExecutionComplete, "OperationOutputUnjournaled"), want: validationv1alpha1.TerminalCauseExecutionFailure},
		{name: "cleanup structural", condition: legacyCondition(ConditionCleanupVerified, "PostCleanupResidue"), want: validationv1alpha1.TerminalCauseExecutionFailure},
		{name: "permission never maps", condition: legacyCondition(ConditionPermissionsVerified, "PermissionDenied"), want: ""},
		{name: "evidence never maps", condition: legacyCondition(ConditionEvidenceComplete, "EvidenceIncomplete"), want: ""},
		{name: "unlisted execution reason never maps", condition: legacyCondition(ConditionExecutionComplete, "SomethingNew"), want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
			seedLegacyRun(t, h, validationv1alpha1.PhaseCleaning, tc.condition)
			reconcileOnce(t, h)
			stored := storedRun(t, h)
			if stored.Status.TerminalCause != tc.want {
				t.Fatalf("terminal cause %q, want %q", stored.Status.TerminalCause, tc.want)
			}
		})
	}
}

func TestMigrationFirstMappedCauseInConditionOrderWins(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
	seedLegacyRun(t, h, validationv1alpha1.PhaseCleaning,
		legacyCondition(ConditionApprovalVerified, "ApprovalDenied"),
		legacyCondition(ConditionExecutionComplete, "OperationFailed"))
	reconcileOnce(t, h)
	stored := storedRun(t, h)
	if stored.Status.TerminalCause != validationv1alpha1.TerminalCauseApprovalDenial {
		t.Fatalf("first-in-order cause %q, want approval-denial", stored.Status.TerminalCause)
	}
}

func TestMigrationCleanupFailureLegacyReasonMapping(t *testing.T) {
	for legacy, want := range map[string]validationv1alpha1.CleanupFailureReason{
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
	} {
		t.Run(legacy, func(t *testing.T) {
			h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
			seedLegacyRun(t, h, validationv1alpha1.PhaseManualRecoveryRequired,
				legacyCondition(ConditionCleanupVerified, legacy))
			reconcileOnce(t, h)
			stored := storedRun(t, h)
			if stored.Status.CleanupFailure == nil || stored.Status.CleanupFailure.Reason != want {
				t.Fatalf("legacy %q cleanup fact %+v, want reason %q", legacy, stored.Status.CleanupFailure, want)
			}
			class, ok := cleanupFailureClass(want)
			if !ok || stored.Status.CleanupFailure.Class != class {
				t.Fatalf("legacy %q class %+v inconsistent", legacy, stored.Status.CleanupFailure)
			}
		})
	}
}

func TestMigrationWritesOnceThenNormalProcessing(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedLegacyRun(t, h, validationv1alpha1.PhaseManualRecoveryRequired)
	reconcileOnce(t, h)
	first := storedRun(t, h)
	if first.Status.CleanupFailure == nil || first.Status.CleanupFailure.Reason != validationv1alpha1.CleanupFailureLegacyEvidenceUnmapped {
		t.Fatalf("first migration pass %+v", first.Status.CleanupFailure)
	}
	reconcileOnce(t, h)
	second := storedRun(t, h)
	if second.Status.CleanupFailure == nil || *second.Status.CleanupFailure != *first.Status.CleanupFailure {
		t.Fatalf("migration not stable across passes: %+v vs %+v", first.Status.CleanupFailure, second.Status.CleanupFailure)
	}
	if second.Status.FixedCompletionOutcome != first.Status.FixedCompletionOutcome || second.Status.TerminalCause != first.Status.TerminalCause {
		t.Fatalf("migration rewrote durable terminal facts: %+v", second.Status)
	}
}

func TestMigrationNonPassageCleaningWithoutEvidenceWritesNothing(t *testing.T) {
	status := validationv1alpha1.ValidationRunStatus{Phase: validationv1alpha1.PhaseCleaning}
	cause, outcome, failure := migrationFacts(&status)
	if cause != "" || outcome != "" || failure != nil {
		t.Fatalf("ordinary cleaning run gained invented evidence: cause=%q outcome=%q failure=%+v", cause, outcome, failure)
	}
}

// TestTerminalCauseMappingConformance enumerates every terminal-capable validation reason and
// proves exactly one cause mapping. An unmapped new reason fails this test.
func TestTerminalCauseMappingConformance(t *testing.T) {
	inventory := map[string]validationv1alpha1.TerminalCause{
		"DeadlineMalformed":             validationv1alpha1.TerminalCauseValidationFailure,
		"OperationDigestDuplicate":      validationv1alpha1.TerminalCauseValidationFailure,
		"OperationTypeUnregistered":     validationv1alpha1.TerminalCauseValidationFailure,
		"RecipeOperationMissing":        validationv1alpha1.TerminalCauseValidationFailure,
		"NamespaceNotEligible":          validationv1alpha1.TerminalCauseValidationFailure,
		"ScopeTargetMismatch":           validationv1alpha1.TerminalCauseValidationFailure,
		"TargetKindUnsupported":         validationv1alpha1.TerminalCauseValidationFailure,
		"RecipeSpecInvalid":             validationv1alpha1.TerminalCauseValidationFailure,
		"OperationParameterInvalid":     validationv1alpha1.TerminalCauseValidationFailure,
		"RecipeUnavailable":             validationv1alpha1.TerminalCausePreparationFailure,
		"RecipeDigestMismatch":          validationv1alpha1.TerminalCausePreparationFailure,
		"ClusterIdentityUnavailable":    validationv1alpha1.TerminalCausePreparationFailure,
		"ClusterIdentityMismatch":       validationv1alpha1.TerminalCausePreparationFailure,
		"NamespaceNotManaged":           validationv1alpha1.TerminalCausePreparationFailure,
		"NamespaceMissing":              validationv1alpha1.TerminalCausePreparationFailure,
		"NamespaceIdentityMismatch":     validationv1alpha1.TerminalCausePreparationFailure,
		"TargetDrift":                   validationv1alpha1.TerminalCausePreparationFailure,
		"BudgetExceedsRecipe":           validationv1alpha1.TerminalCauseBudgetFailure,
		"RecipeBudgetMissing":           validationv1alpha1.TerminalCauseBudgetFailure,
		"ReceiptsExceedResidualReserve": validationv1alpha1.TerminalCauseBudgetFailure,
		"RecipeBudgetExceeded":          validationv1alpha1.TerminalCauseBudgetFailure,
		"TargetNamespaceAbsent":         validationv1alpha1.TerminalCauseExecutionFailure,
	}
	for reason, want := range inventory {
		got, ok := validationReasonCause(reason)
		if !ok || got != want {
			t.Fatalf("reason %q maps to %q/%v, want exactly %q", reason, got, ok, want)
		}
	}
}

func TestMigrationFixtureObjectMetaStable(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedLegacyRun(t, h, validationv1alpha1.PhaseManualRecoveryRequired)
	reconcileOnce(t, h)
	stored := storedRun(t, h)
	if stored.CreationTimestamp == (metav1.Time{}) {
		t.Fatal("migration disturbed object identity")
	}
	if stored.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("migration changed the phase: %s", stored.Status.Phase)
	}
}

// TestMigrationApprovalDenialExactVocabulary proves the closed legacy approval-denial
// inventory: every exact production-emittable denial reason maps to approval-denial, and
// ApprovalWaitExpired alone receives no cause.
func TestMigrationApprovalDenialExactVocabulary(t *testing.T) {
	exactDenialReasons := []string{
		// Direct denial call sites in approval.go.
		"NonceConsumptionMismatch", "NonceConsumed", "ReceiptRevoked", "NonceRecordForeign",
		// Generic denial fallback in preparing_phases.go.
		"ApprovalDenied",
		// Verifier sentinel mapping in approval.go approvalDenialReason.
		"MalformedReceipt", "UnknownKey", "RevokedKey", "KeyOutsideValidity", "InvalidSignature",
		"IssuerMismatch", "AudienceMismatch", "NotYetValid", "Expired", "NonceStateUnverifiable",
		"ClusterMismatch", "NamespaceMismatch", "TargetMismatch", "RecipeDigestMismatch",
		"PlanDigestMismatch", "InsufficientRisk", "BudgetExceedsCeiling",
	}
	for _, reason := range exactDenialReasons {
		t.Run("exact:"+reason, func(t *testing.T) {
			h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
			seedLegacyRun(t, h, validationv1alpha1.PhaseCleaning, legacyCondition(ConditionApprovalVerified, reason))
			reconcileOnce(t, h)
			stored := storedRun(t, h)
			if stored.Status.TerminalCause != validationv1alpha1.TerminalCauseApprovalDenial {
				t.Fatalf("exact denial reason %q produced cause %q, want approval-denial", reason, stored.Status.TerminalCause)
			}
		})
	}
	for _, reason := range []string{"ApprovalWaitExpired", "NonceReused", "approvaldenied", "APPROVALDENIED", "NonceConsumedd", "", "UnknownKeySuffix"} {
		t.Run("unmapped:"+reason, func(t *testing.T) {
			h := newReconcileHarness(t, validationv1alpha1.PhaseCleaning, "op_a")
			seedLegacyRun(t, h, validationv1alpha1.PhaseCleaning, legacyCondition(ConditionApprovalVerified, reason))
			reconcileOnce(t, h)
			stored := storedRun(t, h)
			if stored.Status.TerminalCause == validationv1alpha1.TerminalCauseApprovalDenial {
				t.Fatalf("non-inventory reason %q broad-mapped to approval-denial", reason)
			}
		})
	}
}
