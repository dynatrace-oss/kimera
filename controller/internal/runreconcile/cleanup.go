package runreconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

const (
	cleanupObserveRequeue       = 200 * time.Millisecond
	cleanupCompleteReasonPrefix = "CleanupComplete"
	recoveryResumedReason       = "RecoveryResumed"
	foreignResidualResult       = "foreign-run-labeled-object"
)

var receiptUUIDShape = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func cleanupCompleteReason(outcome validationv1alpha1.RunOutcome) string {
	return cleanupCompleteReasonPrefix + string(outcome)
}

// fixedCleanupOutcome reads the machine-owned frozen outcome. The CleanupVerified True
// condition must agree with it; either proof alone is incomplete.
func fixedCleanupOutcome(status *validationv1alpha1.ValidationRunStatus) (validationv1alpha1.RunOutcome, bool) {
	condition, ok := getCondition(status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionTrue || status.FixedCompletionOutcome == "" {
		return "", false
	}
	if !knownOutcome(status.FixedCompletionOutcome) {
		return "", false
	}
	return status.FixedCompletionOutcome, true
}

func cleanupProofDurable(status *validationv1alpha1.ValidationRunStatus) bool {
	_, ok := fixedCleanupOutcome(status)
	return ok
}

// recoveryPassageEvidence is the durable manual-recovery passage fact: the write-once cleanup
// fact recorded at the ManualRecoveryRequired entry. Condition display text is never evidence.
func recoveryPassageEvidence(status *validationv1alpha1.ValidationRunStatus) bool {
	if status.CleanupFailure != nil {
		return true
	}
	outcome, fixed := fixedCleanupOutcome(status)
	return fixed && outcome == validationv1alpha1.OutcomeCleanupFailed
}

func composeRecoveryEvidenceReason(passage bool, reason string) string {
	if !passage || strings.Contains(reason, recoveryResumedReason) {
		return reason
	}
	return recoveryResumedReason + reason
}

func (r *Reconciler) reconcileCleaning(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	plans, err := r.cleanupPlans(ctx, run)
	if err != nil {
		if operation, ok := runexec.PermissionOperationOf(err); ok && permdeny.Classify(err, operation).Blocked {
			return reconcileResult{}, err
		}
		return r.retryOrFailCleanup(ctx, key, run, false)
	}
	danglingIntent := false
	residual := false
	retry := false
	structuralReason := validationv1alpha1.CleanupFailureReason("")
	resolved := map[string]bool{}
	foreignEffects := []cleanupForeignEffect{}
	for index := len(plans) - 1; index >= 0; index-- {
		planned := plans[index]
		receipt, found := receiptByDigest(&run.Status, planned.PlanStepDigest)
		if !found {
			continue
		}
		switch receipt.State {
		case validationv1alpha1.ReceiptStateIntentRecorded:
			if receipt.Result == unjournaledReceiptToken {
				// The unjournaled classification is already durable for this receipt. It never
				// re-enters observation, never re-enters the retry window and never verifies
				// through absence: it stays intent-recorded structural evidence routing the run
				// to manual recovery.
				resolved[receipt.OperationID] = true
				residual = true
				if structuralReason == "" {
					structuralReason = validationv1alpha1.CleanupFailureOperationOutputUnjournaled
				}
				continue
			}
			outcome, err := r.resolveDanglingIntent(ctx, key, run, planned, receipt)
			if err != nil {
				return reconcileResult{}, err
			}
			if outcome.classified {
				return reconcileResult{}, nil
			}
			resolved[receipt.OperationID] = !outcome.undetermined
			residual = residual || outcome.residual || outcome.structural
			retry = retry || outcome.retry
			danglingIntent = danglingIntent || outcome.undetermined
			if outcome.failureReason != "" && structuralReason == "" {
				structuralReason = outcome.failureReason
			}
			if outcome.foreign != nil {
				foreignEffects = append(foreignEffects, *outcome.foreign)
			}
		case validationv1alpha1.ReceiptStateApplied:
			outcome, err := r.cleanupAppliedOperation(ctx, key, run, planned, receipt)
			if err != nil {
				return reconcileResult{}, err
			}
			residual = residual || outcome.residual || outcome.structural
			retry = retry || outcome.retry
			if outcome.failureReason != "" && structuralReason == "" {
				structuralReason = outcome.failureReason
			}
			if outcome.foreign != nil {
				foreignEffects = append(foreignEffects, *outcome.foreign)
			}
		}
	}
	for _, receipt := range run.Status.Receipts {
		if resolved[receipt.OperationID] {
			continue
		}
		if receipt.State == validationv1alpha1.ReceiptStateIntentRecorded {
			danglingIntent = true
		}
		if receipt.State == validationv1alpha1.ReceiptStateApplied && !digestInPlans(receipt.Digest, plans) {
			residual = true
		}
	}
	if residual {
		failureReason := structuralReason
		if len(foreignEffects) > 0 {
			failureReason = validationv1alpha1.CleanupFailureForeignObjectResidual
		}
		if failureReason == "" {
			failureReason = validationv1alpha1.CleanupFailureResidualEvidenceIncomplete
		}
		now := r.clock()
		return reconcileResult{}, r.writeDecision(ctx, key, TransitionFacts{CleanupStructuralFailure: true, CleanupFailureReason: failureReason}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
			observed, representative := 0, 0
			for _, effect := range foreignEffects {
				patch.Receipts = append(patch.Receipts, effect.receipt)
				observed += effect.observed
				representative += effect.representative
			}
			if len(foreignEffects) > 0 {
				appendPatchCondition(patch, current.Generation, ConditionCleanupVerified, apicommon.ConditionFalse, "CleanupForeignObjectResidual", residualBlockingMessage(observed, representative), now)
			} else if _, hasEvidence := getCondition(&current.Status, ConditionCleanupVerified); !hasEvidence {
				appendPatchCondition(patch, current.Generation, ConditionCleanupVerified, apicommon.ConditionFalse, "CleanupResidualEvidence", "Cleanup cannot prove every recorded operation footprint absent.", now)
			}
		})
	}
	if danglingIntent || retry {
		return r.retryOrFailCleanup(ctx, key, run, danglingIntent)
	}
	now := r.clock()
	return reconcileResult{Requeue: true}, r.writeDecision(ctx, key, TransitionFacts{CleanupComplete: true}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
		fixedOutcome := current.Status.FixedCompletionOutcome
		if fixedOutcome == "" {
			deadlinePassed, deadlineErr := runDeadlinePassed(current, r.clock())
			if deadlineErr != nil {
				deadlinePassed = true
			}
			cancelOrExpiry := current.Spec.Cancel || approvalWaitExpired(current.Status)
			fixedOutcome = fixedOutcomeDerivation(current.Status.TerminalCause, deadlinePassed, cancelOrExpiry, evidenceOutcomeFailureWeight(current.Status))
			if recoveryPassageEvidence(&current.Status) {
				fixedOutcome = validationv1alpha1.OutcomeCleanupFailed
			}
			patch.FixedCompletionOutcome = &fixedOutcome
		}
		appendPatchCondition(patch, current.Generation, ConditionCleanupVerified, apicommon.ConditionTrue, cleanupCompleteReason(fixedOutcome), "Every applied operation is verifiably absent.", now)
	})
}

func digestInPlans(digest string, plans []runplan.BoundInvocation) bool {
	for _, plan := range plans {
		if plan.PlanStepDigest == digest {
			return true
		}
	}
	return false
}

// cleanupPlans reconstructs the positional plan from operator-configured identity. Cleanup
// never performs live target or environment validation for binding.
func (r *Reconciler) cleanupPlans(ctx context.Context, run *validationv1alpha1.ValidationRun) ([]runplan.BoundInvocation, error) {
	if len(run.Status.Receipts) == 0 {
		return nil, nil
	}
	return r.boundRecipePlans(ctx, run)
}

func (r *Reconciler) boundRecipePlans(ctx context.Context, run *validationv1alpha1.ValidationRun) ([]runplan.BoundInvocation, error) {
	recipe, err := r.loadRecipe(ctx, run)
	if err != nil {
		return nil, fmt.Errorf("load cleanup operation context: %w", err)
	}
	if r.catalog == nil {
		return nil, fmt.Errorf("reconstruct cleanup operation plans: immutable catalog unavailable")
	}
	sequence, err := validateRecipePure(recipe.Spec, r.catalog)
	if err != nil {
		return nil, fmt.Errorf("reconstruct cleanup operation plans: %w", err)
	}
	plans, err := bindValidatedOperations(run, sequence, configuredIdentities(r.config))
	if err != nil {
		return nil, fmt.Errorf("reconstruct cleanup operation plans: %w", err)
	}
	return plans, nil
}

type cleanupOperationOutcome struct {
	residual      bool
	retry         bool
	undetermined  bool
	structural    bool
	classified    bool
	failureReason validationv1alpha1.CleanupFailureReason
	foreign       *cleanupForeignEffect
}

// cleanupForeignEffect carries the foreign-evidence effects that must commit atomically with
// the structural cleanup decision: the original receipt advanced to failed and the blocking
// condition counts. The residual receipt is already durable through the earlier idempotent
// synthesis; the advance never commits before the decision.
type cleanupForeignEffect struct {
	receipt        validationv1alpha1.OperationReceipt
	observed       int
	representative int
}

func configuredCleanupEnvironment(config operatorconfig.Config, target validationv1alpha1.RunTarget) (EnvironmentFacts, error) {
	facts := EnvironmentFacts{ClusterUID: config.ClusterUID, Namespaces: make([]operatorconfig.NamespaceIdentity, 0, len(target.Namespaces))}
	for _, namespace := range target.Namespaces {
		managed, ok := lookupManagedNamespace(config.ManagedNamespaces, namespace.Name)
		if !ok {
			return EnvironmentFacts{}, invalidValidation("NamespaceNotManaged", "A target namespace is outside the managed operator profile.")
		}
		facts.Namespaces = append(facts.Namespaces, managed)
	}
	return facts, nil
}

func (r *Reconciler) cleanupAppliedOperation(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, planned runplan.BoundInvocation, receipt validationv1alpha1.OperationReceipt) (cleanupOperationOutcome, error) {
	env, err := configuredCleanupEnvironment(r.config, run.Spec.Target)
	if err != nil {
		return cleanupOperationOutcome{}, err
	}
	executor, operation, err := r.planPersistedOperationWithEnvironment(ctx, run, planned, receipt, env)
	if err != nil {
		if errors.Is(err, runexec.ErrNamespaceAbsent) {
			// A namespaced object cannot exist in a namespace that does not exist: absence
			// of the target namespace during prepare is positive proof of object absence.
			receipt.State = validationv1alpha1.ReceiptStateCleanupVerified
			if receipt.Result == "" {
				receipt.Result = "target-namespace-absent"
			}
			if err := r.writeReceipt(ctx, key, receipt); err != nil {
				return cleanupOperationOutcome{}, err
			}
			return cleanupOperationOutcome{}, nil
		}
		if outcome, structural, sErr := r.cleanupPrepareStructural(ctx, key, err); sErr != nil || structural {
			return outcome, sErr
		}
		if _, blocked, violation := executorPermissionDecision(err); violation {
			return r.cleanupContractViolationStructural(ctx, key)
		} else if blocked {
			return cleanupOperationOutcome{}, fmt.Errorf("prepare cleanup operation: %w", err)
		}
		// Retryable and ambiguous prepare failures enter the bounded retry path with durable
		// evidence; the condition window escalates persistent uncertainty to structural failure.
		return cleanupOperationOutcome{retry: true}, nil
	}
	facts := runexec.ReceiptFacts{OperationID: receipt.OperationID, RunID: receipt.RunID, TargetUID: receipt.TargetUID, Digest: receipt.Digest}
	result, err := executor.Cleanup(ctx, operation, facts)
	if err != nil {
		if result.Foreign || errors.Is(err, runexec.ErrForeignObject) {
			return r.cleanupForeignOutcome(ctx, key, run, receipt, result.ForeignObject)
		}
		if _, blocked, violation := executorPermissionDecision(err); violation {
			return r.cleanupContractViolationStructural(ctx, key)
		} else if blocked {
			return cleanupOperationOutcome{}, fmt.Errorf("cleanup applied operation: %w", err)
		}
		return cleanupOperationOutcome{retry: true}, nil
	}
	if result.Foreign {
		return r.cleanupForeignOutcome(ctx, key, run, receipt, result.ForeignObject)
	}
	if !result.Absent {
		return cleanupOperationOutcome{retry: true}, nil
	}
	receipt.State = validationv1alpha1.ReceiptStateCleanupVerified
	if err := r.writeReceipt(ctx, key, receipt); err != nil {
		return cleanupOperationOutcome{}, err
	}
	return cleanupOperationOutcome{}, nil
}

// resolveDanglingIntent reconciles an intent-recorded receipt by observation, never by blind
// conclusion. Proven absence covers the never-created case and verifies cleanup in place; an
// owned object is adopted through the same durable write the forward path uses, so the delete
// still requires a persisted applied receipt; a foreign object is durable residual evidence.
func (r *Reconciler) resolveDanglingIntent(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, planned runplan.BoundInvocation, receipt validationv1alpha1.OperationReceipt) (cleanupOperationOutcome, error) {
	env, err := configuredCleanupEnvironment(r.config, run.Spec.Target)
	if err != nil {
		return cleanupOperationOutcome{}, err
	}
	step, err := r.prepareAndObserveOperation(ctx, run, planned, receipt, env)
	if err != nil {
		if unjournaledOutcome(err) {
			// The adapter-carried unjournaled evidence routes to the one atomic classification
			// write before generic definite-prepare classification and before the ordinary
			// uncertainty window. The decision is durable when the write returns, so the loop
			// stops aggregating and the run surfaces for manual recovery.
			if writeErr := r.writeUnjournaledClassification(ctx, key, receipt, false); writeErr != nil {
				return cleanupOperationOutcome{}, writeErr
			}
			return cleanupOperationOutcome{classified: true}, nil
		}
		var prepareErr *operationPrepareError
		if errors.As(err, &prepareErr) {
			if errors.Is(prepareErr.err, runexec.ErrNamespaceAbsent) {
				// Positive proof of absence: the never-created and the namespace-collected
				// cases are both verifiably absent when the namespace itself does not exist.
				receipt.State = validationv1alpha1.ReceiptStateCleanupVerified
				if receipt.Result == "" {
					receipt.Result = "target-namespace-absent"
				}
				if err := r.writeReceipt(ctx, key, receipt); err != nil {
					return cleanupOperationOutcome{}, err
				}
				return cleanupOperationOutcome{}, nil
			}
			if outcome, structural, sErr := r.cleanupPrepareStructural(ctx, key, prepareErr.err); sErr != nil || structural {
				return outcome, sErr
			}
			if _, blocked, violation := executorPermissionDecision(prepareErr.err); violation {
				return r.cleanupContractViolationStructural(ctx, key)
			} else if blocked {
				return cleanupOperationOutcome{}, fmt.Errorf("prepare dangling intent: %w", err)
			}
			return cleanupOperationOutcome{undetermined: true}, nil
		}
		var observeErr *operationObserveError
		if !errors.As(err, &observeErr) {
			return cleanupOperationOutcome{}, err
		}
		if _, blocked, violation := executorPermissionDecision(err); violation {
			return r.cleanupContractViolationStructural(ctx, key)
		} else if blocked {
			return cleanupOperationOutcome{}, fmt.Errorf("observe dangling intent: %w", err)
		}
		return cleanupOperationOutcome{undetermined: true}, nil
	}
	observation := step.Observation
	switch observation.Disposition {
	case runexec.ObservationAbsent:
		// Proven absence of output evidence under a persisted intent is the unjournaled
		// carrier, never bare absence: an executor reporting bare absence violates the seam
		// contract, and the run must never verify cleanup through it.
		return r.cleanupContractViolationStructural(ctx, key)
	case runexec.ObservationForeign:
		return r.cleanupForeignOutcome(ctx, key, run, receipt, observation.ForeignObject)
	case runexec.ObservationOwned:
		if _, err := r.adoptObservedOperation(ctx, key, receipt, observation); err != nil {
			return cleanupOperationOutcome{}, err
		}
		return cleanupOperationOutcome{retry: true}, nil
	default:
		return cleanupOperationOutcome{}, fmt.Errorf("observe dangling intent: unknown observation disposition")
	}
}

// cleanupPrepareStructural reports whether a prepare-leg failure in the cleanup direction is
// a proven permanent condition: policy-denied and definite prepare failures cannot be cured by
// retry, so absence can never be proven by this mechanism. The blocking condition carries the
// evidence and the outcome routes to manual recovery instead of an infinite dry-run retry.
// Retryable, ambiguous and permission classes report false and keep their existing paths.
// cleanupForeignOutcome applies the typed foreign-object contract: foreign evidence without
// a valid reference is an executor contract violation failing closed; with it, the deterministic
// representative residual receipt is synthesized through the R22 reserve while the original
// receipt is still nonterminal — idempotently, so a crash or transient failure after synthesis
// re-enters this path and re-evaluates the foreign evidence. The original receipt advance, the
// blocking condition and the structural decision never commit here: they are returned as the
// foreign effect and written in the one atomic cleanup decision write, so no crash window
// leaves the original receipt terminal while the manual-recovery decision is not durable.
func (r *Reconciler) cleanupForeignOutcome(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, receipt validationv1alpha1.OperationReceipt, foreignRef *runexec.ForeignObjectRef) (cleanupOperationOutcome, error) {
	if !foreignRef.Valid() {
		return r.cleanupExecutorContractViolation(ctx, key, "An executor reported foreign evidence without the valid typed foreign-object reference its contract requires.")
	}
	object := runObjectReference{Kind: foreignRef.Kind, Namespace: foreignRef.Namespace, Name: foreignRef.Name, UID: foreignRef.UID, OperationID: foreignRef.OperationLabel}
	summary, err := r.persistResidualEvidenceMode(ctx, key, run, []runObjectReference{object}, false)
	if err != nil {
		return cleanupOperationOutcome{}, err
	}
	if receipt.State == validationv1alpha1.ReceiptStateApplied || receipt.State == validationv1alpha1.ReceiptStateIntentRecorded {
		receipt.State = validationv1alpha1.ReceiptStateFailed
		receipt.Result = "foreign-object"
	}
	return cleanupOperationOutcome{residual: true, foreign: &cleanupForeignEffect{receipt: receipt, observed: summary.Observed, representative: summary.Representative}}, nil
}

// cleanupExecutorContractViolation writes structural cleanup evidence for an executor contract
// violation: the failure is non-retryable and never enters the retry windows.
func (r *Reconciler) cleanupExecutorContractViolation(ctx context.Context, key client.ObjectKey, message string) (cleanupOperationOutcome, error) {
	if err := r.writePhaseCondition(ctx, key, ConditionCleanupVerified, apicommon.ConditionFalse, "CleanupExecutorContractViolation", message); err != nil {
		return cleanupOperationOutcome{}, err
	}
	return cleanupOperationOutcome{structural: true, failureReason: validationv1alpha1.CleanupFailureExecutorContractViolation}, nil
}

// cleanupContractViolationStructural writes structural cleanup evidence for an executor
// permission failure missing its typed operation evidence: the failure is a non-retryable
// contract violation and never enters the retry windows.
func (r *Reconciler) cleanupContractViolationStructural(ctx context.Context, key client.ObjectKey) (cleanupOperationOutcome, error) {
	return r.cleanupExecutorContractViolation(ctx, key, "An executor reported a permission failure without the typed operation evidence its contract requires.")
}

func (r *Reconciler) cleanupPrepareStructural(ctx context.Context, key client.ObjectKey, err error) (cleanupOperationOutcome, bool, error) {
	var reason string
	switch runexec.ClassOf(err) {
	case runexec.ErrorPolicyDenied:
		reason = "CleanupPreparePolicyDenied"
	case runexec.ErrorDefinite:
		reason = "CleanupPrepareDefinite"
	default:
		return cleanupOperationOutcome{}, false, nil
	}
	if writeErr := r.writePhaseCondition(ctx, key, ConditionCleanupVerified, apicommon.ConditionFalse, reason, "Cleanup cannot prepare the canonical operation shape, so absence can never be proven automatically."); writeErr != nil {
		return cleanupOperationOutcome{}, true, writeErr
	}
	failureReason := validationv1alpha1.CleanupFailurePrepareDefinite
	if runexec.ClassOf(err) == runexec.ErrorPolicyDenied {
		failureReason = validationv1alpha1.CleanupFailurePreparePolicyDenied
	}
	return cleanupOperationOutcome{structural: true, failureReason: failureReason}, true, nil
}

func (r *Reconciler) retryOrFailCleanup(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, undetermined bool) (reconcileResult, error) {
	reason := "CleanupRetryPending"
	message := "Cleanup cannot yet prove every run-owned object absent."
	if undetermined {
		reason = "CleanupUndetermined"
		message = "A dangling intent-recorded receipt blocks automatic cleanup verification."
	}
	reason = composeRecoveryEvidenceReason(recoveryPassageEvidence(&run.Status), reason)
	now := r.clock()
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != apicommon.ConditionUnknown || condition.Reason != reason {
		if err := r.writePhaseCondition(ctx, key, ConditionCleanupVerified, apicommon.ConditionUnknown, reason, message); err != nil {
			return reconcileResult{}, err
		}
		return reconcileResult{RequeueAfter: cleanupObserveRequeue}, nil
	}
	started, err := time.Parse(time.RFC3339, string(condition.LastTransitionTime))
	if err != nil {
		started = now
	}
	if now.Sub(started) < r.config.CleanupRetryWindow {
		return reconcileResult{RequeueAfter: cleanupObserveRequeue}, nil
	}
	failureReason := validationv1alpha1.CleanupFailureProofRetryExhausted
	if undetermined {
		failureReason = validationv1alpha1.CleanupFailureDanglingIntentObservationUnknown
	}
	return reconcileResult{}, r.writeDecision(ctx, key, TransitionFacts{CleanupStructuralFailure: true, CleanupFailureReason: failureReason}, nil)
}

type runObjectReference struct {
	Kind        string
	Namespace   string
	Name        string
	UID         string
	OperationID string
}

func (r *Reconciler) reconcileCleanupVerified(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	for _, receipt := range run.Status.Receipts {
		if receipt.State == validationv1alpha1.ReceiptStateIntentRecorded || receipt.State == validationv1alpha1.ReceiptStateApplied {
			now := r.clock()
			return reconcileResult{}, r.writeDecision(ctx, key, TransitionFacts{PostCleanupStructuralFailure: true, CleanupFailureReason: validationv1alpha1.CleanupFailurePostCleanupReceiptRegression}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
				appendPatchCondition(patch, current.Generation, ConditionCleanupVerified, apicommon.ConditionFalse, "PostCleanupReceiptRegression", "A nonterminal operation receipt regressed after cleanup verification.", now)
			})
		}
	}
	residue, err := r.scanPostCleanupResidue(ctx, run)
	if err != nil {
		return r.retryPostCleanupVerification(ctx, key, run)
	}
	untouched := neverExecuted(&run.Status)
	pinned := run.Spec.Target
	if untouched {
		pinned = managedTarget(r.config, pinned)
	}
	var validation *validationFailure
	// For an untouched run a pin mismatch predates any effect, so it is not drift.
	if err := VerifyPinnedTargets(ctx, r.reader, pinned); err != nil && (!untouched || !errors.As(err, &validation)) {
		if errors.As(err, &validation) {
			now := r.clock()
			return reconcileResult{}, r.writeDecision(ctx, key, TransitionFacts{PostCleanupStructuralFailure: true, CleanupFailureReason: validationv1alpha1.CleanupFailurePostCleanupPinnedTargetDrift}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
				appendPatchCondition(patch, current.Generation, ConditionCleanupVerified, apicommon.ConditionFalse, "PostCleanupPinnedTargetDrift", "A pinned target identity changed after cleanup verification.", now)
			})
		}
		return r.retryPostCleanupVerification(ctx, key, run)
	}
	if len(residue) != 0 {
		summary, err := r.persistResidualEvidence(ctx, key, run, residue)
		if err != nil {
			return reconcileResult{}, err
		}
		now := r.clock()
		return reconcileResult{}, r.writeDecision(ctx, key, TransitionFacts{PostCleanupStructuralFailure: true, CleanupFailureReason: validationv1alpha1.CleanupFailurePostCleanupResidue}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
			appendPatchCondition(patch, current.Generation, ConditionCleanupVerified, apicommon.ConditionFalse, "PostCleanupResidue", residualBlockingMessage(summary.Observed, summary.Representative), now)
		})
	}
	if run.DeletionTimestamp != nil {
		return r.completeDeletion(ctx, key, run)
	}
	if err := r.liftOwnedQuarantine(ctx, run); err != nil {
		return reconcileResult{}, err
	}
	if err := r.releaseGuardInfrastructure(ctx, run); err != nil {
		return reconcileResult{}, err
	}
	deadlinePassed, deadlineErr := runDeadlinePassed(run, r.clock())
	if deadlineErr != nil {
		deadlinePassed = true
	}
	facts := completionFacts(run, deadlinePassed)
	fixedOutcome, fixed := fixedCleanupOutcome(&run.Status)
	if fixed {
		facts.FixedCompletionOutcome = fixedOutcome
		facts.CleanupComplete = true
	}
	if fixed {
		now := r.clock()
		return reconcileResult{}, r.writeDecision(ctx, key, facts, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
			appendPatchCondition(patch, current.Generation, ConditionCleanupVerified, apicommon.ConditionTrue, cleanupCompleteReason(fixedOutcome), "Post-cleanup verification found no run-labeled residue.", now)
		})
	}
	return reconcileResult{}, r.writeDecision(ctx, key, facts, nil)
}

// neverExecuted reports a cleanup proof over an empty intent journal. Every effect follows its
// intent receipt, so such a run touched no target. CleanupFailed marks a manual-recovery passage.
func neverExecuted(status *validationv1alpha1.ValidationRunStatus) bool {
	outcome, fixed := fixedCleanupOutcome(status)
	return fixed && outcome != validationv1alpha1.OutcomeCleanupFailed && len(status.Receipts) == 0
}

// reachedExecution reports whether the run recorded receipts or an execution condition.
func reachedExecution(status *validationv1alpha1.ValidationRunStatus) bool {
	_, executed := getCondition(status, ConditionExecutionComplete)
	return executed || len(status.Receipts) != 0
}

func managedTarget(config operatorconfig.Config, target validationv1alpha1.RunTarget) validationv1alpha1.RunTarget {
	managed := validationv1alpha1.RunTarget{}
	for _, namespace := range target.Namespaces {
		if _, ok := lookupManagedNamespace(config.ManagedNamespaces, namespace.Name); ok {
			managed.Namespaces = append(managed.Namespaces, namespace)
		}
	}
	return managed
}

// scanPostCleanupResidue lists the owned object kinds of the bound plan entries. When the
// pinned recipe cannot be loaded, validated or bound, it lists those of every catalog entry,
// the same union the controller RBAC is generated from.
func (r *Reconciler) scanPostCleanupResidue(ctx context.Context, run *validationv1alpha1.ValidationRun) ([]runObjectReference, error) {
	if r.catalog == nil {
		return nil, fmt.Errorf("scan post-cleanup residue: immutable catalog unavailable")
	}
	entries := r.catalog.Entries
	plans, planErr := r.boundRecipePlans(ctx, run)
	if planErr == nil {
		entries = make([]operations.Entry, 0, len(plans))
		for _, plan := range plans {
			entries = append(entries, plan.Entry)
		}
	}
	scanner := runexec.NewResidualScanner(r.reader, entries)
	scanned, err := scanner.Scan(ctx, targetNamespaceNames(run.Spec.Target), string(run.UID))
	if err != nil {
		return nil, fmt.Errorf("scan post-cleanup residue: %w", err)
	}
	// A run that reached execution with an unbindable plan has an unknown owned-kind set, so a clean
	// union scan proves nothing. A run that failed before execution touched no target.
	if planErr != nil && len(scanned) == 0 && reachedExecution(&run.Status) {
		return nil, fmt.Errorf("scan post-cleanup residue: %w", planErr)
	}
	objects := make([]runObjectReference, 0, len(scanned))
	for _, object := range scanned {
		objects = append(objects, runObjectReference{Kind: object.Kind, Namespace: object.Namespace, Name: object.Name, UID: object.UID, OperationID: object.OperationID})
	}
	sort.Slice(objects, func(i, j int) bool {
		return runObjectSortKey(objects[i]) < runObjectSortKey(objects[j])
	})
	return objects, nil
}

func runObjectSortKey(object runObjectReference) string {
	return object.Kind + "\x00" + object.Namespace + "\x00" + object.Name + "\x00" + object.UID + "\x00" + object.OperationID
}

func (r *Reconciler) retryPostCleanupVerification(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	conditionStatus := apicommon.ConditionUnknown
	reason := "PostCleanupUnproven"
	proven := false
	if fixedOutcome, fixed := fixedCleanupOutcome(&run.Status); fixed {
		proven = true
		conditionStatus = apicommon.ConditionTrue
		reason = cleanupCompleteReason(fixedOutcome)
	}
	if !proven {
		reason = composeRecoveryEvidenceReason(recoveryPassageEvidence(&run.Status), reason)
	}
	message := "Post-cleanup cleanliness cannot currently be proven."
	now := r.clock()
	condition, ok := getCondition(&run.Status, ConditionCleanupVerified)
	if !ok || condition.Status != conditionStatus || condition.Reason != reason || condition.Message != message {
		if err := r.writePhaseCondition(ctx, key, ConditionCleanupVerified, conditionStatus, reason, message); err != nil {
			return reconcileResult{}, err
		}
		return reconcileResult{RequeueAfter: cleanupObserveRequeue}, nil
	}
	started, err := time.Parse(time.RFC3339, string(condition.LastTransitionTime))
	if err != nil {
		started = now
	}
	if now.Sub(started) < r.config.CleanupRetryWindow {
		return reconcileResult{RequeueAfter: cleanupObserveRequeue}, nil
	}
	return reconcileResult{}, r.writeDecision(ctx, key, TransitionFacts{PostCleanupStructuralFailure: true, CleanupFailureReason: validationv1alpha1.CleanupFailurePostCleanupProofUnproven}, nil)
}

type residualEvidenceSummary struct {
	Observed       int
	Representative int
}

func residualBlockingMessage(observed, representative int) string {
	return fmt.Sprintf("Post-cleanup verification observed %d run-labeled residual objects. %d representative residual receipts are durable.", observed, representative)
}

func synthesizedResidualReceiptCount(status *validationv1alpha1.ValidationRunStatus) int {
	count := 0
	for _, receipt := range status.Receipts {
		if receipt.Digest == "" && receipt.Result == foreignResidualResult {
			count++
		}
	}
	return count
}

func deterministicResidualOperationID(runID string, object runObjectReference) string {
	material := runID + "\x00" + object.Kind + "\x00" + object.Namespace + "\x00" + object.Name + "\x00" + object.UID + "\x00" + object.OperationID
	sum := sha256.Sum256([]byte(material))
	value := append([]byte(nil), sum[:16]...)
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(value)
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32]
}

func (r *Reconciler) persistResidualEvidence(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, residue []runObjectReference) (residualEvidenceSummary, error) {
	return r.persistResidualEvidenceMode(ctx, key, run, residue, true)
}

// persistResidualEvidenceMode synthesizes representative residual receipts through the R22
// reserve. attachToOriginal permits the post-cleanup scanner to complete an empty target UID
// on the original receipt for run-labeled residue; cleanup-discovered foreign evidence forbids
// it, because a foreign object is never the run's proven creation and the original receipt's
// recorded identity must not be rewritten.
func (r *Reconciler) persistResidualEvidenceMode(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, residue []runObjectReference, attachToOriginal bool) (residualEvidenceSummary, error) {
	summary := residualEvidenceSummary{Observed: len(residue)}
	capacity := residualReceiptReserve - synthesizedResidualReceiptCount(&run.Status)
	if capacity < 0 {
		capacity = 0
	}
	represented := map[string]bool{}
	markRepresented := func(operationID string) {
		if !represented[operationID] {
			represented[operationID] = true
			summary.Representative++
		}
	}
	for _, object := range residue {
		operationID := object.OperationID
		// Unknown or colliding operation labels are untrusted and cannot key residual evidence.
		useDeterministicID := !receiptUUIDShape.MatchString(operationID)
		if !useDeterministicID && !attachToOriginal {
			useDeterministicID = true
		}
		if !useDeterministicID {
			if receipt, known := receiptByOperationID(&run.Status, operationID); known {
				if receipt.TargetUID == object.UID {
					markRepresented(operationID)
					continue
				}
				if receipt.TargetUID == "" {
					receipt.TargetUID = object.UID
					if receipt.Result == "" {
						receipt.Result = "residual-object"
					}
					if err := r.writeReceipt(ctx, key, receipt); err != nil {
						return summary, err
					}
					markRepresented(operationID)
					continue
				}
			}
			useDeterministicID = true
		}
		if useDeterministicID {
			operationID = deterministicResidualOperationID(string(run.UID), object)
			if receipt, known := receiptByOperationID(&run.Status, operationID); known && receipt.TargetUID == object.UID {
				markRepresented(operationID)
				continue
			}
		}
		if capacity == 0 {
			continue
		}
		capacity--
		receipt := validationv1alpha1.OperationReceipt{
			OperationID: operationID,
			RunID:       string(run.UID),
			State:       validationv1alpha1.ReceiptStateFailed,
			TargetUID:   object.UID,
			Result:      foreignResidualResult,
		}
		if err := r.writeReceipt(ctx, key, receipt); err != nil {
			return summary, err
		}
		markRepresented(operationID)
	}
	return summary, nil
}
