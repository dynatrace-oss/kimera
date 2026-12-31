package runreconcile

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const executionObserveRequeue = time.Second

func (r *Reconciler) reconcileExecuting(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) (reconcileResult, error) {
	recipe, env, err := r.loadRunContext(ctx, run)
	if err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
	}
	plans, err := r.livePlans(run, recipe, env)
	if err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionExecutionComplete)
	}
	for _, planned := range plans {
		receipt, found := receiptByDigest(&run.Status, planned.PlanStepDigest)
		if !found {
			if run.Spec.Suspend || emergencySuspendActive(ctx) {
				// Suspend suppresses the forward effect of starting an operation. The
				// machine keeps the run in Executing; the next spec change retriggering
				// reconcile resumes here.
				return reconcileResult{}, nil
			}
			return r.startOperation(ctx, key, run, env, planned)
		}
		switch receipt.State {
		case validationv1alpha1.ReceiptStateIntentRecorded:
			return r.reconcileOperationIntent(ctx, key, run, planned, receipt)
		case validationv1alpha1.ReceiptStateApplied:
			complete, failed, result, err := r.observeAppliedOperation(ctx, key, run, planned, receipt)
			if err != nil {
				return result, err
			}
			if failed {
				return reconcileResult{}, r.writeExecutionFailure(ctx, key, "OperationFailed", "A planned operation failed after its object was applied.")
			}
			if !complete {
				return result, nil
			}
			continue
		case validationv1alpha1.ReceiptStateFailed:
			return reconcileResult{}, r.writeExecutionFailure(ctx, key, "OperationFailed", "A planned operation failed non-retryably.")
		case validationv1alpha1.ReceiptStateCleanupVerified:
			continue
		default:
			return reconcileResult{}, r.writeExecutionFailure(ctx, key, "ReceiptStateUnknown", "A receipt carries an unknown execution state.")
		}
	}
	now := r.clock()
	err = r.writeDecision(ctx, key, TransitionFacts{ExecutionFinished: true}, func(current *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
		appendPatchCondition(patch, current.Generation, ConditionExecutionComplete, apicommon.ConditionTrue, "ExecutionFinished", "Every planned operation reached a terminal execution state.", now)
	})
	if result, held := suspendedForwardResult(ctx, run, r.clock()); held {
		return result, err
	}
	return reconcileResult{Requeue: true}, err
}

// livePlans constructs ordered bound invocations from validated live environment facts.
func (r *Reconciler) livePlans(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe, env EnvironmentFacts) ([]runplan.BoundInvocation, error) {
	if r.catalog == nil {
		return nil, invalidValidation("OperationTypeUnregistered", "The immutable operation catalog is unavailable.")
	}
	sequence, err := validateRecipePure(recipe.Spec, r.catalog)
	if err != nil {
		return nil, err
	}
	if err := validateRunAndRecipePure(run, recipe, sequence, r.config); err != nil {
		return nil, err
	}
	bound, err := bindValidatedOperations(run, sequence, environmentIdentities(env))
	if err != nil {
		return nil, invalidValidation("ScopeTargetMismatch", "The validated operation set does not bind to the target shape.")
	}
	return bound, nil
}

func receiptByDigest(status *validationv1alpha1.ValidationRunStatus, digest string) (validationv1alpha1.OperationReceipt, bool) {
	for _, receipt := range status.Receipts {
		if receipt.Digest == digest {
			return receipt, true
		}
	}
	return validationv1alpha1.OperationReceipt{}, false
}

func (r *Reconciler) operationInput(run *validationv1alpha1.ValidationRun, planned runplan.BoundInvocation, operationID string, env EnvironmentFacts) runexec.OperationInput {
	targets := []runexec.TargetPrecondition{}
	for _, namespace := range run.Spec.Target.Namespaces {
		for _, workload := range namespace.Workloads {
			targets = append(targets, runexec.TargetPrecondition{Namespace: namespace.Name, Kind: workload.Kind, Name: workload.Name, UID: workload.UID})
		}
	}
	namespaces := make([]runexec.NamespacePrecondition, 0, len(env.Namespaces))
	for _, namespace := range env.Namespaces {
		namespaces = append(namespaces, runexec.NamespacePrecondition{Name: namespace.Name, UID: namespace.UID})
	}
	return runexec.OperationInput{
		RunUID:      string(run.UID),
		RunName:     run.Name,
		OperationID: operationID,
		Type:        planned.OperationType,
		Parameters:  append([]apicommon.Parameter(nil), planned.WireParameters...),
		Namespaces:  namespaces,
		Targets:     targets,
	}
}

func (r *Reconciler) startOperation(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, env EnvironmentFacts, planned runplan.BoundInvocation) (reconcileResult, error) {
	executor, err := r.registry.Resolve(planned.OperationType)
	if err != nil {
		return r.validationFailureResult(ctx, key, invalidValidation("OperationTypeUnregistered", "A recipe operation is not present in the closed executor registry."), ConditionExecutionComplete)
	}
	if err := VerifyPinnedTargets(ctx, r.reader, run.Spec.Target); err != nil {
		return r.validationFailureResult(ctx, key, err, ConditionTargetsVerified)
	}
	operationID, err := r.newOperationID()
	if err != nil {
		return reconcileResult{}, fmt.Errorf("generate operation identifier: %w", err)
	}
	input := r.operationInput(run, planned, operationID, env)
	operation, err := executor.Prepare(ctx, input)
	if err != nil {
		if _, blocked, violation := executorPermissionDecision(err); violation {
			return reconcileResult{}, r.writeExecutionFailure(ctx, key, "ExecutorContractViolation", "An executor reported a permission failure without the typed operation evidence its contract requires.")
		} else if blocked {
			return reconcileResult{}, fmt.Errorf("prepare planned operation: %w", err)
		}
		switch runexec.ClassOf(err) {
		case runexec.ErrorPolicyDenied:
			return reconcileResult{}, r.writeExecutionFailure(ctx, key, "PolicyDenied", "Admission policy denied the planned operation before any mutation.")
		case runexec.ErrorDefinite:
			return reconcileResult{}, r.writeExecutionFailure(ctx, key, "OperationPlanInvalid", "The executor rejected the planned operation before any side effect.")
		default:
			return reconcileResult{}, fmt.Errorf("prepare planned operation: %w", err)
		}
	}
	intent := validationv1alpha1.OperationReceipt{OperationID: operationID, RunID: string(run.UID), State: validationv1alpha1.ReceiptStateIntentRecorded, Digest: planned.PlanStepDigest}
	if err := r.writeReceipt(ctx, key, intent); err != nil {
		return reconcileResult{}, err
	}
	return r.executePlannedOperation(ctx, key, executor, operation, intent)
}

func (r *Reconciler) executePlannedOperation(ctx context.Context, key client.ObjectKey, executor runexec.Executor, operation runexec.PreparedOperation, receipt validationv1alpha1.OperationReceipt) (reconcileResult, error) {
	result, err := executor.Execute(ctx, operation)
	if err != nil {
		if _, blocked, violation := executorPermissionDecision(err); violation {
			return reconcileResult{}, r.writeExecutionFailure(ctx, key, "ExecutorContractViolation", "An executor reported a permission failure without the typed operation evidence its contract requires.")
		} else if blocked {
			return reconcileResult{}, fmt.Errorf("execute planned operation: %w", err)
		}
		var definite *runexec.DefiniteError
		switch runexec.ClassOf(err) {
		case runexec.ErrorForeign:
			return reconcileResult{}, r.writeReceiptFailure(ctx, key, receipt, "foreign-object", "ForeignObject", "A foreign object occupies the planned execution identity.")
		case runexec.ErrorDefinite:
			reason := "operation-failed"
			if errors.As(err, &definite) && definite.Reason != "" {
				reason = definite.Reason
			}
			return reconcileResult{}, r.writeReceiptFailure(ctx, key, receipt, reason, "OperationFailed", "The executor reported a definite failure before applying the operation.")
		case runexec.ErrorPolicyDenied:
			return reconcileResult{}, r.writeReceiptFailure(ctx, key, receipt, "policy-denied", "PolicyDenied", "Admission policy denied the planned operation before any mutation.")
		default:
			return reconcileResult{}, fmt.Errorf("execute planned operation: %w", err)
		}
	}
	if err := validateResultHandle(result.Result); err != nil {
		return reconcileResult{}, r.writeReceiptFailure(ctx, key, receipt, "result-handle-invalid", "ResultHandleInvalid", "The executor returned an invalid result handle.")
	}
	receipt.State = validationv1alpha1.ReceiptStateApplied
	receipt.TargetUID = result.TargetUID
	receipt.Result = result.Result
	if err := r.writeReceipt(ctx, key, receipt); err != nil {
		return reconcileResult{}, err
	}
	return reconcileResult{Requeue: true}, nil
}

func (r *Reconciler) reconcileOperationIntent(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, planned runplan.BoundInvocation, receipt validationv1alpha1.OperationReceipt) (reconcileResult, error) {
	env, err := r.environment.Resolve(ctx, targetNamespaceNames(run.Spec.Target))
	if err != nil {
		return reconcileResult{}, fmt.Errorf("resolve operation environment: %w", err)
	}
	step, err := r.prepareAndObserveOperation(ctx, run, planned, receipt, env)
	if err != nil {
		if unjournaledOutcome(err) {
			// The adapter-carried unjournaled evidence routes to the one atomic classification
			// write before generic definite-prepare classification and before the uncertainty
			// window: proven absence does not wait.
			return reconcileResult{}, r.writeUnjournaledClassification(ctx, key, receipt, true)
		}
		var prepareErr *operationPrepareError
		if errors.As(err, &prepareErr) {
			if resultHandle, reason, message, terminal := forwardTerminalPrepareClass(prepareErr.err); terminal {
				return reconcileResult{}, r.writeReceiptFailure(ctx, key, receipt, resultHandle, reason, message)
			}
		}
		return r.forwardObservationWindow(ctx, key, run, err)
	}
	switch step.Observation.Disposition {
	case runexec.ObservationAbsent:
		// The output-channel adapter never returns absence under a persisted intent: execution
		// authority belongs to the initial no-receipt path alone, and re-execution of a
		// persisted intent is forbidden in every case. An executor reporting it violates the
		// seam contract and fails closed without any further effect.
		return reconcileResult{}, r.writeExecutionFailure(ctx, key, "ExecutorContractViolation", "An executor reported object absence under a persisted operation intent, which the output-channel contract forbids.")
	case runexec.ObservationForeign:
		return reconcileResult{}, r.writeReceiptFailure(ctx, key, receipt, "foreign-object", "ForeignObject", "A foreign object occupies the planned execution identity.")
	case runexec.ObservationOwned:
		return r.adoptObservedOperation(ctx, key, receipt, step.Observation)
	default:
		return reconcileResult{}, fmt.Errorf("observe planned operation: unknown observation disposition")
	}
}

func (r *Reconciler) planPersistedOperationWithEnvironment(ctx context.Context, run *validationv1alpha1.ValidationRun, planned runplan.BoundInvocation, receipt validationv1alpha1.OperationReceipt, env EnvironmentFacts) (runexec.Executor, runexec.PreparedOperation, error) {
	executor, err := r.registry.Resolve(planned.OperationType)
	if err != nil {
		return nil, runexec.PreparedOperation{}, fmt.Errorf("resolve persisted operation executor: %w", err)
	}
	operation, err := executor.Prepare(ctx, r.operationInput(run, planned, receipt.OperationID, env))
	if err != nil {
		return nil, runexec.PreparedOperation{}, fmt.Errorf("prepare persisted operation: %w", err)
	}
	return executor, operation, nil
}

func (r *Reconciler) adoptObservedOperation(ctx context.Context, key client.ObjectKey, receipt validationv1alpha1.OperationReceipt, observation runexec.Observation) (reconcileResult, error) {
	if err := validateResultHandle(observation.Result); err != nil {
		observation.Result = "result-handle-invalid"
	}
	receipt.State = validationv1alpha1.ReceiptStateApplied
	receipt.TargetUID = observation.TargetUID
	receipt.Result = observation.Result
	if err := r.writeReceipt(ctx, key, receipt); err != nil {
		return reconcileResult{}, err
	}
	return reconcileResult{Requeue: true}, nil
}

// observeAppliedOperation classifies the applied leg of the operation submachine. The persisted
// receipt binds the object identity: an observed object whose UID differs from the receipt is a
// replacement and therefore foreign evidence, a foreign or absent object is terminal evidence
// routed through the failure classification, and observation uncertainty enters the same bounded
// evidence window the intent leg uses. The failed receipt takes the object out of automatic
// cleanup: a foreign object is never deleted by the machine, so post-cleanup verification finds
// the run-labeled residue and escalates to manual recovery.
func (r *Reconciler) observeAppliedOperation(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, planned runplan.BoundInvocation, receipt validationv1alpha1.OperationReceipt) (bool, bool, reconcileResult, error) {
	env, err := r.environment.Resolve(ctx, targetNamespaceNames(run.Spec.Target))
	if err != nil {
		return false, false, reconcileResult{}, fmt.Errorf("resolve operation environment: %w", err)
	}
	step, err := r.prepareAndObserveOperation(ctx, run, planned, receipt, env)
	if err != nil {
		if unjournaledOutcome(err) {
			// Output evidence deleted or never landed before the applied leg completed stays
			// terminal unjournaled evidence under the executor seam. The receipt is already
			// applied, so the intent classification helper cannot own the write; the terminal
			// failure evidence carries the same closed reason.
			return false, false, reconcileResult{}, r.writeExecutionFailure(ctx, key, "OperationOutputUnjournaled", "The journaled output evidence of an applied operation is absent before its leg completed.")
		}
		var prepareErr *operationPrepareError
		if errors.As(err, &prepareErr) {
			if _, reason, message, terminal := forwardTerminalPrepareClass(prepareErr.err); terminal {
				return false, false, reconcileResult{}, r.writeExecutionFailure(ctx, key, reason, message)
			}
		}
		result, wErr := r.forwardObservationWindow(ctx, key, run, err)
		return false, false, result, wErr
	}
	observation := step.Observation
	switch observation.Disposition {
	case runexec.ObservationForeign:
		return false, false, reconcileResult{}, r.writeReceiptFailure(ctx, key, receipt, "foreign-object", "ForeignObject", "A foreign object occupies the applied operation identity.")
	case runexec.ObservationAbsent:
		return false, false, reconcileResult{}, r.writeExecutionFailure(ctx, key, "ExecutorContractViolation", "An executor reported object absence for an applied operation, which the output-channel contract forbids.")
	}
	if observation.TargetUID != receipt.TargetUID {
		return false, false, reconcileResult{}, r.writeReceiptFailure(ctx, key, receipt, "foreign-object", "ForeignObject", "A replacement object with a differing UID occupies the applied operation identity.")
	}

	if !observation.Complete && !observation.Failed {
		return false, false, reconcileResult{RequeueAfter: executionObserveRequeue}, nil
	}
	return true, observation.Failed, reconcileResult{}, nil
}

// forwardObservationWindow classifies one undetermined forward-direction observation or
// non-terminal prepare failure: permission failures keep the blocked requeue through the error
// path, definite failures are terminal evidence because the outcome can never be proven by this
// mechanism, and ambiguous or retryable failures write the bounded evidence window once and
// escalate to terminal failure when the window expires.
func (r *Reconciler) forwardObservationWindow(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, err error) (reconcileResult, error) {
	if _, blocked, violation := executorPermissionDecision(err); violation {
		return reconcileResult{}, r.writeExecutionFailure(ctx, key, "ExecutorContractViolation", "An executor reported a permission failure without the typed operation evidence its contract requires.")
	} else if blocked {
		return reconcileResult{}, err
	}
	if runexec.ClassOf(err) == runexec.ErrorDefinite {
		return reconcileResult{}, r.writeExecutionFailure(ctx, key, "ObservationDefinite", "The outcome of a planned operation can never be proven by this mechanism.")
	}
	if condition, ok := getCondition(&run.Status, ConditionExecutionComplete); ok && condition.Status == apicommon.ConditionUnknown && condition.Reason == "ObservationUndetermined" {
		if started, parseErr := time.Parse(time.RFC3339, string(condition.LastTransitionTime)); parseErr == nil && r.clock().Sub(started) >= r.config.CleanupRetryWindow {
			return reconcileResult{}, r.writeExecutionFailure(ctx, key, "ObservationUndetermined", "The outcome of a planned operation could not be proven within the bounded retry window.")
		}
	}
	if writeErr := r.writePhaseCondition(ctx, key, ConditionExecutionComplete, apicommon.ConditionUnknown, "ObservationUndetermined", "The outcome of a planned operation cannot currently be proven."); writeErr != nil {
		return reconcileResult{}, writeErr
	}
	return reconcileResult{}, fmt.Errorf("observe planned operation: %w", err)
}

// forwardTerminalPrepareClass classifies a prepare-leg failure in the forward direction.
// Policy-denied and definite prepare failures are non-retryable validation failures of the
// operation as planned; an absent target namespace is definite because the pinned identity
// can never be satisfied again. Everything else degrades toward bounded retry or the
// permission blocked requeue through the error path, never toward terminal failure.
func forwardTerminalPrepareClass(err error) (resultHandle, reason, message string, terminal bool) {
	switch runexec.ClassOf(err) {
	case runexec.ErrorPolicyDenied:
		return "policy-denied", "PolicyDenied", "Admission policy denied the planned operation shape.", true
	case runexec.ErrorDefinite:
		if errors.Is(err, runexec.ErrNamespaceAbsent) {
			return "target-namespace-absent", "TargetNamespaceAbsent", "A pinned target namespace is absent.", true
		}
		return "operation-plan-invalid", "OperationPlanInvalid", "The executor rejected the planned operation before any side effect.", true
	default:
		return "", "", "", false
	}
}

func (r *Reconciler) writeReceipt(ctx context.Context, key client.ObjectKey, receipt validationv1alpha1.OperationReceipt) error {
	return r.status.ApplyPatch(ctx, key, func(run *validationv1alpha1.ValidationRun) (RunStatusPatch, error) {
		return RunStatusPatch{Receipts: []validationv1alpha1.OperationReceipt{receipt}}, nil
	})
}

func (r *Reconciler) writeReceiptFailure(ctx context.Context, key client.ObjectKey, receipt validationv1alpha1.OperationReceipt, resultHandle, reason, message string) error {
	receipt.State = validationv1alpha1.ReceiptStateFailed
	receipt.Result = resultHandle
	if err := r.writeReceipt(ctx, key, receipt); err != nil {
		return err
	}
	return r.writeExecutionFailure(ctx, key, reason, message)
}

func (r *Reconciler) writeExecutionFailure(ctx context.Context, key client.ObjectKey, reason, message string) error {
	now := r.clock()
	return r.writeDecision(ctx, key, TransitionFacts{TerminalFailure: true}, func(run *validationv1alpha1.ValidationRun, patch *RunStatusPatch) {
		appendPatchCondition(patch, run.Generation, ConditionExecutionComplete, apicommon.ConditionFalse, reason, message, now)
		cause := validationv1alpha1.TerminalCauseExecutionFailure
		patch.TerminalCause = &cause
	})
}

func validateResultHandle(result string) error {
	if len(result) > maxReceiptResult || !utf8.ValidString(result) {
		return fmt.Errorf("result handle outside receipt bound")
	}
	for _, r := range result {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("result handle carries control characters")
		}
	}
	return nil
}

func (r *Reconciler) validationFailureResult(ctx context.Context, key client.ObjectKey, err error, conditionType string) (reconcileResult, error) {
	var validation *validationFailure
	if errors.As(err, &validation) {
		return reconcileResult{}, r.writeValidationFailure(ctx, key, err, conditionType)
	}
	return reconcileResult{}, err
}
