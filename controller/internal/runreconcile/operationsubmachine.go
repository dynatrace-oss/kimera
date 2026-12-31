package runreconcile

import (
	"context"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
)

// operationStep is one evaluated step of the phase-independent operation submachine: the
// persisted operation reconstructed through the prepare seam plus its classified observation.
type operationStep struct {
	Executor    runexec.Executor
	Operation   runexec.PreparedOperation
	Observation runexec.Observation
}

// prepareAndObserveOperation is the shared observe spine of the operation submachine. The
// forward direction (Executing) and the reverse direction (Cleaning) both reconstruct the
// persisted operation through the same seam and classify the same dispositions; only their
// consequences differ — forward executes or adopts, reverse verifies absence, adopts for
// deletion, or records foreign residual evidence.
// operationObserveError marks a failure of the observation leg, so callers can distinguish it
// from a prepare-leg failure: observation ambiguity is a bounded retry fact, while prepare
// failure carries its classified executor cause.
type operationObserveError struct{ err error }

func (e *operationObserveError) Error() string { return e.err.Error() }
func (e *operationObserveError) Unwrap() error { return e.err }

// operationPrepareError marks a failure of the prepare leg. Prepare enters the executor
// error taxonomy exactly as Execute, Observe and Cleanup do: callers switch on the class
// instead of treating every prepare failure as an undifferentiated retry.
type operationPrepareError struct{ err error }

func (e *operationPrepareError) Error() string { return e.err.Error() }
func (e *operationPrepareError) Unwrap() error { return e.err }

func (r *Reconciler) prepareAndObserveOperation(ctx context.Context, run *validationv1alpha1.ValidationRun, planned runplan.BoundInvocation, receipt validationv1alpha1.OperationReceipt, env EnvironmentFacts) (operationStep, error) {
	executor, operation, err := r.planPersistedOperationWithEnvironment(ctx, run, planned, receipt, env)
	if err != nil {
		return operationStep{}, &operationPrepareError{err: err}
	}
	facts := runexec.ReceiptFacts{OperationID: receipt.OperationID, RunID: receipt.RunID, TargetUID: receipt.TargetUID, Digest: receipt.Digest}
	observation, err := executor.Observe(ctx, operation, facts)
	if err != nil {
		return operationStep{}, &operationObserveError{err: err}
	}
	return operationStep{Executor: executor, Operation: operation, Observation: observation}, nil
}
