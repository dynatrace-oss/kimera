package planresume

import (
	"errors"
	"fmt"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

// StepState is the resume view of one step's receipt.
type StepState string

const (
	StepPending       StepState = "pending"
	StepCompleted     StepState = "completed"
	StepFailed        StepState = "failed"
	StepIndeterminate StepState = "indeterminate"
)

// ErrIndeterminate marks an intent-recorded step whose outcome is unknown; it is never replayed.
var ErrIndeterminate = errors.New("step outcome indeterminate, manual recovery required")

// Resume returns at most one next step for runID, read only from persisted receipts. Completed
// steps are never returned. A failed step routes to its pending recovery steps.
func Resume(graph Graph, runID string, receipts []validationv1alpha1.OperationReceipt) ([]Step, error) {
	states := map[string]validationv1alpha1.ReceiptState{}
	for _, receipt := range receipts {
		if receipt.RunID == runID {
			states[receipt.Digest] = receipt.State
		}
	}
	for _, step := range graph.Steps {
		switch stateOf(states, step.PlanStepDigest) {
		case StepCompleted:
			continue
		case StepPending:
			return []Step{step}, nil
		case StepFailed:
			return resumeCleanup(graph, step, states)
		default:
			return nil, fmt.Errorf("resume run %s step %d: %w", runID, step.Ordinal, ErrIndeterminate)
		}
	}
	return nil, nil
}

// resumeCleanup returns the first pending recovery step of a failed step, or none when the
// failed step declares no recovery.
func resumeCleanup(graph Graph, failed Step, states map[string]validationv1alpha1.ReceiptState) ([]Step, error) {
	if failed.RecoveryType == "" {
		return nil, nil
	}
	found := false
	for _, step := range graph.Steps {
		if step.OperationType != failed.RecoveryType {
			continue
		}
		found = true
		switch stateOf(states, step.PlanStepDigest) {
		case StepCompleted:
			continue
		case StepPending:
			return []Step{step}, nil
		default:
			return nil, fmt.Errorf("recovery step %d: %w", step.Ordinal, ErrIndeterminate)
		}
	}
	if !found {
		return nil, fmt.Errorf("failed step %d recovery %q: no plan step", failed.Ordinal, failed.RecoveryType)
	}
	return nil, nil
}

// stateOf maps a receipt state to its resume state. Only applied and cleanup-verified count as
// completed; intent-recorded is indeterminate.
func stateOf(states map[string]validationv1alpha1.ReceiptState, digest string) StepState {
	state, recorded := states[digest]
	if !recorded {
		return StepPending
	}
	switch state {
	case validationv1alpha1.ReceiptStateApplied, validationv1alpha1.ReceiptStateCleanupVerified:
		return StepCompleted
	case validationv1alpha1.ReceiptStateFailed:
		return StepFailed
	default:
		return StepIndeterminate
	}
}

// InvalidatesApproval reports whether approval of old no longer covers updated. Any change to
// the recipe digest, step count, invocation digest or plan-step digest invalidates it.
func InvalidatesApproval(old, updated Graph) bool {
	if old.RecipeDigest != updated.RecipeDigest || len(old.Steps) != len(updated.Steps) {
		return true
	}
	for index := range old.Steps {
		if old.Steps[index].PlanStepDigest != updated.Steps[index].PlanStepDigest ||
			old.Steps[index].InvocationDigest != updated.Steps[index].InvocationDigest {
			return true
		}
	}
	return false
}
