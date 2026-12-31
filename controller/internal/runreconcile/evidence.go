package runreconcile

import (
	"context"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations/opoutwrite"
)

// evidenceVerdict is the exact evaluator outcome vocabulary.
type evidenceVerdict int

const (
	evidenceComplete evidenceVerdict = iota
	evidenceIncomplete
	evidenceRetryable
)

const outputHandlePrefix = "opout-sha256:"

// evaluateEvidence implements the evidence-evaluator contract: exactly complete, incomplete
// or retryable, no operation-type switch, and never vacuously complete. Direct-read API
// failures are retryable; every missing, malformed, mismatched or foreign evidence shape is
// incomplete.
func evaluateEvidence(ctx context.Context, reader client.Reader, run *validationv1alpha1.ValidationRun, requirements []string, plans []runplan.BoundInvocation, operatorNamespace string) evidenceVerdict {
	if len(requirements) == 0 {
		return evidenceIncomplete
	}
	observationRequired := false
	for _, requirement := range requirements {
		switch requirement {
		case "observation_reference":
			observationRequired = true
		case "bundle_reference":
			// The bundle channel is not part of this execution model; its presence can never complete.
			return evidenceIncomplete
		default:
			return evidenceIncomplete
		}
	}
	if !observationRequired || len(plans) == 0 {
		return evidenceIncomplete
	}
	for _, plan := range plans {
		verdict := evaluateObservationStep(ctx, reader, run, plan, operatorNamespace)
		if verdict != evidenceComplete {
			return verdict
		}
	}
	return evidenceComplete
}

func evaluateObservationStep(ctx context.Context, reader client.Reader, run *validationv1alpha1.ValidationRun, plan runplan.BoundInvocation, operatorNamespace string) evidenceVerdict {
	receipt, found := receiptByDigest(&run.Status, plan.PlanStepDigest)
	if !found || receipt.State != validationv1alpha1.ReceiptStateApplied {
		return evidenceIncomplete
	}
	if !strings.HasPrefix(receipt.Result, outputHandlePrefix) {
		return evidenceIncomplete
	}
	// Plan-step receipts are written under the run's own identity, so the receipt run ID
	// and the run UID are one identity here; the opoutwrite evaluator revalidates object
	// identity, digest, embedded invocation digest, schema and ownerReference exactly.
	step := opoutwrite.ExpectedStep{
		Entry:            plan.Entry,
		RunName:          run.Name,
		RunUID:           receipt.RunID,
		OperationID:      receipt.OperationID,
		InvocationDigest: plan.InvocationDigest,
		HandleDigest:     strings.TrimPrefix(receipt.Result, outputHandlePrefix),
	}
	switch opoutwrite.NewEvidenceEvaluator(reader, operatorNamespace).EvaluateStep(ctx, step) {
	case opoutwrite.StepExact:
		return evidenceComplete
	case opoutwrite.StepReadFailure:
		return evidenceRetryable
	default:
		return evidenceIncomplete
	}
}
