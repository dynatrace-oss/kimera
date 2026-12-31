package runreconcile

import (
	"context"
	"errors"
	"fmt"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// unjournaledReceiptToken is the exact static receipt-result token of the unjournaled
// output classification. It is the normal marker; every other nonempty result on an
// intent-recorded receipt is inconsistent intent evidence.
const unjournaledReceiptToken = "operation-output-unjournaled"

// unjournaledOutcome detects the adapter-carried unjournaled-outcome error through either
// element of its chain: the SDK carrier and the definite reason token it translates into.
func unjournaledOutcome(err error) bool {
	var carrier *operations.UnjournaledOutcomeError
	if errors.As(err, &carrier) {
		return true
	}
	var definite *runexec.DefiniteError
	return errors.As(err, &definite) && definite.Reason == unjournaledReceiptToken
}

// errIntentEvidence is the typed evidence error of a classification that found its addressed
// receipt absent or no longer intent-recorded on the fresh object. No write occurs.
var errIntentEvidence = errors.New("unjournaled classification intent evidence violation")

// writeUnjournaledClassification is the one atomic classification write of the unjournaled
// output protocol in both lifecycle directions. It never decomposes into a receipt write plus
// a decision write: the receipt copy, the outcome token and the terminal or structural
// decision commit in the same patch. The addressed receipt is located on the fresh object and
// must still be intent-recorded; correlation fields are copied without rewriting, an empty
// result is filled with the exact token, and any nonempty result is preserved byte-for-byte
// by the receipt upsert discipline.
func (r *Reconciler) writeUnjournaledClassification(ctx context.Context, key client.ObjectKey, receipt validationv1alpha1.OperationReceipt, forward bool) error {
	now := r.clock()
	established := TransitionFacts{CleanupStructuralFailure: true, CleanupFailureReason: validationv1alpha1.CleanupFailureOperationOutputUnjournaled}
	if forward {
		established = TransitionFacts{TerminalFailure: true}
	}
	return r.writeDecisionE(ctx, key, established, func(fresh *validationv1alpha1.ValidationRun, patch *RunStatusPatch) error {
		located, found := receiptByOperationID(&fresh.Status, receipt.OperationID)
		if !found || located.State != validationv1alpha1.ReceiptStateIntentRecorded {
			return fmt.Errorf("%w: receipt %s absent or no longer intent-recorded", errIntentEvidence, receipt.OperationID)
		}
		filled := located
		if filled.Result == "" {
			filled.Result = unjournaledReceiptToken
		}
		patch.Receipts = append(patch.Receipts, filled)
		if forward {
			appendPatchCondition(patch, fresh.Generation, ConditionExecutionComplete, apicommon.ConditionFalse, "OperationOutputUnjournaled", "The outcome of a persisted operation intent cannot be journaled.", now)
			if fresh.Status.TerminalCause == "" {
				cause := validationv1alpha1.TerminalCauseExecutionFailure
				patch.TerminalCause = &cause
			}
			return nil
		}
		if fresh.Status.CleanupFailure == nil && patch.CleanupFailure == nil {
			patch.CleanupFailure = cleanupFailureFactFor(validationv1alpha1.CleanupFailureOperationOutputUnjournaled)
		}
		return nil
	})
}
