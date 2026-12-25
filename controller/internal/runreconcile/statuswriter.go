package runreconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

const (
	defaultMaxStatusBytes  = 256 * 1024
	defaultStatusConflicts = 8
	maxReceipts            = 64
	residualReceiptReserve = 8
	maxPlannedOperations   = maxReceipts - residualReceiptReserve
	maxReceiptResult       = 255
	maxReceiptBundleRef    = 512
	maxReceiptDigest       = 128
	maxReceiptTargetUID    = 255
)

var (
	// ErrStatusTooLarge marks a status write refused before it could exceed the serialized ceiling.
	ErrStatusTooLarge = errors.New("validationrun status exceeds serialized byte ceiling")
	// ErrStatusConflictExhausted marks a bounded conflict retry budget exhausted without a write.
	ErrStatusConflictExhausted = errors.New("validationrun status conflict retry budget exhausted")
	// ErrReceiptEvidence marks an attempt to mutate or drop durable receipt correlation evidence.
	ErrReceiptEvidence = errors.New("operation receipt evidence violation")
)

// StatusWriterOptions bounds each write attempt. Zero values select the production bounds.
type StatusWriterOptions struct {
	MaxBytes     int
	MaxConflicts int
}

// StatusWriter writes ValidationRun status with fresh reads and bounded conflict retry.
type StatusWriter struct {
	reader       client.Reader
	writer       client.Client
	maxBytes     int
	maxConflicts int
}

// NewStatusWriter constructs a status writer. The reader must be the direct API reader in
// production so conflict retry cannot reuse a stale informer object.
func NewStatusWriter(reader client.Reader, writer client.Client, options StatusWriterOptions) *StatusWriter {
	maxBytes := options.MaxBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxStatusBytes
	}
	maxConflicts := options.MaxConflicts
	if maxConflicts == 0 {
		maxConflicts = defaultStatusConflicts
	}
	return &StatusWriter{reader: reader, writer: writer, maxBytes: maxBytes, maxConflicts: maxConflicts}
}

// upsertReceipt inserts a new correlation record or advances the record keyed by operation ID.
// Existing digest, target UID, result and bundle reference are never rewritten. Advancement may
// fill previously unknown facts; correction of recorded fact requires a fresh superseding record.
func upsertReceipt(status *validationv1alpha1.ValidationRunStatus, incoming validationv1alpha1.OperationReceipt) error {
	if incoming.OperationID == "" || incoming.RunID == "" {
		return fmt.Errorf("upsert receipt: %w: missing correlation identifier", ErrReceiptEvidence)
	}
	if !knownReceiptState(incoming.State) {
		return fmt.Errorf("upsert receipt %s: %w: state %q outside the closed vocabulary", incoming.OperationID, ErrReceiptEvidence, incoming.State)
	}
	if len(incoming.Digest) > maxReceiptDigest || len(incoming.TargetUID) > maxReceiptTargetUID || len(incoming.Result) > maxReceiptResult || len(incoming.BundleRef) > maxReceiptBundleRef {
		return fmt.Errorf("upsert receipt %s: %w: optional field outside bound", incoming.OperationID, ErrReceiptEvidence)
	}
	for i := range status.Receipts {
		existing := &status.Receipts[i]
		if existing.OperationID != incoming.OperationID {
			continue
		}
		if existing.RunID != incoming.RunID {
			return fmt.Errorf("upsert receipt %s: %w: run identifier mismatch", incoming.OperationID, ErrReceiptEvidence)
		}
		if receiptStateRegression(existing.State, incoming.State) {
			return fmt.Errorf("upsert receipt %s: %w: state regression from %s to %s", incoming.OperationID, ErrReceiptEvidence, existing.State, incoming.State)
		}
		existing.State = incoming.State
		if existing.Digest == "" {
			existing.Digest = incoming.Digest
		}
		if existing.TargetUID == "" {
			existing.TargetUID = incoming.TargetUID
		}
		if existing.Result == "" {
			existing.Result = incoming.Result
		}
		if existing.BundleRef == "" {
			existing.BundleRef = incoming.BundleRef
		}
		sortReceipts(status.Receipts)
		return nil
	}
	if len(status.Receipts) >= maxReceipts {
		return fmt.Errorf("upsert receipt %s: %w: receipt bound reached", incoming.OperationID, ErrReceiptEvidence)
	}
	status.Receipts = append(status.Receipts, incoming)
	sortReceipts(status.Receipts)
	return nil
}

// knownReceiptState closes the receipt-state vocabulary on entry, not only on regression.
func knownReceiptState(state validationv1alpha1.ReceiptState) bool {
	switch state {
	case validationv1alpha1.ReceiptStateIntentRecorded, validationv1alpha1.ReceiptStateApplied, validationv1alpha1.ReceiptStateFailed, validationv1alpha1.ReceiptStateCleanupVerified:
		return true
	default:
		return false
	}
}

// knownOutcome closes the terminal outcome vocabulary: the journal-migration contract makes
// terminal states carry outcome evidence, and evidence outside the vocabulary is no evidence.
func knownOutcome(outcome validationv1alpha1.RunOutcome) bool {
	switch outcome {
	case validationv1alpha1.OutcomeSucceeded, validationv1alpha1.OutcomeFailed, validationv1alpha1.OutcomeCancelled, validationv1alpha1.OutcomeTimedOut, validationv1alpha1.OutcomeCleanupFailed:
		return true
	default:
		return false
	}
}

// receiptStateRegression implements receipt monotonicity: states advance intent-recorded to
// applied to a terminal state, terminal states never change, and the two terminal states are
// unordered with each other because no legal path crosses them.
func receiptStateRegression(existing, incoming validationv1alpha1.ReceiptState) bool {
	rank := func(state validationv1alpha1.ReceiptState) int {
		switch state {
		case validationv1alpha1.ReceiptStateIntentRecorded:
			return 0
		case validationv1alpha1.ReceiptStateApplied:
			return 1
		case validationv1alpha1.ReceiptStateFailed, validationv1alpha1.ReceiptStateCleanupVerified:
			return 2
		default:
			return -1
		}
	}
	if existing == validationv1alpha1.ReceiptStateFailed || existing == validationv1alpha1.ReceiptStateCleanupVerified {
		return incoming != existing
	}
	return rank(incoming) < rank(existing)
}

// RunStatusPatch is the typed, validated unit of ValidationRun status change: phase, outcome,
// conditions and receipts in one value. Arbitrary mutation callbacks do not exist below this
// seam; every status write is a patch the writer validates before application.
type RunStatusPatch struct {
	Phase      validationv1alpha1.RunPhase
	Outcome    validationv1alpha1.RunOutcome
	Conditions []apicommon.Condition
	Receipts   []validationv1alpha1.OperationReceipt
}

// ApplyPatch derives the patch from the fresh object, validates it, and writes the status.
// Conflict retry re-derives the patch from the newly read object, so a stale resourceVersion
// never applies a decision computed from facts that have since changed.
func (w *StatusWriter) ApplyPatch(ctx context.Context, key client.ObjectKey, derive func(fresh *validationv1alpha1.ValidationRun) (RunStatusPatch, error)) error {
	var lastConflict error
	for range w.maxConflicts {
		current := &validationv1alpha1.ValidationRun{}
		if err := w.reader.Get(ctx, key, current); err != nil {
			return fmt.Errorf("read validationrun before status write: %w", wrapAPIError(err, runGetOperation(key)))
		}
		patch, err := derive(current)
		if err != nil {
			return err
		}
		if err := applyStatusPatch(current, patch); err != nil {
			return err
		}
		serialized, err := json.Marshal(current.Status)
		if err != nil {
			return fmt.Errorf("encode validationrun status: %w", err)
		}
		if len(serialized) > w.maxBytes {
			return fmt.Errorf("write validationrun status: %w", ErrStatusTooLarge)
		}
		err = w.writer.Status().Update(ctx, current)
		if err == nil {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("write validationrun status: %w", wrapAPIError(err, runStatusOperation(key)))
		}
		lastConflict = err
	}
	return fmt.Errorf("write validationrun status: %w: %v", ErrStatusConflictExhausted, lastConflict)
}

// applyStatusPatch validates phase legality, outcome discipline, receipt monotonicity and
// bounds, then applies the patch value to the object in one pass.
func applyStatusPatch(run *validationv1alpha1.ValidationRun, patch RunStatusPatch) error {
	effectivePhase := run.Status.Phase
	if patch.Phase != "" {
		if !knownPhase(patch.Phase) {
			return fmt.Errorf("status patch: phase %q is outside the lifecycle vocabulary", patch.Phase)
		}
		effectivePhase = patch.Phase
	}
	if patch.Outcome != "" && effectivePhase != validationv1alpha1.PhaseCompleted {
		return fmt.Errorf("status patch: outcome discipline violated outside Completed")
	}
	if patch.Outcome != "" && !knownOutcome(patch.Outcome) {
		return fmt.Errorf("status patch: outcome %q is outside the outcome vocabulary", patch.Outcome)
	}
	if patch.Phase == validationv1alpha1.PhaseCompleted && patch.Outcome == "" {
		return fmt.Errorf("status patch: Completed transition without outcome evidence")
	}
	if patch.Phase != "" {
		run.Status.Phase = patch.Phase
		if patch.Phase == validationv1alpha1.PhaseCompleted {
			run.Status.Outcome = patch.Outcome
		} else {
			run.Status.Outcome = ""
		}
	}
	for _, condition := range patch.Conditions {
		upsertCondition(&run.Status, condition)
	}
	for _, receipt := range patch.Receipts {
		if err := upsertReceipt(&run.Status, receipt); err != nil {
			return err
		}
	}
	run.Status.ObservedGeneration = run.Generation
	return nil
}

// upsertCondition replaces the condition keyed by type, preserving the transition time when
// status, reason and message are unchanged, bounded by the condition ceiling. Unknown types
// are ignored because the condition vocabulary is closed.
func upsertCondition(status *validationv1alpha1.ValidationRunStatus, incoming apicommon.Condition) {
	if !slices.Contains(OwnedConditionTypes(), incoming.Type) {
		return
	}
	for i := range status.Conditions {
		existing := &status.Conditions[i]
		if existing.Type != incoming.Type {
			continue
		}
		if existing.Status == incoming.Status && existing.Reason == incoming.Reason && existing.Message == incoming.Message {
			incoming.LastTransitionTime = existing.LastTransitionTime
		}
		status.Conditions[i] = incoming
		sortConditions(status.Conditions)
		return
	}
	if len(status.Conditions) >= maxConditions {
		return
	}
	status.Conditions = append(status.Conditions, incoming)
	sortConditions(status.Conditions)
}

// appendPatchCondition adds one fully formed condition to the patch under construction.
func appendPatchCondition(patch *RunStatusPatch, generation int64, condType string, conditionStatus apicommon.ConditionStatus, reason, message string, now time.Time) {
	patch.Conditions = append(patch.Conditions, apicommon.Condition{
		Type:               condType,
		Status:             conditionStatus,
		ObservedGeneration: generation,
		LastTransitionTime: apicommon.Timestamp(conditionTimestamp(now)),
		Reason:             reason,
		Message:            message,
	})
}

func sortReceipts(receipts []validationv1alpha1.OperationReceipt) {
	slices.SortFunc(receipts, func(a, b validationv1alpha1.OperationReceipt) int {
		switch {
		case a.OperationID < b.OperationID:
			return -1
		case a.OperationID > b.OperationID:
			return 1
		default:
			return 0
		}
	})
}

func receiptByOperationID(status *validationv1alpha1.ValidationRunStatus, operationID string) (validationv1alpha1.OperationReceipt, bool) {
	for _, receipt := range status.Receipts {
		if receipt.OperationID == operationID {
			return receipt, true
		}
	}
	return validationv1alpha1.OperationReceipt{}, false
}
