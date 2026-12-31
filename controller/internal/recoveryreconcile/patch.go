package recoveryreconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

const recordStatusConflicts = 8

var (
	// ErrRecordConflictExhausted marks a bounded conflict retry budget exhausted without a write.
	ErrRecordConflictExhausted = errors.New("runrecoveryrecord status conflict retry budget exhausted")
	// errRecordStaleTransition marks an abandoned transition: the fresh nonterminal state
	// differs from the source state the transition was computed from.
	errRecordStaleTransition = errors.New("runrecoveryrecord stale transition abandoned")
)

// RecoveryRecordStatusPatch is the typed presence-aware unit of RunRecoveryRecord status
// change. State and reasons use empty strings as no-write markers because every schema value
// is nonempty; timestamps, references and arrays use nil pointers as no-write markers because
// presence is their evidence.
type RecoveryRecordStatusPatch struct {
	State                     validationv1alpha1.RecoveryRecordState
	RefusalReason             string
	SupersedeReason           validationv1alpha1.RecoverySupersedeReason
	PersistedAt               *string
	FinalizerRemovalStartedAt *string
	FinalizerRemovedAt        *string
	Residuals                 *[]validationv1alpha1.RecoveryResidual
	OperationEvidence         *[]validationv1alpha1.RecoveryOperationEvidence
	QuarantineRefs            *[]string
}

func terminalRecordState(state validationv1alpha1.RecoveryRecordState) bool {
	switch state {
	case validationv1alpha1.RecoveryRecordRefused, validationv1alpha1.RecoveryRecordFinalizerRemoved, validationv1alpha1.RecoveryRecordSuperseded:
		return true
	default:
		return false
	}
}

func applyRecordPatch(record *validationv1alpha1.RunRecoveryRecord, patch RecoveryRecordStatusPatch) {
	if patch.State != "" {
		record.Status.State = patch.State
	}
	if patch.RefusalReason != "" {
		record.Status.RefusalReason = patch.RefusalReason
	}
	if patch.SupersedeReason != "" {
		record.Status.SupersedeReason = patch.SupersedeReason
	}
	if patch.PersistedAt != nil {
		value := timestampOf(*patch.PersistedAt)
		record.Status.PersistedAt = &value
	}
	if patch.FinalizerRemovalStartedAt != nil {
		value := timestampOf(*patch.FinalizerRemovalStartedAt)
		record.Status.FinalizerRemovalStartedAt = &value
	}
	if patch.FinalizerRemovedAt != nil {
		value := timestampOf(*patch.FinalizerRemovedAt)
		record.Status.FinalizerRemovedAt = &value
	}
	if patch.Residuals != nil {
		record.Status.Residuals = append([]validationv1alpha1.RecoveryResidual{}, (*patch.Residuals)...)
	}
	if patch.OperationEvidence != nil {
		record.Status.OperationEvidence = append([]validationv1alpha1.RecoveryOperationEvidence{}, (*patch.OperationEvidence)...)
	}
	if patch.QuarantineRefs != nil {
		record.Status.QuarantineRefs = append([]string{}, (*patch.QuarantineRefs)...)
	}
	if record.Status.Residuals == nil {
		record.Status.Residuals = []validationv1alpha1.RecoveryResidual{}
	}
	record.Status.ObservedGeneration = record.Generation
}

func timestampOf(value string) apicommon.Timestamp {
	return apicommon.Timestamp(value)
}

// writeRecordStatus is the matrix-aware status writer. The source state binds the transition:
// a conflict retry rereads the record, writes nothing and ends in HOLD when the fresh state is
// terminal, abandons the stale transition when the fresh nonterminal state differs from the
// source, and rebuilds the patch only while the fresh state still matches it. Persistence is a
// presence-aware merge patch; a full-object status update is forbidden here.
func (r *Reconciler) writeRecordStatus(ctx context.Context, key client.ObjectKey, source validationv1alpha1.RecoveryRecordState, derive func(fresh *validationv1alpha1.RunRecoveryRecord) (RecoveryRecordStatusPatch, error)) error {
	var lastConflict error
	for range recordStatusConflicts {
		current := &validationv1alpha1.RunRecoveryRecord{}
		if err := r.reader.Get(ctx, key, current); err != nil {
			return fmt.Errorf("read runrecoveryrecord before status write: %w", err)
		}
		if terminalRecordState(current.Status.State) {
			return nil
		}
		if source != "" && current.Status.State != source {
			return errRecordStaleTransition
		}
		patch, err := derive(current)
		if err != nil {
			return err
		}
		before := current.DeepCopy()
		applyRecordPatch(current, patch)
		serialized, err := json.Marshal(current.Status)
		if err != nil {
			return fmt.Errorf("encode runrecoveryrecord status: %w", err)
		}
		if len(serialized) > defaultMaxRecordStatusBytes {
			return fmt.Errorf("write runrecoveryrecord status: status exceeds serialized byte ceiling")
		}
		err = r.writer.Status().Patch(ctx, current, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
		if err == nil {
			return r.verifyRecordWriteBack(ctx, key, current)
		}
		if !apierrors.IsConflict(err) {
			return fmt.Errorf("write runrecoveryrecord status: %w", err)
		}
		lastConflict = err
	}
	return fmt.Errorf("write runrecoveryrecord status: %w: %w", ErrRecordConflictExhausted, lastConflict)
}

const defaultMaxRecordStatusBytes = 256 * 1024

// verifyRecordWriteBack confirms the exact persistence facts of the write. Equal resource
// versions prove no intervening write; the deep status comparison then proves the API server
// persisted every written fact byte-for-byte, including the distinction between an absent
// legacy operationEvidence array and an explicit empty array.
func (r *Reconciler) verifyRecordWriteBack(ctx context.Context, key client.ObjectKey, written *validationv1alpha1.RunRecoveryRecord) error {
	stored := &validationv1alpha1.RunRecoveryRecord{}
	if err := r.reader.Get(ctx, key, stored); err != nil {
		return fmt.Errorf("read back runrecoveryrecord status: %w", err)
	}
	if written.ResourceVersion != "" && stored.ResourceVersion != written.ResourceVersion {
		return fmt.Errorf("verify runrecoveryrecord status persistence: resource version %q, want %q", stored.ResourceVersion, written.ResourceVersion)
	}
	if !equality.Semantic.DeepEqual(stored.Status, written.Status) {
		return fmt.Errorf("verify runrecoveryrecord status persistence: stored status diverges from the verified write")
	}
	return nil
}
