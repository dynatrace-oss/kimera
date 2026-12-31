package recoveryreconcile

import (
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

// runEvent is the exact run-observation alphabet of the break-glass matrix. F is the
// controller cleanup finalizer; phase is a wildcard in E5 and E6 because deletion state
// already determines the outcome.
type runEvent int

const (
	runEventInvalid runEvent = iota
	eventE1                  // UID matches, deletion pending, phase ManualRecoveryRequired, F present
	eventE2                  // UID matches, deletion pending, phase ManualRecoveryRequired, F absent
	eventE3                  // UID matches, deletion pending, phase not ManualRecoveryRequired, F present
	eventE4                  // UID matches, deletion pending, phase not ManualRecoveryRequired, F absent
	eventE5                  // UID matches, deletionTimestamp absent, F present
	eventE6                  // UID matches, deletionTimestamp absent, F absent
	eventE7                  // no object exists at the referenced namespace and name
	eventE8                  // an object exists but its UID differs
	eventE9                  // the run read returns an error other than NotFound
)

func hasControllerFinalizer(run *validationv1alpha1.ValidationRun) bool {
	for _, finalizer := range run.Finalizers {
		if finalizer == validationv1alpha1.RunCleanupFinalizer {
			return true
		}
	}
	return false
}

// classifyRunObservation maps one read result onto the exact event alphabet.
func classifyRunObservation(run *validationv1alpha1.ValidationRun, readErr error, runUID string) runEvent {
	if readErr != nil {
		if apierrors.IsNotFound(readErr) {
			return eventE7
		}
		return eventE9
	}
	if string(run.UID) != runUID {
		return eventE8
	}
	finalizer := hasControllerFinalizer(run)
	if run.DeletionTimestamp == nil {
		if finalizer {
			return eventE5
		}
		return eventE6
	}
	if run.Status.Phase == validationv1alpha1.PhaseManualRecoveryRequired {
		if finalizer {
			return eventE1
		}
		return eventE2
	}
	if finalizer {
		return eventE3
	}
	return eventE4
}

// recordStateKey is the exact record-state alphabet of the matrix. P means persistedAt and
// M means finalizerRemovalStartedAt.
type recordStateKey int

const (
	recordStateInvalid recordStateKey = iota
	recordU                           // state absent or empty before the first status write
	recordN                           // Pending, P absent, M absent
	recordR0                          // Recorded, P present, M absent
	recordR1                          // Recorded, P present, M present
	recordT1                          // terminal Refused
	recordT2                          // terminal Superseded
	recordT3                          // terminal FinalizerRemoved
)

func classifyRecordState(record *validationv1alpha1.RunRecoveryRecord) recordStateKey {
	switch record.Status.State {
	case "":
		return recordU
	case validationv1alpha1.RecoveryRecordPending:
		return recordN
	case validationv1alpha1.RecoveryRecordRecorded:
		if record.Status.FinalizerRemovalStartedAt != nil {
			return recordR1
		}
		return recordR0
	case validationv1alpha1.RecoveryRecordRefused:
		return recordT1
	case validationv1alpha1.RecoveryRecordSuperseded:
		return recordT2
	case validationv1alpha1.RecoveryRecordFinalizerRemoved:
		return recordT3
	default:
		return recordStateInvalid
	}
}

// malformedLegacyEvidence reports whether a pre-upgrade record carries content outside the
// normal shape for its persistence cutover: nonempty residuals, any operation evidence,
// quarantine references or post-cutover timestamps in a pre-cutover record are never
// persistence proof. Legacy terminal records and legacy Recorded records missing only the
// additive operation evidence array are normal legacy shapes, never malformed.
func malformedLegacyEvidence(record *validationv1alpha1.RunRecoveryRecord) bool {
	state := record.Status.State
	if record.Status.PersistedAt == nil {
		if len(record.Status.OperationEvidence) > 0 || len(record.Status.QuarantineRefs) > 0 {
			return true
		}
		if record.Status.FinalizerRemovalStartedAt != nil || record.Status.FinalizerRemovedAt != nil {
			return true
		}
		if len(record.Status.Residuals) > 0 {
			return true
		}
		// A Recorded record without persistedAt contradicts the persistence cutover in both
		// schema generations: it is never persistence proof.
		if state == validationv1alpha1.RecoveryRecordRecorded {
			return true
		}
		return false
	}
	// persistedAt is the sole evidence-persistence cutover: a Pending record carrying it is
	// incoherent in every schema generation and never enters the matrix as a normal input.
	if state == validationv1alpha1.RecoveryRecordPending || state == "" {
		return true
	}
	return false
}

func runKeyForRecord(record *validationv1alpha1.RunRecoveryRecord) client.ObjectKey {
	return client.ObjectKey{Namespace: record.Spec.RunRef.Namespace, Name: record.Spec.RunRef.Name}
}
