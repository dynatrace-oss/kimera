package recoveryreconcile

import (
	"context"
	"fmt"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

type operationTypeSet interface {
	Resolve(operationType string) (runexec.Executor, error)
}

type ReconcilerDependencies struct {
	Reader   client.Reader
	Writer   client.Client
	Config   operatorconfig.Config
	Registry operationTypeSet
	Catalog  *operations.Document
	Clock    func() time.Time
}

type Reconciler struct {
	reader   client.Reader
	writer   client.Client
	config   operatorconfig.Config
	registry operationTypeSet
	catalog  *operations.Document
	clock    func() time.Time
}

func NewReconciler(deps ReconcilerDependencies) *Reconciler {
	clock := deps.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Reconciler{reader: deps.Reader, writer: deps.Writer, config: deps.Config, registry: deps.Registry, catalog: deps.Catalog, clock: clock}
}

func (r *Reconciler) now() string {
	return r.clock().UTC().Format(time.RFC3339)
}

// Reconcile is the matrix-driven break-glass processor. Record-shape and legacy-evidence
// classification run first, then the exact state-by-event matrix decides every write.
// Terminal states hold; malformed legacy shapes converge to Superseded with
// legacy-evidence-unmapped while every readable array is preserved.
// matrixProgressRequeue is the immediate matrix-continuation cadence, matching the
// runreconcile phase-progress boundary idiom.
const matrixProgressRequeue = 10 * time.Millisecond

func (r *Reconciler) Reconcile(ctx context.Context, key client.ObjectKey) (reconcile.Result, error) {
	record := &validationv1alpha1.RunRecoveryRecord{}
	if err := r.reader.Get(ctx, key, record); err != nil {
		if apierrors.IsNotFound(err) {
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, fmt.Errorf("read runrecoveryrecord: %w", err)
	}
	state := classifyRecordState(record)
	if state == recordStateInvalid {
		return reconcile.Result{}, fmt.Errorf("process runrecoveryrecord: unknown state %q", record.Status.State)
	}
	if state == recordT1 || state == recordT2 || state == recordT3 {
		return reconcile.Result{}, nil
	}
	if malformedLegacyEvidence(record) {
		return reconcile.Result{}, r.writeLegacySuperseded(ctx, key, record)
	}
	if state == recordU {
		return reconcile.Result{RequeueAfter: matrixProgressRequeue}, r.writeInitialPending(ctx, key)
	}

	run := &validationv1alpha1.ValidationRun{}
	readErr := r.reader.Get(ctx, runKeyForRecord(record), run)
	event := classifyRunObservation(run, readErr, record.Spec.RunRef.UID)
	if event == eventE9 {
		return reconcile.Result{}, fmt.Errorf("read validationrun for recovery record: %w", readErr)
	}

	switch state {
	case recordN:
		return r.dispatchPending(ctx, key, run, event)
	case recordR0:
		return r.dispatchRecordedPreMarker(ctx, key, record, run, event)
	case recordR1:
		return r.dispatchRecordedPostMarker(ctx, key, record, run, event)
	}
	return reconcile.Result{}, fmt.Errorf("process runrecoveryrecord: unreachable matrix state")
}

// writeInitialPending is the INIT matrix action: state Pending with the schema-required
// nonnil empty residuals array and every post-cutover field absent.
func (r *Reconciler) writeInitialPending(ctx context.Context, key client.ObjectKey) error {
	empty := []validationv1alpha1.RecoveryResidual{}
	return r.writeRecordStatus(ctx, key, "", func(*validationv1alpha1.RunRecoveryRecord) (RecoveryRecordStatusPatch, error) {
		return RecoveryRecordStatusPatch{State: validationv1alpha1.RecoveryRecordPending, Residuals: &empty}, nil
	})
}

// writeLegacySuperseded is the malformed-legacy terminal write: one preserving patch with the
// exact legacy supersede reason. persistedAt is never fabricated; arrays are never reset.
func (r *Reconciler) writeLegacySuperseded(ctx context.Context, key client.ObjectKey, record *validationv1alpha1.RunRecoveryRecord) error {
	source := record.Status.State
	return r.writeRecordStatus(ctx, key, source, func(fresh *validationv1alpha1.RunRecoveryRecord) (RecoveryRecordStatusPatch, error) {
		if !malformedLegacyEvidence(fresh) {
			return RecoveryRecordStatusPatch{}, errRecordStaleTransition
		}
		patch := RecoveryRecordStatusPatch{State: validationv1alpha1.RecoveryRecordSuperseded, SupersedeReason: validationv1alpha1.SupersedeLegacyEvidenceUnmapped}
		if fresh.Status.Residuals == nil {
			empty := []validationv1alpha1.RecoveryResidual{}
			patch.Residuals = &empty
		}
		return patch, nil
	})
}

// dispatchPending is the N row: COPY on E1/E2, refusal with the exact reason otherwise.
func (r *Reconciler) dispatchPending(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun, event runEvent) (reconcile.Result, error) {
	switch event {
	case eventE1, eventE2:
		return reconcile.Result{RequeueAfter: matrixProgressRequeue}, r.writeEvidenceRecorded(ctx, key, run)
	case eventE3, eventE4:
		return reconcile.Result{}, r.writeRefusal(ctx, key, "run-not-manual-recovery")
	case eventE5, eventE6:
		return reconcile.Result{}, r.writeRefusal(ctx, key, "run-not-deletion-pending")
	case eventE7:
		return reconcile.Result{}, r.writeRefusal(ctx, key, "run-not-found")
	case eventE8:
		return reconcile.Result{}, r.writeRefusal(ctx, key, "run-uid-mismatch")
	}
	return reconcile.Result{}, fmt.Errorf("process runrecoveryrecord: unreachable pending event")
}

// writeRefusal is lawful only pre-cutover: the writer rejects it whenever the fresh state is
// outside the initial pair or persistedAt exists.
func (r *Reconciler) writeRefusal(ctx context.Context, key client.ObjectKey, reason string) error {
	empty := []validationv1alpha1.RecoveryResidual{}
	return r.writeRecordStatus(ctx, key, validationv1alpha1.RecoveryRecordPending, func(fresh *validationv1alpha1.RunRecoveryRecord) (RecoveryRecordStatusPatch, error) {
		if fresh.Status.PersistedAt != nil {
			return RecoveryRecordStatusPatch{}, errRecordStaleTransition
		}
		return RecoveryRecordStatusPatch{State: validationv1alpha1.RecoveryRecordRefused, RefusalReason: reason, Residuals: &empty}, nil
	})
}

// writeEvidenceRecorded is the COPY matrix action: persistedAt, residuals and operation
// evidence in one status write. Quarantine assurance never runs before this write succeeds.
func (r *Reconciler) writeEvidenceRecorded(ctx context.Context, key client.ObjectKey, run *validationv1alpha1.ValidationRun) error {
	evidence, err := r.copyOperationEvidence(ctx, run)
	if err != nil {
		return err
	}
	persisted := r.now()
	return r.writeRecordStatus(ctx, key, validationv1alpha1.RecoveryRecordPending, func(fresh *validationv1alpha1.RunRecoveryRecord) (RecoveryRecordStatusPatch, error) {
		return RecoveryRecordStatusPatch{
			State:             validationv1alpha1.RecoveryRecordRecorded,
			PersistedAt:       &persisted,
			Residuals:         &evidence.residuals,
			OperationEvidence: &evidence.rows,
		}, nil
	})
}

// writeSuperseded is the SUP matrix action: terminal evidence-preserving supersede with the
// exact closed reason. Arrays, timestamps and references are never rewritten.
func (r *Reconciler) writeSuperseded(ctx context.Context, key client.ObjectKey, reason validationv1alpha1.RecoverySupersedeReason) error {
	return r.writeRecordStatus(ctx, key, validationv1alpha1.RecoveryRecordRecorded, func(*validationv1alpha1.RunRecoveryRecord) (RecoveryRecordStatusPatch, error) {
		return RecoveryRecordStatusPatch{State: validationv1alpha1.RecoveryRecordSuperseded, SupersedeReason: reason}, nil
	})
}

// dispatchRecordedPreMarker is the R0 row: PREPARE on E1/E2, supersede with the exact reason
// on every invalid or absent observation.
func (r *Reconciler) dispatchRecordedPreMarker(ctx context.Context, key client.ObjectKey, record *validationv1alpha1.RunRecoveryRecord, run *validationv1alpha1.ValidationRun, event runEvent) (reconcile.Result, error) {
	switch event {
	case eventE1, eventE2:
		return r.prepareRemoval(ctx, key, record)
	case eventE3, eventE4:
		return reconcile.Result{}, r.writeSuperseded(ctx, key, validationv1alpha1.SupersedeRunLeftManualRecovery)
	case eventE5, eventE6:
		return reconcile.Result{}, r.writeSuperseded(ctx, key, validationv1alpha1.SupersedeRunNotDeletionPending)
	case eventE7, eventE8:
		return reconcile.Result{}, r.writeSuperseded(ctx, key, validationv1alpha1.SupersedeRunAbsentBeforeRemoval)
	}
	return reconcile.Result{}, fmt.Errorf("process runrecoveryrecord: unreachable pre-marker event")
}

// prepareRemoval is the ordered PREPARE protocol: revalidate, assure quarantine, persist
// references, sweep guards, reread and revalidate, then write the removal marker in one
// preserving patch verified before any removal write. Either validation observing E3 through
// E8 abandons assurance and lets the R0 matrix cell for that observation decide. A final E2
// observation writes FinalizerRemoved without a marker because no removal write is needed.
func (r *Reconciler) prepareRemoval(ctx context.Context, key client.ObjectKey, record *validationv1alpha1.RunRecoveryRecord) (reconcile.Result, error) {
	run := &validationv1alpha1.ValidationRun{}
	readErr := r.reader.Get(ctx, runKeyForRecord(record), run)
	entryEvent := classifyRunObservation(run, readErr, record.Spec.RunRef.UID)
	if entryEvent == eventE9 {
		return reconcile.Result{}, fmt.Errorf("revalidate run before quarantine assurance: %w", readErr)
	}
	if entryEvent != eventE1 && entryEvent != eventE2 {
		return r.dispatchRecordedPreMarker(ctx, key, record, run, entryEvent)
	}
	quarantineNames, err := r.assureQuarantine(ctx, run)
	if err != nil {
		return reconcile.Result{}, err
	}
	if err := r.writeQuarantineRefs(ctx, key, quarantineNames); err != nil {
		return reconcile.Result{}, err
	}
	if err := r.sweepGuards(ctx, run); err != nil {
		return reconcile.Result{}, err
	}
	fresh := &validationv1alpha1.ValidationRun{}
	readErr = r.reader.Get(ctx, runKeyForRecord(record), fresh)
	finalEvent := classifyRunObservation(fresh, readErr, record.Spec.RunRef.UID)
	if finalEvent == eventE9 {
		return reconcile.Result{}, fmt.Errorf("revalidate run before removal marker: %w", readErr)
	}
	if finalEvent != eventE1 && finalEvent != eventE2 {
		return r.dispatchRecordedPreMarker(ctx, key, record, fresh, finalEvent)
	}
	if finalEvent == eventE2 {
		return reconcile.Result{}, r.writeFinalizerRemoved(ctx, key)
	}
	started := r.now()
	if err := r.writeRecordStatus(ctx, key, validationv1alpha1.RecoveryRecordRecorded, func(freshRecord *validationv1alpha1.RunRecoveryRecord) (RecoveryRecordStatusPatch, error) {
		if freshRecord.Status.FinalizerRemovalStartedAt != nil {
			return RecoveryRecordStatusPatch{}, errRecordStaleTransition
		}
		return RecoveryRecordStatusPatch{FinalizerRemovalStartedAt: &started}, nil
	}); err != nil {
		return reconcile.Result{}, err
	}
	return reconcile.Result{RequeueAfter: matrixProgressRequeue}, nil
}

// dispatchRecordedPostMarker is the R1 row: REMOVE on E1, terminal FinalizerRemoved on every
// observation proving no removal work remains, supersede on invalid-with-finalizer-present.
func (r *Reconciler) dispatchRecordedPostMarker(ctx context.Context, key client.ObjectKey, record *validationv1alpha1.RunRecoveryRecord, run *validationv1alpha1.ValidationRun, event runEvent) (reconcile.Result, error) {
	switch event {
	case eventE1:
		return r.removeFinalizer(ctx, key, record)
	case eventE2, eventE4, eventE6, eventE7, eventE8:
		return reconcile.Result{}, r.writeFinalizerRemoved(ctx, key)
	case eventE3:
		return reconcile.Result{}, r.writeSuperseded(ctx, key, validationv1alpha1.SupersedeRunLeftManualRecovery)
	case eventE5:
		return reconcile.Result{}, r.writeSuperseded(ctx, key, validationv1alpha1.SupersedeRunNotDeletionPending)
	}
	return reconcile.Result{}, fmt.Errorf("process runrecoveryrecord: unreachable post-marker event")
}

// removalOutcome is the typed result of the break-glass removal helper.
type removalOutcome int

const (
	removalError removalOutcome = iota
	removalRemoved
	removalAlreadyAbsent
	removalValidationLost
)

// removeFinalizer runs the post-marker removal protocol: the helper revalidates before every
// update attempt, and validation loss performs no update.
func (r *Reconciler) removeFinalizer(ctx context.Context, key client.ObjectKey, record *validationv1alpha1.RunRecoveryRecord) (reconcile.Result, error) {
	outcome, event, err := r.removeRunFinalizer(ctx, record)
	if err != nil {
		return reconcile.Result{}, err
	}
	switch outcome {
	case removalRemoved, removalAlreadyAbsent:
		return reconcile.Result{}, r.writeFinalizerRemoved(ctx, key)
	case removalValidationLost:
		fresh := &validationv1alpha1.ValidationRun{}
		readErr := r.reader.Get(ctx, runKeyForRecord(record), fresh)
		freshEvent := event
		if readErr == nil || apierrors.IsNotFound(readErr) {
			freshEvent = classifyRunObservation(fresh, readErr, record.Spec.RunRef.UID)
		}
		if freshEvent == eventE9 {
			return reconcile.Result{}, fmt.Errorf("classify validation-lost run observation: %w", readErr)
		}
		return r.dispatchRecordedPostMarker(ctx, key, record, fresh, freshEvent)
	}
	return reconcile.Result{}, fmt.Errorf("process runrecoveryrecord: unreachable removal outcome")
}

// removeRunFinalizer is the only finalizer-write path of the break-glass machine. It rereads
// the run before every update attempt and requires exact UID, nonnil deletionTimestamp and
// phase ManualRecoveryRequired before it writes. It removes only the controller finalizer
// token and rebuilds the list from a fresh read after every conflict.
func (r *Reconciler) removeRunFinalizer(ctx context.Context, record *validationv1alpha1.RunRecoveryRecord) (removalOutcome, runEvent, error) {
	key := runKeyForRecord(record)
	outcome := removalValidationLost
	var event runEvent
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		run := &validationv1alpha1.ValidationRun{}
		err := r.reader.Get(ctx, key, run)
		event = classifyRunObservation(run, err, record.Spec.RunRef.UID)
		switch event {
		case eventE9:
			outcome = removalError
			return fmt.Errorf("read validationrun before finalizer removal: %w", err)
		case eventE1:
			// the only writing shape
		case eventE2, eventE4, eventE6, eventE7, eventE8:
			outcome = removalAlreadyAbsent
			return nil
		default:
			outcome = removalValidationLost
			return nil
		}
		index := slices.Index(run.Finalizers, validationv1alpha1.RunCleanupFinalizer)
		if index < 0 {
			outcome = removalAlreadyAbsent
			return nil
		}
		run.Finalizers = slices.Delete(run.Finalizers, index, index+1)
		if err := r.writer.Update(ctx, run); err != nil {
			return fmt.Errorf("remove validationrun cleanup finalizer: %w", err)
		}
		outcome = removalRemoved
		return nil
	}); err != nil {
		return removalError, event, err
	}
	return outcome, event, nil
}

func (r *Reconciler) writeFinalizerRemoved(ctx context.Context, key client.ObjectKey) error {
	removed := r.now()
	return r.writeRecordStatus(ctx, key, validationv1alpha1.RecoveryRecordRecorded, func(*validationv1alpha1.RunRecoveryRecord) (RecoveryRecordStatusPatch, error) {
		return RecoveryRecordStatusPatch{State: validationv1alpha1.RecoveryRecordFinalizerRemoved, FinalizerRemovedAt: &removed}, nil
	})
}

func (r *Reconciler) writeQuarantineRefs(ctx context.Context, key client.ObjectKey, names []string) error {
	refs := append([]string{}, names...)
	return r.writeRecordStatus(ctx, key, validationv1alpha1.RecoveryRecordRecorded, func(*validationv1alpha1.RunRecoveryRecord) (RecoveryRecordStatusPatch, error) {
		return RecoveryRecordStatusPatch{QuarantineRefs: &refs}, nil
	})
}

// bindRecoveryPlan reconstructs the positional plan from operator-configured identity.
// Recovery performs no live target or environment validation.
func (r *Reconciler) bindRecoveryPlan(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe) ([]runplan.BoundInvocation, error) {
	catalog := r.catalog
	if catalog == nil {
		var err error
		catalog, err = operations.LoadEmbedded()
		if err != nil {
			return nil, fmt.Errorf("load embedded operation registry: %w", err)
		}
	}
	digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		return nil, fmt.Errorf("reconstruct recovery recipe digest: %w", err)
	}
	if digest != run.Spec.RecipeDigest {
		return nil, fmt.Errorf("recovery recipe digest mismatch")
	}
	sequence, err := operations.ValidateRecipeOperations(recipe.Spec, catalog)
	if err != nil {
		return nil, fmt.Errorf("validate recovery recipe: %w", err)
	}
	identities := make([]operations.NamespaceIdentity, 0, len(r.config.ManagedNamespaces))
	for _, namespace := range r.config.ManagedNamespaces {
		identities = append(identities, operations.NamespaceIdentity{Name: namespace.Name, UID: namespace.UID})
	}
	bound, err := runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: run.Spec.Target, Namespaces: identities})
	if err != nil {
		return nil, fmt.Errorf("bind recovery plan: %w", err)
	}
	return bound, nil
}

func namespaceIdentity(managed []operatorconfig.NamespaceIdentity, name string) (operatorconfig.NamespaceIdentity, error) {
	for _, identity := range managed {
		if identity.Name == name {
			return identity, nil
		}
	}
	return operatorconfig.NamespaceIdentity{}, fmt.Errorf("managed namespace identity %q missing", name)
}

// quarantineFailureEvidence reads the machine-owned cleanup failure fact, exactly as the
// manual-recovery track does. Condition display text is never evidence.
func quarantineFailureEvidence(status *validationv1alpha1.ValidationRunStatus) (validationv1alpha1.QuarantineFailureClass, string) {
	if status.CleanupFailure == nil {
		return validationv1alpha1.QuarantineFailureVerificationIncomplete, "verification-incomplete/legacy-evidence-unmapped"
	}
	return status.CleanupFailure.Class, string(status.CleanupFailure.Class) + "/" + string(status.CleanupFailure.Reason)
}

func (r *Reconciler) assureQuarantine(ctx context.Context, run *validationv1alpha1.ValidationRun) ([]string, error) {
	class, reason := quarantineFailureEvidence(&run.Status)
	objects, err := runcontrol.QuarantineObjects(run, r.config.ManagedNamespaces, class, reason)
	if err != nil {
		return nil, fmt.Errorf("build recovery quarantine set: %w", err)
	}
	if err := runcontrol.NewTargetQuarantineManager(r.reader, r.writer).Ensure(ctx, objects); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(objects))
	for _, object := range objects {
		names = append(names, object.Name)
	}
	return names, nil
}

func (r *Reconciler) sweepGuards(ctx context.Context, run *validationv1alpha1.ValidationRun) error {
	lockSet, err := runcontrol.TargetLockSet(run.Spec.Target, r.config.ManagedNamespaces)
	if err != nil {
		return fmt.Errorf("build recovery lock sweep set: %w", err)
	}
	if err := runcontrol.NewTargetLockManager(r.reader, r.writer, r.config.OperatorNamespace, r.clock).Release(ctx, lockSet, string(run.UID)); err != nil {
		return err
	}
	if err := runcontrol.NewMutationSemaphore(r.reader, r.writer, r.config.OperatorNamespace, r.clock).Release(ctx, string(run.UID)); err != nil {
		return err
	}
	return nil
}
