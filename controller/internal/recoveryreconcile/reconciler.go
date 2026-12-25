package recoveryreconcile

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runreconcile"
)

type operationTypeSet interface {
	Resolve(operationType string) (runexec.Executor, error)
}

type ReconcilerDependencies struct {
	Reader   client.Reader
	Writer   client.Client
	Config   operatorconfig.Config
	Registry operationTypeSet
	Clock    func() time.Time
}

type Reconciler struct {
	reader   client.Reader
	writer   client.Client
	config   operatorconfig.Config
	registry operationTypeSet
	clock    func() time.Time
}

func NewReconciler(deps ReconcilerDependencies) *Reconciler {
	clock := deps.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Reconciler{reader: deps.Reader, writer: deps.Writer, config: deps.Config, registry: deps.Registry, clock: clock}
}

func (r *Reconciler) Reconcile(ctx context.Context, key client.ObjectKey) (reconcile.Result, error) {
	record := &validationv1alpha1.RunRecoveryRecord{}
	if err := r.reader.Get(ctx, key, record); err != nil {
		if apierrors.IsNotFound(err) {
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, fmt.Errorf("read runrecoveryrecord: %w", err)
	}
	state := record.Status.State
	if state == "" {
		if err := r.writePending(ctx, key); err != nil {
			return reconcile.Result{}, err
		}
		return reconcile.Result{RequeueAfter: time.Millisecond}, nil
	}
	if state == validationv1alpha1.RecoveryRecordRefused || state == validationv1alpha1.RecoveryRecordFinalizerRemoved {
		return reconcile.Result{}, nil
	}

	run, refusal, err := r.validateRun(ctx, record)
	if err != nil {
		return reconcile.Result{}, err
	}
	if refusal != "" {
		if state == validationv1alpha1.RecoveryRecordPending {
			return reconcile.Result{}, r.writeRefusal(ctx, key, refusal)
		}
		return reconcile.Result{}, r.writeRefusal(ctx, key, "run-left-manual-recovery")
	}

	if state == validationv1alpha1.RecoveryRecordPending {
		residuals, err := r.copyResiduals(ctx, run)
		if err != nil {
			return reconcile.Result{}, err
		}
		if err := r.writeRecorded(ctx, key, residuals); err != nil {
			return reconcile.Result{}, err
		}
		state = validationv1alpha1.RecoveryRecordRecorded
	}
	if state != validationv1alpha1.RecoveryRecordRecorded {
		return reconcile.Result{}, fmt.Errorf("process runrecoveryrecord: unknown state %q", record.Status.State)
	}

	run, refusal, err = r.validateRun(ctx, record)
	if err != nil {
		return reconcile.Result{}, err
	}
	if refusal != "" {
		return reconcile.Result{}, r.writeRefusal(ctx, key, "run-left-manual-recovery")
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
	removed, err := r.removeRunFinalizer(ctx, record)
	if err != nil {
		return reconcile.Result{}, err
	}
	if !removed {
		return reconcile.Result{}, nil
	}
	return reconcile.Result{}, r.writeFinalizerRemoved(ctx, key)
}

func (r *Reconciler) validateRun(ctx context.Context, record *validationv1alpha1.RunRecoveryRecord) (*validationv1alpha1.ValidationRun, string, error) {
	run := &validationv1alpha1.ValidationRun{}
	key := client.ObjectKey{Namespace: record.Spec.RunRef.Namespace, Name: record.Spec.RunRef.Name}
	if err := r.reader.Get(ctx, key, run); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, "run-not-found", nil
		}
		return nil, "", fmt.Errorf("read validationrun for recovery record: %w", err)
	}
	if string(run.UID) != record.Spec.RunRef.UID {
		return nil, "run-uid-mismatch", nil
	}
	if run.DeletionTimestamp == nil {
		return nil, "run-not-deletion-pending", nil
	}
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		return nil, "run-not-manual-recovery", nil
	}
	return run, "", nil
}

func (r *Reconciler) updateStatus(ctx context.Context, key client.ObjectKey, mutate func(*validationv1alpha1.RunRecoveryRecord)) (*validationv1alpha1.RunRecoveryRecord, error) {
	var written *validationv1alpha1.RunRecoveryRecord
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current := &validationv1alpha1.RunRecoveryRecord{}
		if err := r.reader.Get(ctx, key, current); err != nil {
			return fmt.Errorf("read runrecoveryrecord before status write: %w", err)
		}
		mutate(current)
		if current.Status.Residuals == nil {
			current.Status.Residuals = []validationv1alpha1.RecoveryResidual{}
		}
		current.Status.ObservedGeneration = current.Generation
		if err := r.writer.Status().Update(ctx, current); err != nil {
			return fmt.Errorf("write runrecoveryrecord status: %w", err)
		}
		written = current
		return nil
	}); err != nil {
		return nil, err
	}
	stored := &validationv1alpha1.RunRecoveryRecord{}
	if err := r.reader.Get(ctx, key, stored); err != nil {
		return nil, fmt.Errorf("read back runrecoveryrecord status: %w", err)
	}
	if written != nil && written.ResourceVersion != "" && stored.ResourceVersion != written.ResourceVersion {
		return nil, fmt.Errorf("verify runrecoveryrecord status persistence: resource version %q, want %q", stored.ResourceVersion, written.ResourceVersion)
	}
	return stored, nil
}

func (r *Reconciler) writePending(ctx context.Context, key client.ObjectKey) error {
	stored, err := r.updateStatus(ctx, key, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.State = validationv1alpha1.RecoveryRecordPending
		record.Status.Residuals = []validationv1alpha1.RecoveryResidual{}
	})
	if err != nil {
		return err
	}
	if stored.Status.State != validationv1alpha1.RecoveryRecordPending || stored.Status.Residuals == nil {
		return fmt.Errorf("verify pending recoveryrecord: state %q residuals %v", stored.Status.State, stored.Status.Residuals)
	}
	return nil
}

func (r *Reconciler) writeRefusal(ctx context.Context, key client.ObjectKey, reason string) error {
	stored, err := r.updateStatus(ctx, key, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.State = validationv1alpha1.RecoveryRecordRefused
		record.Status.RefusalReason = reason
		record.Status.Residuals = []validationv1alpha1.RecoveryResidual{}
		record.Status.PersistedAt = nil
		record.Status.FinalizerRemovedAt = nil
		record.Status.QuarantineRefs = nil
	})
	if err != nil {
		return err
	}
	if stored.Status.State != validationv1alpha1.RecoveryRecordRefused || stored.Status.RefusalReason != reason {
		return fmt.Errorf("verify recovery refusal persistence: state %q reason %q", stored.Status.State, stored.Status.RefusalReason)
	}
	return nil
}

func (r *Reconciler) writeRecorded(ctx context.Context, key client.ObjectKey, residuals []validationv1alpha1.RecoveryResidual) error {
	persisted := apicommon.Timestamp(r.clock().UTC().Format(time.RFC3339))
	stored, err := r.updateStatus(ctx, key, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.State = validationv1alpha1.RecoveryRecordRecorded
		record.Status.RefusalReason = ""
		record.Status.Residuals = residuals
		record.Status.PersistedAt = &persisted
	})
	if err != nil {
		return err
	}
	if stored.Status.State != validationv1alpha1.RecoveryRecordRecorded || stored.Status.PersistedAt == nil || len(stored.Status.Residuals) != len(residuals) {
		return fmt.Errorf("verify recovery residual persistence: state %q residual count %d", stored.Status.State, len(stored.Status.Residuals))
	}
	return nil
}

func (r *Reconciler) writeQuarantineRefs(ctx context.Context, key client.ObjectKey, names []string) error {
	stored, err := r.updateStatus(ctx, key, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.QuarantineRefs = append([]string{}, names...)
	})
	if err != nil {
		return err
	}
	if !slices.Equal(stored.Status.QuarantineRefs, names) {
		return fmt.Errorf("verify recovery quarantine reference persistence: %+v", stored.Status.QuarantineRefs)
	}
	return nil
}

func (r *Reconciler) writeFinalizerRemoved(ctx context.Context, key client.ObjectKey) error {
	removedAt := apicommon.Timestamp(r.clock().UTC().Format(time.RFC3339))
	stored, err := r.updateStatus(ctx, key, func(record *validationv1alpha1.RunRecoveryRecord) {
		record.Status.State = validationv1alpha1.RecoveryRecordFinalizerRemoved
		record.Status.FinalizerRemovedAt = &removedAt
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if stored.Status.State != validationv1alpha1.RecoveryRecordFinalizerRemoved || stored.Status.FinalizerRemovedAt == nil {
		return fmt.Errorf("verify recovery finalizer removal persistence: state %q", stored.Status.State)
	}
	return nil
}

func (r *Reconciler) copyResiduals(ctx context.Context, run *validationv1alpha1.ValidationRun) ([]validationv1alpha1.RecoveryResidual, error) {
	recipe := &validationv1alpha1.ValidationRecipe{}
	if err := r.reader.Get(ctx, client.ObjectKey{Name: run.Spec.RecipeRef}, recipe); err != nil {
		return nil, fmt.Errorf("read recovery recipe: %w", err)
	}
	residuals := []validationv1alpha1.RecoveryResidual{}
	seen := map[string]bool{}
	for _, receipt := range run.Status.Receipts {
		if receipt.State == validationv1alpha1.ReceiptStateCleanupVerified {
			continue
		}
		residual, err := r.residualForReceipt(ctx, run, recipe, receipt)
		if err != nil {
			return nil, err
		}
		if seen[residual.ObjectKey] {
			continue
		}
		seen[residual.ObjectKey] = true
		residuals = append(residuals, residual)
	}
	slices.SortFunc(residuals, func(a, b validationv1alpha1.RecoveryResidual) int {
		return strings.Compare(a.ObjectKey, b.ObjectKey)
	})
	return residuals, nil
}

func (r *Reconciler) residualForReceipt(ctx context.Context, run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe, receipt validationv1alpha1.OperationReceipt) (validationv1alpha1.RecoveryResidual, error) {
	for _, planned := range recipe.Spec.Operations {
		if runreconcile.OperationContentDigest(planned.Type, planned.Parameters, run.Spec.Target) != receipt.Digest {
			continue
		}
		executor, err := r.registry.Resolve(planned.Type)
		if err != nil {
			return validationv1alpha1.RecoveryResidual{}, fmt.Errorf("resolve recovery operation executor: %w", err)
		}
		input, err := r.operationInput(run, planned, receipt)
		if err != nil {
			return validationv1alpha1.RecoveryResidual{}, err
		}
		prepared, err := executor.Prepare(ctx, input)
		if err != nil {
			return validationv1alpha1.RecoveryResidual{}, fmt.Errorf("reconstruct residual object identity: %w", err)
		}
		if prepared.Object == nil {
			return validationv1alpha1.RecoveryResidual{}, fmt.Errorf("reconstruct residual object identity: executor returned no object")
		}
		gvk := prepared.Object.GetObjectKind().GroupVersionKind()
		if gvk.Empty() {
			return validationv1alpha1.RecoveryResidual{}, fmt.Errorf("reconstruct residual object identity: executor object type metadata is empty")
		}
		objectKey := fmt.Sprintf("%s/%s/%s/%s", gvk.GroupVersion().String(), gvk.Kind, prepared.Object.GetNamespace(), prepared.Object.GetName())
		residual := validationv1alpha1.RecoveryResidual{
			ObjectKey:  objectKey,
			APIVersion: gvk.GroupVersion().String(),
			Kind:       gvk.Kind,
			Namespace:  prepared.Object.GetNamespace(),
			Name:       prepared.Object.GetName(),
			Note:       fmt.Sprintf("operation %s receipt state %s", receipt.OperationID, receipt.State),
		}
		if len(receipt.TargetUID) == 36 {
			residual.UID = receipt.TargetUID
		}
		return residual, nil
	}
	return validationv1alpha1.RecoveryResidual{}, fmt.Errorf("reconstruct residual object identity: no recipe operation matches receipt digest")
}

func (r *Reconciler) operationInput(run *validationv1alpha1.ValidationRun, planned validationv1alpha1.RecipeOperation, receipt validationv1alpha1.OperationReceipt) (runexec.OperationInput, error) {
	input := runexec.OperationInput{RunUID: string(run.UID), OperationID: receipt.OperationID, Type: planned.Type, Parameters: planned.Parameters}
	for _, namespace := range run.Spec.Target.Namespaces {
		identity, err := namespaceIdentity(r.config.ManagedNamespaces, namespace.Name)
		if err != nil {
			return runexec.OperationInput{}, err
		}
		input.Namespaces = append(input.Namespaces, runexec.NamespacePrecondition{Name: namespace.Name, UID: identity.UID})
		for _, workload := range namespace.Workloads {
			input.Targets = append(input.Targets, runexec.TargetPrecondition{Namespace: namespace.Name, Kind: workload.Kind, Name: workload.Name, UID: workload.UID})
		}
	}
	return input, nil
}

func namespaceIdentity(managed []operatorconfig.NamespaceIdentity, name string) (operatorconfig.NamespaceIdentity, error) {
	for _, identity := range managed {
		if identity.Name == name {
			return identity, nil
		}
	}
	return operatorconfig.NamespaceIdentity{}, fmt.Errorf("managed namespace identity %q missing", name)
}

func recoveryFailureClass(status *validationv1alpha1.ValidationRunStatus) validationv1alpha1.QuarantineFailureClass {
	reasonText := ""
	for _, condition := range status.Conditions {
		if condition.Type == "CleanupVerified" {
			reasonText = condition.Reason
			break
		}
	}
	if reasonText == "" {
		return validationv1alpha1.QuarantineFailureVerificationIncomplete
	}
	reason := strings.ToLower(reasonText)
	switch {
	case strings.Contains(reason, "foreign"), strings.Contains(reason, "replacement"):
		return validationv1alpha1.QuarantineFailureForeignReplacement
	case strings.Contains(reason, "precondition"), strings.Contains(reason, "pinned"), strings.Contains(reason, "drift"):
		return validationv1alpha1.QuarantineFailurePreconditionMismatch
	case strings.Contains(reason, "undetermined"), strings.Contains(reason, "unproven"), strings.Contains(reason, "observation"):
		return validationv1alpha1.QuarantineFailureObservationUndetermined
	default:
		return validationv1alpha1.QuarantineFailureVerificationIncomplete
	}
}

func (r *Reconciler) assureQuarantine(ctx context.Context, run *validationv1alpha1.ValidationRun) ([]string, error) {
	objects, err := runcontrol.QuarantineObjects(run, r.config.ManagedNamespaces, recoveryFailureClass(&run.Status), "break-glass quarantine assurance")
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

func (r *Reconciler) removeRunFinalizer(ctx context.Context, record *validationv1alpha1.RunRecoveryRecord) (bool, error) {
	key := client.ObjectKey{Namespace: record.Spec.RunRef.Namespace, Name: record.Spec.RunRef.Name}
	removed := false
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		run := &validationv1alpha1.ValidationRun{}
		if err := r.reader.Get(ctx, key, run); err != nil {
			if apierrors.IsNotFound(err) {
				removed = true
				return nil
			}
			return fmt.Errorf("read validationrun before finalizer removal: %w", err)
		}
		if string(run.UID) != record.Spec.RunRef.UID || run.DeletionTimestamp == nil || run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
			return nil
		}
		index := slices.Index(run.Finalizers, validationv1alpha1.RunCleanupFinalizer)
		if index < 0 {
			removed = true
			return nil
		}
		run.Finalizers = slices.Delete(run.Finalizers, index, index+1)
		if err := r.writer.Update(ctx, run); err != nil {
			return fmt.Errorf("remove validationrun cleanup finalizer: %w", err)
		}
		removed = true
		return nil
	}); err != nil {
		return false, err
	}
	return removed, nil
}
