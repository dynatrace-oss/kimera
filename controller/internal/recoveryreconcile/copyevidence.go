package recoveryreconcile

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/operations/opoutwrite"
)

var receiptUUIDShapeEvidence = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// copiedEvidence is the controller-copied evidence of one persistence write: object residual
// rows plus one typed operation-evidence row per non-cleanup-verified receipt. Reconstruction
// failure never aborts evidence copying: every receipt yields its typed row.
type copiedEvidence struct {
	residuals []validationv1alpha1.RecoveryResidual
	rows      []validationv1alpha1.RecoveryOperationEvidence
}

// copyOperationEvidence implements the nonfabricating reconstruction contract. Object rows
// come only from typed adapter preparation of object-producing entries; nil-object entries
// and unreconstructable receipts produce object-free typed rows.
func (r *Reconciler) copyOperationEvidence(ctx context.Context, run *validationv1alpha1.ValidationRun) (copiedEvidence, error) {
	receipts := []validationv1alpha1.OperationReceipt{}
	for _, receipt := range run.Status.Receipts {
		if receipt.State == validationv1alpha1.ReceiptStateCleanupVerified {
			continue
		}
		receipts = append(receipts, receipt)
	}
	out := copiedEvidence{residuals: []validationv1alpha1.RecoveryResidual{}, rows: []validationv1alpha1.RecoveryOperationEvidence{}}
	recipe := &validationv1alpha1.ValidationRecipe{}
	recipeErr := r.reader.Get(ctx, client.ObjectKey{Name: run.Spec.RecipeRef}, recipe)
	if recipeErr != nil {
		if apierrors.IsNotFound(recipeErr) {
			for _, receipt := range receipts {
				out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionRecipe, ""))
			}
			return out, nil
		}
		return copiedEvidence{}, fmt.Errorf("read recovery recipe: %w", recipeErr)
	}
	bound, bindErr := r.bindRecoveryPlan(run, recipe)
	if bindErr != nil {
		for _, receipt := range receipts {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionRecipe, ""))
		}
		return out, nil
	}
	seen := map[string]bool{}
	for _, receipt := range receipts {
		if receipt.Digest == "" {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionUnboundReceipt, ""))
			continue
		}
		var planned *runplan.BoundInvocation
		for index := range bound {
			if bound[index].PlanStepDigest == receipt.Digest {
				planned = &bound[index]
				break
			}
		}
		if planned == nil {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionPlanStep, ""))
			continue
		}
		entry, entryErr := r.catalogEntry(planned.OperationType)
		if entryErr != nil {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionOperationType, planned.OperationType))
			continue
		}
		if _, err := operations.DecodeParameters(entry.Input.Parameters, planned.WireParameters); err != nil {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionParameters, planned.OperationType))
			continue
		}
		if entry.MutationCost == 0 && len(entry.Observation.OwnedObjectKinds) == 0 {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionNilObject, planned.OperationType))
			continue
		}
		input, err := r.operationInput(run, *planned, receipt)
		if err != nil {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionParameters, planned.OperationType))
			continue
		}
		executor, err := r.registry.Resolve(planned.OperationType)
		if err != nil {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionPrepare, planned.OperationType))
			continue
		}
		prepared, err := executor.Prepare(ctx, input)
		if err != nil || prepared.Object == nil {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionPrepare, planned.OperationType))
			continue
		}
		gvk := prepared.Object.GetObjectKind().GroupVersionKind()
		if gvk.Empty() || prepared.Object.GetName() == "" {
			out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionPrepare, planned.OperationType))
			continue
		}
		objectKey := fmt.Sprintf("%s/%s/%s/%s/%s", gvk.GroupVersion().String(), gvk.Kind, prepared.Object.GetNamespace(), prepared.Object.GetName(), receipt.TargetUID)
		row := validationv1alpha1.RecoveryResidual{
			ObjectKey:  objectKey,
			APIVersion: gvk.GroupVersion().String(),
			Kind:       gvk.Kind,
			Namespace:  prepared.Object.GetNamespace(),
			Name:       prepared.Object.GetName(),
			UID:        receipt.TargetUID,
			Note:       "journal-derived object identity; verify before removal",
		}
		if !seen[objectKey] {
			seen[objectKey] = true
			out.residuals = append(out.residuals, row)
		}
		out.rows = append(out.rows, r.evidenceRow(run, receipt, validationv1alpha1.ReconstructionReconstructed, planned.OperationType))
	}
	sortResiduals(out.residuals)
	return out, nil
}

func sortResiduals(residuals []validationv1alpha1.RecoveryResidual) {
	for i := 1; i < len(residuals); i++ {
		for j := i; j > 0 && strings.Compare(residuals[j-1].ObjectKey, residuals[j].ObjectKey) > 0; j-- {
			residuals[j-1], residuals[j] = residuals[j], residuals[j-1]
		}
	}
}

// evidenceRow copies the typed receipt facts verbatim. The output object key derives from the
// operation instance UUID and the operator namespace alone, so it is honest evidence of where
// the output channel would live without fabricating object shape.
func (r *Reconciler) evidenceRow(run *validationv1alpha1.ValidationRun, receipt validationv1alpha1.OperationReceipt, reconstruction validationv1alpha1.RecoveryReconstruction, operationType string) validationv1alpha1.RecoveryOperationEvidence {
	row := validationv1alpha1.RecoveryOperationEvidence{
		OperationID:    receipt.OperationID,
		ReceiptState:   string(receipt.State),
		ReceiptDigest:  receipt.Digest,
		OperationType:  operationType,
		TargetUID:      receipt.TargetUID,
		Result:         receipt.Result,
		Reconstruction: reconstruction,
	}
	if receiptUUIDShapeEvidence.MatchString(receipt.OperationID) {
		row.OutputObjectKey = r.config.OperatorNamespace + "/" + opoutwrite.Name(receipt.OperationID)
	}
	return row
}

func (r *Reconciler) catalogEntry(operationType string) (operations.Entry, error) {
	catalog := r.catalog
	if catalog == nil {
		embedded, err := operations.LoadEmbedded()
		if err != nil {
			return operations.Entry{}, fmt.Errorf("load embedded operation registry: %w", err)
		}
		catalog = embedded
	}
	for _, entry := range catalog.Entries {
		if entry.OperationType == operationType {
			return entry, nil
		}
	}
	return operations.Entry{}, fmt.Errorf("operation type %q absent from the catalog", operationType)
}

func (r *Reconciler) operationInput(run *validationv1alpha1.ValidationRun, planned runplan.BoundInvocation, receipt validationv1alpha1.OperationReceipt) (runexec.OperationInput, error) {
	input := runexec.OperationInput{RunUID: string(run.UID), RunName: run.Name, OperationID: receipt.OperationID, Type: planned.OperationType, Parameters: planned.WireParameters}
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
