package opoutwrite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

// StepVerdict is the exact output-backed evaluation vocabulary of one bound invocation.
type StepVerdict int

const (
	// StepExact means a present object revalidated exactly: run name and UID identity,
	// operation identity, output digest consistent with content, immutable receipt handle,
	// embedded invocation digest, schema-valid document and exact ownerReference.
	StepExact StepVerdict = iota
	// StepAbsent means the deterministic object does not exist.
	StepAbsent
	// StepMismatch means a present object fails any revalidation dimension. It is evidence
	// denial, never corrected and never deleted.
	StepMismatch
	// StepReadFailure means the direct read failed for a reason other than absence. A
	// direct-read failure is never classified as absence.
	StepReadFailure
)

// ExpectedStep is the exact evidence identity one bound operation invocation must carry.
type ExpectedStep struct {
	Entry            operations.Entry
	RunName          string
	RunUID           string
	OperationID      string
	InvocationDigest string
	HandleDigest     string
}

// EvidenceEvaluator direct-reads and revalidates output objects for the Observing phase.
// It carries no operation-type switch: every rule derives from the registry entry the
// caller binds into the step.
type EvidenceEvaluator struct {
	reader    client.Reader
	namespace string
}

// NewEvidenceEvaluator constructs the evaluator bound to the operator namespace.
func NewEvidenceEvaluator(reader client.Reader, operatorNamespace string) *EvidenceEvaluator {
	return &EvidenceEvaluator{reader: reader, namespace: operatorNamespace}
}

// EvaluateStep direct-reads the deterministic output object and classifies it exactly.
func (e *EvidenceEvaluator) EvaluateStep(ctx context.Context, step ExpectedStep) StepVerdict {
	stored := &validationv1alpha1.OperationOutput{}
	err := e.reader.Get(ctx, client.ObjectKey{Namespace: e.namespace, Name: Name(step.OperationID)}, stored)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return StepAbsent
		}
		return StepReadFailure
	}
	if !ExactOutputObject(stored, step) {
		return StepMismatch
	}
	return StepExact
}

// ExactOutputObject revalidates a present object against the expected step identity. Every
// adoption and evaluation, whether conflict or recovery, applies the same rule: schema,
// digest, invocation digest, run and operation identity, immutable handle and ownerReference.
func ExactOutputObject(stored *validationv1alpha1.OperationOutput, step ExpectedStep) bool {
	if stored.Spec.RunUID != step.RunUID || stored.Spec.OperationID != step.OperationID {
		return false
	}
	sum := sha256.Sum256([]byte(stored.Spec.Output))
	if hex.EncodeToString(sum[:]) != stored.Spec.OutputDigest {
		return false
	}
	if stored.Spec.OutputDigest != step.HandleDigest {
		return false
	}
	if _, err := operations.ValidateOutputDocument(step.Entry, step.InvocationDigest, []byte(stored.Spec.Output)); err != nil {
		return false
	}
	return exactRunOwnerReference(stored.OwnerReferences, step)
}

// exactRunOwnerReference pins the O7 owner identity: exactly one controller ownerReference
// binding the run name and UID with blockOwnerDeletion disabled.
func exactRunOwnerReference(references []metav1.OwnerReference, step ExpectedStep) bool {
	if len(references) != 1 {
		return false
	}
	owner := references[0]
	return owner.APIVersion == "validation.kimera.dev/v1alpha1" &&
		owner.Kind == "ValidationRun" &&
		owner.Name == step.RunName &&
		owner.UID == types.UID(step.RunUID) &&
		owner.Controller != nil && *owner.Controller &&
		owner.BlockOwnerDeletion != nil && !*owner.BlockOwnerDeletion
}
