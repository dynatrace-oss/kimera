// Package opoutwrite carries the deterministic create-or-classify OperationOutput writer.
// It validates the canonical output document before creation, writes the object before any
// receipt outcome advances, adopts exact same-name matches after full revalidation, classifies
// every mismatch as foreign evidence, and never updates or deletes an object.
package opoutwrite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

var lowercaseUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Outcome is the writer completion vocabulary.
type Outcome int

const (
	// OutcomeWritten means the object did not exist and was created.
	OutcomeWritten Outcome = iota
	// OutcomeAdopted means an exact same-name object was revalidated and adopted without a write.
	OutcomeAdopted
)

// Result is the journaled output evidence of one write or adoption.
type Result struct {
	Outcome Outcome
	Digest  string
	Handle  string
}

// ForeignError is the typed foreign-evidence classification for a mismatched same-name
// object. The object is never corrected or deleted.
type ForeignError struct {
	Kind      string
	Namespace string
	Name      string
	UID       string
	Reason    string
}

func (e *ForeignError) Error() string {
	return fmt.Sprintf("foreign %s %s/%s (uid %s): %s", e.Kind, e.Namespace, e.Name, e.UID, e.Reason)
}

// WriteInput is one validated operation-output write or adoption attempt.
type WriteInput struct {
	RunName          string
	RunUID           string
	OperationID      string
	Entry            operations.Entry
	InvocationDigest string
	Output           []byte
}

// Writer creates or classifies OperationOutput objects in the operator namespace. It never
// performs update, patch or delete calls.
type Writer struct {
	client    client.Client
	namespace string
}

// NewWriter constructs the writer bound to the operator namespace.
func NewWriter(c client.Client, operatorNamespace string) *Writer {
	return &Writer{client: c, namespace: operatorNamespace}
}

// Name is the deterministic object name of one operation instance.
func Name(operationID string) string {
	return "opout-" + operationID
}

// WriteOrClassify validates the output document, creates the deterministic object, adopts an
// exact conflict or classifies a mismatch as foreign evidence. API failures that prevent
// classification propagate wrapped and unclassified.
func (w *Writer) WriteOrClassify(ctx context.Context, input WriteInput) (Result, error) {
	validated, err := validateInput(input)
	if err != nil {
		return Result{}, err
	}
	object := w.construct(input, validated)
	if err := w.client.Create(ctx, object); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return Result{}, fmt.Errorf("create operation output %s/%s: %w", w.namespace, object.Name, err)
		}
		return w.classifyExisting(ctx, input, validated)
	}
	return resultOf(OutcomeWritten, validated), nil
}

// AdoptExisting direct-reads the deterministic object and classifies it without any write.
// Recovery uses it to adopt durable output evidence without re-execution.
func (w *Writer) AdoptExisting(ctx context.Context, input WriteInput) (Result, error) {
	validated, err := validateInput(input)
	if err != nil {
		return Result{}, err
	}
	return w.classifyExisting(ctx, input, validated)
}

func validateInput(input WriteInput) (*operations.BuiltOutput, error) {
	if !lowercaseUUID.MatchString(input.RunUID) {
		return nil, fmt.Errorf("run UID %q is not a lowercase UUID", input.RunUID)
	}
	if !lowercaseUUID.MatchString(input.OperationID) {
		return nil, fmt.Errorf("operation ID %q is not a lowercase UUID", input.OperationID)
	}
	if input.RunName == "" {
		return nil, errors.New("run name is empty")
	}
	if len(input.Output) == 0 {
		return nil, errors.New("output document is empty")
	}
	validated, err := operations.ValidateOutputDocument(input.Entry, input.InvocationDigest, input.Output)
	if err != nil {
		return nil, fmt.Errorf("validate canonical output document: %w", err)
	}
	return validated, nil
}

func (w *Writer) construct(input WriteInput, validated *operations.BuiltOutput) *validationv1alpha1.OperationOutput {
	controller := true
	noBlock := false
	return &validationv1alpha1.OperationOutput{
		ObjectMeta: metav1.ObjectMeta{
			Name:      Name(input.OperationID),
			Namespace: w.namespace,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         "validation.kimera.dev/v1alpha1",
				Kind:               "ValidationRun",
				Name:               input.RunName,
				UID:                types.UID(input.RunUID),
				Controller:         &controller,
				BlockOwnerDeletion: &noBlock,
			}},
		},
		Spec: validationv1alpha1.OperationOutputSpec{
			RunUID:       input.RunUID,
			OperationID:  input.OperationID,
			OutputDigest: validated.Digest,
			Output:       string(validated.Canonical),
		},
	}
}

func (w *Writer) classifyExisting(ctx context.Context, input WriteInput, intended *operations.BuiltOutput) (Result, error) {
	stored, err := w.validateStored(ctx, input)
	if err != nil {
		return Result{}, err
	}
	foreign := func(reason string) error {
		return &ForeignError{
			Kind:      "OperationOutput",
			Namespace: stored.Namespace,
			Name:      stored.Name,
			UID:       string(stored.UID),
			Reason:    reason,
		}
	}
	if stored.Spec.OutputDigest != intended.Digest {
		return Result{}, foreign("output digest mismatch")
	}
	return resultOf(OutcomeAdopted, intended), nil
}

// validateStored direct-reads the deterministic object and revalidates everything except an
// intended digest: run and operation identity, internal digest consistency, exact owner
// reference and full document revalidation including the embedded invocation digest. The
// raw NotFound error propagates unwrapped so callers can distinguish proven absence from
// indeterminate reads; every mismatch is typed foreign evidence.
func (w *Writer) validateStored(ctx context.Context, input WriteInput) (*validationv1alpha1.OperationOutput, error) {
	name := Name(input.OperationID)
	stored := &validationv1alpha1.OperationOutput{}
	if err := w.client.Get(ctx, client.ObjectKey{Namespace: w.namespace, Name: name}, stored); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, err
		}
		return nil, fmt.Errorf("read operation output %s/%s: %w", w.namespace, name, err)
	}
	foreign := func(reason string) error {
		return &ForeignError{
			Kind:      "OperationOutput",
			Namespace: stored.Namespace,
			Name:      stored.Name,
			UID:       string(stored.UID),
			Reason:    reason,
		}
	}
	if stored.Spec.RunUID != input.RunUID {
		return nil, foreign("run identity mismatch")
	}
	if stored.Spec.OperationID != input.OperationID {
		return nil, foreign("operation identity mismatch")
	}
	sum := sha256.Sum256([]byte(stored.Spec.Output))
	if hex.EncodeToString(sum[:]) != stored.Spec.OutputDigest {
		return nil, foreign("stored output digest inconsistent with stored output bytes")
	}
	if !exactOwnerReference(stored.OwnerReferences, input) {
		return nil, foreign("owner reference mismatch")
	}
	if _, err := operations.ValidateOutputDocument(input.Entry, input.InvocationDigest, []byte(stored.Spec.Output)); err != nil {
		return nil, foreign("stored output document invalid or invocation digest mismatch")
	}
	return stored, nil
}

// ValidateStored direct-reads and fully revalidates the deterministic output object without
// any intended-output comparison. Recovery and evidence evaluation consume it: nil error
// means exact validated evidence, a raw NotFound means proven absence, ForeignError means
// mismatched evidence, and any other error is an indeterminate read.
func (w *Writer) ValidateStored(ctx context.Context, input WriteInput) (string, error) {
	stored, err := w.validateStored(ctx, input)
	if err != nil {
		return "", err
	}
	return stored.Spec.OutputDigest, nil
}

func exactOwnerReference(references []metav1.OwnerReference, input WriteInput) bool {
	if len(references) != 1 {
		return false
	}
	owner := references[0]
	return owner.APIVersion == "validation.kimera.dev/v1alpha1" &&
		owner.Kind == "ValidationRun" &&
		owner.Name == input.RunName &&
		string(owner.UID) == input.RunUID &&
		owner.Controller != nil && *owner.Controller &&
		owner.BlockOwnerDeletion != nil && !*owner.BlockOwnerDeletion
}

func resultOf(outcome Outcome, validated *operations.BuiltOutput) Result {
	return Result{
		Outcome: outcome,
		Digest:  validated.Digest,
		Handle:  operations.OutputResultHandle(validated.Digest),
	}
}
