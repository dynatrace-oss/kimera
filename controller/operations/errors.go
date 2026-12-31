package operations

import (
	"errors"
	"fmt"

	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

// Conformance error sentinels for registry, parameter, digest and output validation.
var (
	ErrInvalid = errors.New("operation registry invalid")
	ErrSkew    = errors.New("operation registry skew")
	ErrLimit   = errors.New("operation output limit exceeded")
)

// The four operation-SDK error carriers. Handlers classify anticipated failures with these
// types; the adapter translates them into the closed executor taxonomy exactly once. An
// error carrying none of them is treated as mutating-uncertain because unknown capability
// is never treated as safe.

// APIError carries one Kubernetes API failure with its persistence uncertainty. Mutating is
// true when the server may have persisted the effect; dry-run requests and reads are false.
type APIError struct {
	Operation permdeny.Operation
	Mutating  bool
	Err       error
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s %s.%s: %v", e.Operation.Verb, e.Operation.Resource, e.Operation.Group, e.Err)
}

func (e *APIError) Unwrap() error { return e.Err }

// DefiniteError carries a closed definite-reason token. Executable registry v1 closes the
// vocabulary to operation-input-invalid, operation-shape-invalid, operation-output-invalid,
// output_limit_exceeded and operation-output-unjournaled; the last is adapter-generated only.
type DefiniteError struct {
	Reason string
	Err    error
}

func (e *DefiniteError) Error() string {
	return fmt.Sprintf("definite operation failure: %s: %v", e.Reason, e.Err)
}

func (e *DefiniteError) Unwrap() error { return e.Err }

// ForeignError carries typed foreign-object evidence. Kind, name and UID are required for a
// valid reference; namespace may be empty for cluster-scoped shapes.
type ForeignError struct {
	Kind      string
	Namespace string
	Name      string
	UID       string
	Err       error
}

func (e *ForeignError) Error() string {
	return fmt.Sprintf("foreign %s %s/%s (uid %s): %v", e.Kind, e.Namespace, e.Name, e.UID, e.Err)
}

func (e *ForeignError) Unwrap() error { return e.Err }

// UnjournaledOutcomeError is definite evidence that the operation outcome cannot be
// journaled, not proof that nothing happened. The adapter translates it into the closed
// reason operation-output-unjournaled so errors.As recovers the token in both lifecycle
// directions.
type UnjournaledOutcomeError struct {
	Err error
}

func (e *UnjournaledOutcomeError) Error() string {
	return fmt.Sprintf("operation output unjournaled: %v", e.Err)
}

func (e *UnjournaledOutcomeError) Unwrap() error { return e.Err }
