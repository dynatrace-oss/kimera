package runexec

import (
	"errors"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/dynatrace-oss/kimera/controller/internal/kubeerr"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

// ErrorClass is the executor error taxonomy the reconciler switches on. Classes are
// assigned once at the executor boundary; reconciler code never re-infers meaning
// from raw API errors.
type ErrorClass int

const (
	// ErrorAmbiguous means a mutating call outcome is unknown: the server may have
	// persisted the object. Resolution is by observation, never blind retry.
	ErrorAmbiguous ErrorClass = iota
	// ErrorRetryable means a transient failure of a non-mutating call. Retry is safe.
	ErrorRetryable
	// ErrorDefinite means the executor proved the operation cannot succeed as planned.
	ErrorDefinite
	// ErrorForeign means a foreign object occupies or replaced the planned identity.
	ErrorForeign
	// ErrorPermission means an RBAC denial. Permissions can arrive out of band, so the
	// reconciler blocks with a bounded long requeue.
	ErrorPermission
	// ErrorPolicyDenied means an admission policy denied the object shape. The shape
	// cannot change by retrying, so this is a non-retryable validation failure.
	ErrorPolicyDenied
)

// ClassifiedError carries one executor error with its taxonomy class.
type ClassifiedError struct {
	Class ErrorClass
	Err   error
}

func (e *ClassifiedError) Error() string {
	return fmt.Sprintf("%s: %v", errorClassName(e.Class), e.Err)
}

func (e *ClassifiedError) Unwrap() error { return e.Err }

func errorClassName(class ErrorClass) string {
	switch class {
	case ErrorAmbiguous:
		return "ambiguous executor outcome"
	case ErrorRetryable:
		return "retryable executor failure"
	case ErrorDefinite:
		return "definite executor failure"
	case ErrorForeign:
		return "foreign object evidence"
	case ErrorPermission:
		return "permission denied"
	case ErrorPolicyDenied:
		return "admission policy denied"
	default:
		return "unclassified executor failure"
	}
}

// Classified wraps err with an explicit taxonomy class.
func Classified(class ErrorClass, err error) *ClassifiedError {
	return &ClassifiedError{Class: class, Err: err}
}

// PermissionError is the typed permission failure of the executor contract: every
// ErrorPermission failure must carry the attempted operation as evidence so recovery
// boundaries never re-infer it from server text. A permission-classified error without
// operation evidence is an executor contract violation and fails closed.
type PermissionError struct {
	Operation permdeny.Operation
	Err       error
}

func (e *PermissionError) Error() string {
	return fmt.Sprintf("permission denied during %s %s.%s: %v", e.Operation.Verb, e.Operation.Resource, e.Operation.Group, e.Err)
}

func (e *PermissionError) Unwrap() error { return e.Err }

// Permission constructs the typed permission failure with its attempted operation.
func Permission(operation permdeny.Operation, err error) *PermissionError {
	return &PermissionError{Operation: operation, Err: err}
}

// PermissionOperationOf extracts the operation evidence a permission error carries, through
// the typed carrier first and the kubeerr wrapper second. Zero-valued or partial evidence is
// invalid and reported as absent: it cannot name the attempted operation.
func PermissionOperationOf(err error) (permdeny.Operation, bool) {
	var permissionErr *PermissionError
	if errors.As(err, &permissionErr) {
		if !permdeny.ValidOperation(permissionErr.Operation) {
			return permdeny.Operation{}, false
		}
		return permissionErr.Operation, true
	}
	operation, ok := kubeerr.OperationOf(err)
	if !ok || !permdeny.ValidOperation(operation) {
		return permdeny.Operation{}, false
	}
	return operation, true
}

// ClassOf resolves the taxonomy class of an executor error. Explicitly classified
// errors win; legacy sentinel shapes classify structurally; anything else is
// ambiguous because an unknown mutating outcome cannot be retried blindly.
func ClassOf(err error) ErrorClass {
	var permissionErr *PermissionError
	if errors.As(err, &permissionErr) {
		return ErrorPermission
	}
	var classified *ClassifiedError
	if errors.As(err, &classified) {
		return classified.Class
	}
	var definite *DefiniteError
	if errors.As(err, &definite) {
		return ErrorDefinite
	}
	if errors.Is(err, ErrForeignObject) {
		return ErrorForeign
	}
	return classifyAPIErrorShape(err, true)
}

// classifyAPIErrorShape maps Kubernetes API error shapes onto the taxonomy.
// mutating selects the ambiguity rule: a failed mutating call cannot prove the
// server did not persist, while a failed read-only call is simply retryable.
func classifyAPIErrorShape(err error, mutating bool) ErrorClass {
	switch {
	case admissionDenialShape(err) && (apierrors.IsForbidden(err) || apierrors.IsInvalid(err)):
		return ErrorPolicyDenied
	case apierrors.IsForbidden(err):
		return ErrorPermission
	case apierrors.IsUnauthorized(err):
		return ErrorPermission
	case apierrors.IsInvalid(err) || apierrors.IsBadRequest(err):
		return ErrorDefinite
	case apierrors.IsServerTimeout(err) || apierrors.IsTimeout(err) || apierrors.IsServiceUnavailable(err) || apierrors.IsTooManyRequests(err) || apierrors.IsInternalError(err):
		if mutating {
			return ErrorAmbiguous
		}
		return ErrorRetryable
	default:
		if mutating {
			return ErrorAmbiguous
		}
		return ErrorRetryable
	}
}

// classifyCallError wraps one classified API error for return across the executor boundary.
// Permission-classified failures keep the operation evidence the caller already carried
// in the typed contract carrier; a permission failure without it is detectable downstream
// as an executor contract violation.
func classifyCallError(wrapped, cause error, mutating bool) error {
	class := classifyAPIErrorShape(cause, mutating)
	if class == ErrorPermission {
		if operation, ok := kubeerr.OperationOf(wrapped); ok {
			return &PermissionError{Operation: operation, Err: &ClassifiedError{Class: class, Err: wrapped}}
		}
	}
	return &ClassifiedError{Class: class, Err: wrapped}
}

// admissionDenialShape positively identifies admission-layer denials. ValidatingAdmissionPolicy
// denials measure as Invalid/422 carrying "forbidden: ValidatingAdmissionPolicy" in the message
// on both pinned minors; RBAC denials measure as Forbidden/403 without that text. Anything
// admission-shaped outside those two reasons never reaches this check. The classification
// degrades toward permission or definite failure, never toward retry, if the shape changes;
// envtest pins the measured shapes.
func admissionDenialShape(err error) bool {
	var statusErr *apierrors.StatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	message := statusErr.ErrStatus.Message
	return strings.Contains(message, "ValidatingAdmissionPolicy") || strings.Contains(message, "admission webhook")
}

// ErrNamespaceAbsent marks a create-shape call answered NotFound because the containing
// namespace does not exist. For namespaced executor objects a create can only be answered
// NotFound when the namespace is absent, so this is positive proof of absence for anything
// the run could have created there — and a definite failure for anything it still must create.
var ErrNamespaceAbsent = errors.New("target namespace absent")

type DefiniteError struct {
	Reason string
	Err    error
}

func (e *DefiniteError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("definite executor failure: %s", e.Reason)
	}
	return fmt.Sprintf("definite executor failure: %s: %v", e.Reason, e.Err)
}

func (e *DefiniteError) Unwrap() error { return e.Err }

func Definite(reason string, err error) *DefiniteError {
	return &DefiniteError{Reason: reason, Err: err}
}
