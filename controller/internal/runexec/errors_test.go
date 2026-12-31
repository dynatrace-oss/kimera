package runexec

import (
	"errors"
	"fmt"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/dynatrace-oss/kimera/controller/internal/kubeerr"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

func forbiddenWithMessage(message string) error {
	return apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "job-x", errors.New(message))
}

func invalidWithMessage(message string) error {
	return apierrors.NewInvalid(schema.GroupKind{Group: "batch", Kind: "Job"}, "job-x", field.ErrorList{field.Forbidden(field.NewPath("spec"), message)})
}

func TestPermissionErrorCarriesTypedOperationEvidence(t *testing.T) {
	operation := permdeny.Operation{Verb: "delete", Group: "batch", Resource: "jobs", Namespace: "unguard", Name: "job-x"}
	err := Permission(operation, forbiddenWithMessage("denied"))
	if ClassOf(err) != ErrorPermission {
		t.Fatalf("typed permission error class %d, want permission", ClassOf(err))
	}
	extracted, ok := PermissionOperationOf(err)
	if !ok || extracted != operation {
		t.Fatalf("operation evidence %+v ok=%v, want %+v", extracted, ok, operation)
	}
}

func TestClassifyCallErrorPreservesCarriedOperationEvidence(t *testing.T) {
	operation := permdeny.Operation{Verb: "create", Group: "batch", Resource: "jobs", Namespace: "unguard"}
	cause := forbiddenWithMessage("cannot create resource")
	wrapped := fmt.Errorf("create runner job: %w", kubeerr.Wrap(cause, operation))
	err := classifyCallError(wrapped, cause, true)
	if ClassOf(err) != ErrorPermission {
		t.Fatalf("classified permission class %d, want permission", ClassOf(err))
	}
	extracted, ok := PermissionOperationOf(err)
	if !ok || extracted != operation {
		t.Fatalf("operation evidence lost through classification: %+v ok=%v", extracted, ok)
	}
}

func TestPermissionOperationOfReportsAbsentEvidence(t *testing.T) {
	err := Classified(ErrorPermission, forbiddenWithMessage("denied"))
	if ClassOf(err) != ErrorPermission {
		t.Fatal("explicit permission class lost")
	}
	if _, ok := PermissionOperationOf(err); ok {
		t.Fatal("operation evidence reported for an evidence-less permission error")
	}
}

func TestClassOfTaxonomy(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want ErrorClass
	}{
		{name: "explicit classified wins", err: Classified(ErrorPolicyDenied, fmt.Errorf("wrapped")), want: ErrorPolicyDenied},
		{name: "definite sentinel", err: Definite("target-drift", fmt.Errorf("uid changed")), want: ErrorDefinite},
		{name: "foreign sentinel", err: fmt.Errorf("wrap: %w", ErrForeignObject), want: ErrorForeign},
		{name: "rbac forbidden", err: forbiddenWithMessage(`User "system:serviceaccount:kimera-system:kimera-controller" cannot create resource "jobs" in API group "batch" in the namespace "unguard"`), want: ErrorPermission},
		{name: "vap denial forbidden-shaped", err: forbiddenWithMessage("ValidatingAdmissionPolicy 'kimera-runner-admission' with binding 'binding' denied request: shape rejected"), want: ErrorPolicyDenied},
		{name: "vap denial invalid-shaped as measured", err: invalidWithMessage("ValidatingAdmissionPolicy 'kimera-runner-admission' with binding 'binding' denied request: shape rejected"), want: ErrorPolicyDenied},
		{name: "webhook denial", err: forbiddenWithMessage(`admission webhook "webhook.example.com" denied the request: shape rejected`), want: ErrorPolicyDenied},
		{name: "forbidden without admission shape is conservative permission", err: forbiddenWithMessage("denied"), want: ErrorPermission},
		{name: "unauthorized", err: apierrors.NewUnauthorized("token expired"), want: ErrorPermission},
		{name: "invalid is definite", err: apierrors.NewInvalid(schema.GroupKind{Group: "batch", Kind: "Job"}, "job-x", nil), want: ErrorDefinite},
		{name: "unknown error is ambiguous", err: errors.New("connection reset"), want: ErrorAmbiguous},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := ClassOf(tt.err); got != tt.want {
				t.Fatalf("ClassOf(%v) = %d, want %d", tt.err, got, tt.want)
			}
		})
	}
}

func TestClassifyAPIErrorShapeMutatingRule(t *testing.T) {
	timeout := apierrors.NewServerTimeout(schema.GroupResource{Group: "batch", Resource: "jobs"}, "create", 1)
	if got := classifyAPIErrorShape(timeout, true); got != ErrorAmbiguous {
		t.Fatalf("mutating timeout class %d, want ambiguous", got)
	}
	if got := classifyAPIErrorShape(timeout, false); got != ErrorRetryable {
		t.Fatalf("read-only timeout class %d, want retryable", got)
	}
	if got := classifyAPIErrorShape(errors.New("eof"), false); got != ErrorRetryable {
		t.Fatalf("read-only unknown class %d, want retryable", got)
	}
}

func TestClassifiedErrorWrapsCause(t *testing.T) {
	cause := errors.New("cause")
	err := Classified(ErrorRetryable, fmt.Errorf("context: %w", cause))
	if !errors.Is(err, cause) {
		t.Fatal("classified error drops the cause chain")
	}
	var classified *ClassifiedError
	if !errors.As(err, &classified) || classified.Class != ErrorRetryable {
		t.Fatalf("errors.As resolution %+v", classified)
	}
}

func TestPermissionOperationOfRejectsInvalidOperationEvidence(t *testing.T) {
	forbidden := forbiddenWithMessage("denied")
	valid := permdeny.Operation{Verb: "delete", Group: "batch", Resource: "jobs", Namespace: "unguard", Name: "job-x"}
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "typed zero operation", err: Permission(permdeny.Operation{}, forbidden), want: false},
		{name: "typed empty verb", err: Permission(permdeny.Operation{Resource: "jobs"}, forbidden), want: false},
		{name: "typed empty resource", err: Permission(permdeny.Operation{Verb: "delete"}, forbidden), want: false},
		{name: "kubeerr-carried zero operation", err: fmt.Errorf("execute: %w", kubeerr.Wrap(forbidden, permdeny.Operation{})), want: false},
		{name: "kubeerr-carried empty resource", err: fmt.Errorf("execute: %w", kubeerr.Wrap(forbidden, permdeny.Operation{Verb: "delete"})), want: false},
		{name: "typed valid evidence", err: Permission(valid, forbidden), want: true},
		{name: "kubeerr-carried valid evidence", err: fmt.Errorf("execute: %w", kubeerr.Wrap(forbidden, valid)), want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			extracted, ok := PermissionOperationOf(tt.err)
			if ok != tt.want {
				t.Fatalf("evidence presence %v, want %v (extracted %+v)", ok, tt.want, extracted)
			}
			if ok && extracted != valid {
				t.Fatalf("valid evidence altered: %+v", extracted)
			}
		})
	}
}
