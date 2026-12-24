// Package kubeerr carries the caller-declared Kubernetes operation with an API error.
package kubeerr

import (
	"errors"
	"fmt"

	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

type Error struct {
	Operation permdeny.Operation
	Err       error
}

func (e *Error) Error() string {
	if e.Operation.Namespace == "" {
		return fmt.Sprintf("kubernetes %s %s.%s cluster operation failed", e.Operation.Verb, e.Operation.Resource, e.Operation.Group)
	}
	return fmt.Sprintf("kubernetes %s %s.%s operation in namespace failed", e.Operation.Verb, e.Operation.Resource, e.Operation.Group)
}

func (e *Error) Unwrap() error { return e.Err }

func Wrap(err error, operation permdeny.Operation) error {
	if err == nil {
		return nil
	}
	return &Error{Operation: operation, Err: err}
}

func OperationOf(err error) (permdeny.Operation, bool) {
	var apiErr *Error
	if errors.As(err, &apiErr) {
		return apiErr.Operation, true
	}
	return permdeny.Operation{}, false
}

func Is(err error) bool {
	_, ok := OperationOf(err)
	return ok
}
