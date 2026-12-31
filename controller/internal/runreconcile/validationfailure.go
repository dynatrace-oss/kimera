package runreconcile

import "fmt"

type validationFailure struct {
	Reason  string
	Message string
}

func (e *validationFailure) Error() string {
	return fmt.Sprintf("validation failed: %s", e.Reason)
}

func invalidValidation(reason, message string) *validationFailure {
	return &validationFailure{Reason: reason, Message: message}
}
