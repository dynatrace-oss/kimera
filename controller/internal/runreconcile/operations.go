package runreconcile

import (
	"crypto/rand"
	"errors"
	"fmt"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

// validateRecipePure runs pure recipe validation and translates static denials into the
// reconciler validation-failure carrier without losing the machine token.
func validateRecipePure(spec validationv1alpha1.ValidationRecipeSpec, catalog *operations.Document) (operations.ValidatedSequence, error) {
	sequence, err := operations.ValidateRecipeOperations(spec, catalog)
	if err != nil {
		var denial *operations.DenialError
		if errors.As(err, &denial) {
			return operations.ValidatedSequence{}, invalidValidation(denial.Reason, denial.Message)
		}
		return operations.ValidatedSequence{}, fmt.Errorf("validate recipe operations: %w", err)
	}
	return sequence, nil
}

func validateRunAndRecipePure(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe, sequence operations.ValidatedSequence, config operatorconfig.Config) error {
	ceilings := operations.OperatorCeilings{
		Operations:       int32(config.Ceilings.Operations),
		Mutations:        int32(config.Ceilings.Mutations),
		WallClockSeconds: int32(config.Ceilings.WallClockSeconds),
		Concurrency:      int32(config.Ceilings.Concurrency),
	}
	err := operations.ValidateRunAndRecipe(run.Spec, recipe.Spec, sequence, ceilings)
	if err == nil {
		return nil
	}
	var denial *operations.DenialError
	if errors.As(err, &denial) {
		return invalidValidation(denial.Reason, denial.Message)
	}
	return fmt.Errorf("validate run and recipe: %w", err)
}

// bindValidatedOperations is the single construction of ordered bound invocations. Execution
// supplies validated live environment identity; cleanup and recovery supply the operator
// configured identity. The plan-step digest never depends on that choice.
func bindValidatedOperations(run *validationv1alpha1.ValidationRun, sequence operations.ValidatedSequence, namespaces []operations.NamespaceIdentity) ([]runplan.BoundInvocation, error) {
	bound, err := runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: run.Spec.Target, Namespaces: namespaces})
	if err != nil {
		return nil, fmt.Errorf("bind operation plan: %w", err)
	}
	return bound, nil
}

func environmentIdentities(env EnvironmentFacts) []operations.NamespaceIdentity {
	out := make([]operations.NamespaceIdentity, 0, len(env.Namespaces))
	for _, namespace := range env.Namespaces {
		out = append(out, operations.NamespaceIdentity{Name: namespace.Name, UID: namespace.UID})
	}
	return out
}

func configuredIdentities(config operatorconfig.Config) []operations.NamespaceIdentity {
	out := make([]operations.NamespaceIdentity, 0, len(config.ManagedNamespaces))
	for _, namespace := range config.ManagedNamespaces {
		out = append(out, operations.NamespaceIdentity{Name: namespace.Name, UID: namespace.UID})
	}
	return out
}

// catalogOrEmbedded resolves the immutable catalog dependency. A construction failure is
// stored as nil and fails validation closed at plan time rather than panicking.
func catalogOrEmbedded(catalog *operations.Document) *operations.Document {
	if catalog != nil {
		return catalog
	}
	embedded, err := operations.LoadEmbedded()
	if err != nil {
		return nil
	}
	return embedded
}

func randomUUIDv4() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate operation identifier: %w", err)
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}
