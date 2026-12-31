// Package planresume derives the validation-plan graph from a bound plan. It holds no LLM output;
// the persisted Graph is the only plan memory that resume and approval checks read.
package planresume

import (
	"fmt"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
)

// Step is one positional plan step. DependsOn names the ordinal that must reach a terminal
// receipt first, zero for the first step.
type Step struct {
	Ordinal          int    `json:"ordinal"`
	OperationType    string `json:"operation_type"`
	PlanStepDigest   string `json:"plan_step_digest"`
	InvocationDigest string `json:"invocation_digest"`
	DependsOn        int    `json:"depends_on"`
	RecoveryType     string `json:"recovery_type,omitempty"`
}

// Graph is the persisted validation plan bound to one recipe digest.
type Graph struct {
	RecipeDigest string `json:"recipe_digest"`
	Steps        []Step `json:"steps"`
}

// Build derives the ordered graph from bound invocations and the recipe they were bound from.
func Build(bound []runplan.BoundInvocation, recipe validationv1alpha1.ValidationRecipeSpec) (Graph, error) {
	recipeDigest, err := runplan.RecipeDocumentDigest(recipe)
	if err != nil {
		return Graph{}, fmt.Errorf("build plan graph: recipe digest: %w", err)
	}
	declared := len(recipe.Operations)
	if declared != 0 && declared != len(bound) {
		return Graph{}, fmt.Errorf("build plan graph: recipe declares %d operations, plan binds %d", declared, len(bound))
	}
	graph := Graph{RecipeDigest: recipeDigest, Steps: make([]Step, 0, len(bound))}
	dependsOn := 0
	for index, invocation := range bound {
		if index > 0 && invocation.Ordinal <= bound[index-1].Ordinal {
			return Graph{}, fmt.Errorf("build plan graph: ordinal %d does not follow %d", invocation.Ordinal, bound[index-1].Ordinal)
		}
		if declared != 0 && recipe.Operations[index].Type != invocation.OperationType {
			return Graph{}, fmt.Errorf("build plan graph: step %d type %q differs from recipe type %q", invocation.Ordinal, invocation.OperationType, recipe.Operations[index].Type)
		}
		graph.Steps = append(graph.Steps, Step{
			Ordinal:          invocation.Ordinal,
			OperationType:    invocation.OperationType,
			PlanStepDigest:   invocation.PlanStepDigest,
			InvocationDigest: invocation.InvocationDigest,
			DependsOn:        dependsOn,
			RecoveryType:     invocation.Entry.Cleanup.RecoveryOperation,
		})
		dependsOn = invocation.Ordinal
	}
	return graph, nil
}
