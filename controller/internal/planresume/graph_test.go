package planresume_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/planresume"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

const (
	namespaceUID = "11111111-2222-4333-8444-555555555555"
	runA         = "0b8f0c2e-7c7a-4f5e-9d3a-1a2b3c4d5e6f"
	runB         = "9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f"
	operationID  = "3f2e1d0c-b1a2-4c3d-9e8f-7a6b5c4d3e2f"
)

func bindStep(t *testing.T, ordinal int, operationType, recovery, namespace string) runplan.BoundInvocation {
	t.Helper()
	parameters := map[string]any{"mode": "read"}
	target := operations.CanonicalTarget{
		Kind:         "namespace",
		Name:         namespace,
		UID:          namespaceUID,
		Namespace:    namespace,
		NamespaceUID: namespaceUID,
	}
	invocationDigest, err := operations.InvocationDigest(operationType, parameters, target)
	if err != nil {
		t.Fatal(err)
	}
	planTarget := operations.PlanStepTarget{Namespaces: []operations.PlanStepNamespace{
		{Name: namespace, Workloads: []operations.PlanStepWorkload{}},
	}}
	planStepDigest, err := operations.PlanStepDigest(ordinal, operationType, parameters, planTarget)
	if err != nil {
		t.Fatal(err)
	}
	return runplan.BoundInvocation{
		Ordinal:          ordinal,
		OperationType:    operationType,
		Parameters:       parameters,
		CanonicalTarget:  target,
		InvocationDigest: invocationDigest,
		PlanStepDigest:   planStepDigest,
		Entry:            operations.Entry{OperationType: operationType, Cleanup: operations.CleanupSpec{RecoveryOperation: recovery}},
	}
}

func plan(t *testing.T, namespace string) []runplan.BoundInvocation {
	t.Helper()
	return []runplan.BoundInvocation{
		bindStep(t, 1, "fixture_apply", "fixture_rollback", namespace),
		bindStep(t, 2, "fixture_rollback", "", namespace),
	}
}

func recipe(signal string) validationv1alpha1.ValidationRecipeSpec {
	return validationv1alpha1.ValidationRecipeSpec{
		Version:              "validation-recipe/v2",
		Preconditions:        []string{"namespace_exists"},
		TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard"}},
		Risk:                 "read_only",
		ExpectedSignals:      []string{signal},
		EvidenceRequirements: []string{"observation_reference"},
		Cleanup:              "delete_owned",
		RequiredCapabilities: []string{},
		Operations: []validationv1alpha1.RecipeOperation{
			{Type: "fixture_apply", Parameters: []apicommon.Parameter{}},
			{Type: "fixture_rollback", Parameters: []apicommon.Parameter{}},
		},
		Budgets: &validationv1alpha1.RecipeBudgets{Operations: 2},
	}
}

func build(t *testing.T, namespace, signal string) planresume.Graph {
	t.Helper()
	graph, err := planresume.Build(plan(t, namespace), recipe(signal))
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

func TestBuildGraphOrdersStepsAndDependencies(t *testing.T) {
	t.Parallel()
	spec := recipe("namespace_assessed")
	graph, err := planresume.Build(plan(t, "unguard"), spec)
	if err != nil {
		t.Fatal(err)
	}
	wantDigest, err := runplan.RecipeDocumentDigest(spec)
	if err != nil {
		t.Fatal(err)
	}
	if graph.RecipeDigest != wantDigest {
		t.Fatalf("recipe digest %q, want %q", graph.RecipeDigest, wantDigest)
	}
	if len(graph.Steps) != 2 {
		t.Fatalf("steps %d, want 2", len(graph.Steps))
	}
	first, second := graph.Steps[0], graph.Steps[1]
	if first.Ordinal != 1 || first.OperationType != "fixture_apply" || first.DependsOn != 0 || first.RecoveryType != "fixture_rollback" {
		t.Fatalf("first step %+v, want ordinal 1 apply with no dependency and rollback recovery", first)
	}
	if second.Ordinal != 2 || second.OperationType != "fixture_rollback" || second.DependsOn != 1 || second.RecoveryType != "" {
		t.Fatalf("second step %+v, want ordinal 2 rollback depending on step 1", second)
	}
}

func TestGraphIsDeterministicForSameInputs(t *testing.T) {
	t.Parallel()
	first := build(t, "unguard", "namespace_assessed")
	firstJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		again := build(t, "unguard", "namespace_assessed")
		againJSON, err := json.Marshal(again)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(first, again) || string(firstJSON) != string(againJSON) {
			t.Fatalf("graph differs across identical inputs:\n%s\n%s", firstJSON, againJSON)
		}
	}
}

func TestPersistedPlanNotLLMMemory(t *testing.T) {
	t.Parallel()
	buildType := reflect.TypeOf(planresume.Build)
	if buildType.NumIn() != 2 ||
		buildType.In(0) != reflect.TypeOf([]runplan.BoundInvocation{}) ||
		buildType.In(1) != reflect.TypeOf(validationv1alpha1.ValidationRecipeSpec{}) {
		t.Fatalf("Build signature %v takes an input other than bound plan and recipe", buildType)
	}
	graph := build(t, "unguard", "namespace_assessed")
	encoded, err := json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	var restored planresume.Graph
	if err := json.Unmarshal(encoded, &restored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(graph, restored) {
		t.Fatalf("persisted graph did not round-trip:\n%+v\n%+v", graph, restored)
	}
}
