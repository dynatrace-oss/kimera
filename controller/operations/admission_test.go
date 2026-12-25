package operations_test

import (
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

func recipeV1() validationv1alpha1.ValidationRecipeSpec {
	return validationv1alpha1.ValidationRecipeSpec{
		Version:              "validation-recipe/v1",
		Preconditions:        []string{"namespace_exists"},
		TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard"}},
		Risk:                 "read_only",
		TrustedOperation:     "assess_namespace",
		ExpectedSignals:      []string{"namespace_assessed"},
		EvidenceRequirements: []string{"observation_reference"},
		Cleanup:              "none",
		RequiredCapabilities: []string{},
	}
}

func recipeV2() validationv1alpha1.ValidationRecipeSpec {
	return validationv1alpha1.ValidationRecipeSpec{
		Version:              "validation-recipe/v2",
		Preconditions:        []string{"namespace_exists"},
		TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard"}},
		Risk:                 "read_only",
		ExpectedSignals:      []string{"namespace_assessed"},
		EvidenceRequirements: []string{"observation_reference"},
		Cleanup:              "none",
		RequiredCapabilities: []string{},
		Operations: []validationv1alpha1.RecipeOperation{
			{Type: "assess_namespace", Parameters: []apicommon.Parameter{}},
		},
		Budgets: &validationv1alpha1.RecipeBudgets{Operations: 1, Mutations: 1, WallClockSeconds: 600, Concurrency: 1},
	}
}

const dangerousChecksWire = "create=cluster:rbac.authorization.k8s.io/clusterrolebindings,create=ns:apps/daemonsets,create=ns:batch/cronjobs,create=ns:core/pods,create=ns:core/pods/exec,create=ns:core/serviceaccounts,create=ns:rbac.authorization.k8s.io/rolebindings,delete=ns:core/events,get=ns:core/secrets,list=ns:core/secrets,patch=cluster:core/namespaces"

func probeOperation() validationv1alpha1.RecipeOperation {
	return validationv1alpha1.RecipeOperation{
		Type:       "permission_probe",
		Parameters: []apicommon.Parameter{{Name: "dangerous_checks", Value: dangerousChecksWire}},
	}
}

func denialReason(err error) string {
	var denial *operations.DenialError
	if !errors.As(err, &denial) {
		return ""
	}
	return denial.Reason
}

func TestValidateRecipeV1SynthesizesAssessNamespace(t *testing.T) {
	sequence, err := operations.ValidateRecipeOperations(recipeV1(), validRegistry(t))
	if err != nil {
		t.Fatalf("v1 recipe rejected: %v", err)
	}
	if len(sequence.Operations) != 1 || sequence.Operations[0].Entry.OperationType != "assess_namespace" {
		t.Fatalf("sequence = %#v", sequence.Operations)
	}
	if sequence.Operations[0].Ordinal != 0 || len(sequence.Operations[0].Parameters) != 0 {
		t.Fatalf("synthesized operation = %#v", sequence.Operations[0])
	}
}

func TestValidateRecipeV2DecodesTypedParameters(t *testing.T) {
	recipe := recipeV2()
	recipe.Operations = []validationv1alpha1.RecipeOperation{
		probeOperation(),
		{Type: "admission_dry_run", Parameters: []apicommon.Parameter{{Name: "case_id", Value: "privileged-container"}}},
		probeOperation(),
	}
	recipe.Budgets.Operations = 3
	sequence, err := operations.ValidateRecipeOperations(recipe, validRegistry(t))
	if err != nil {
		t.Fatalf("v2 recipe rejected: %v", err)
	}
	if len(sequence.Operations) != 3 {
		t.Fatalf("sequence length = %d", len(sequence.Operations))
	}
	if sequence.Operations[1].Parameters["case_id"] != "privileged-container" {
		t.Fatalf("decoded parameters = %#v", sequence.Operations[1].Parameters)
	}
	// repeated byte-identical operations are distinct plan steps, never deduplicated.
	if sequence.Operations[0].Ordinal != 0 || sequence.Operations[2].Ordinal != 2 {
		t.Fatal("repeated operations lost their distinct ordinals")
	}
	if sequence.Operations[0].Entry.OperationType != sequence.Operations[2].Entry.OperationType {
		t.Fatal("repeated operations diverge")
	}
}

func TestValidateRecipeVersionDomainShapes(t *testing.T) {
	registry := validRegistry(t)
	v1 := recipeV1()
	v1.Operations = []validationv1alpha1.RecipeOperation{{Type: "assess_namespace"}}
	if _, err := operations.ValidateRecipeOperations(v1, registry); err == nil {
		t.Fatal("v1 carrying operations accepted")
	}
	v1 = recipeV1()
	v1.Budgets = &validationv1alpha1.RecipeBudgets{Operations: 1, Mutations: 1, WallClockSeconds: 1, Concurrency: 1}
	if _, err := operations.ValidateRecipeOperations(v1, registry); err == nil {
		t.Fatal("v1 carrying budgets accepted")
	}
	v1 = recipeV1()
	v1.TrustedOperation = "permission_probe"
	if _, err := operations.ValidateRecipeOperations(v1, registry); err == nil {
		t.Fatal("v1 with a diverging trusted operation accepted")
	}
	v1 = recipeV1()
	v1.Risk = "mutate_owned"
	if _, err := operations.ValidateRecipeOperations(v1, registry); err == nil {
		t.Fatal("v1 with mutation risk accepted")
	}
	v1 = recipeV1()
	v1.Cleanup = "delete_owned"
	if _, err := operations.ValidateRecipeOperations(v1, registry); err == nil {
		t.Fatal("v1 with non-none cleanup accepted")
	}
	v2 := recipeV2()
	v2.Operations = nil
	if _, err := operations.ValidateRecipeOperations(v2, registry); err == nil {
		t.Fatal("v2 without operations accepted")
	}
	v2 = recipeV2()
	v2.Budgets = nil
	if _, err := operations.ValidateRecipeOperations(v2, registry); err == nil {
		t.Fatal("v2 without budgets accepted")
	}
	v2 = recipeV2()
	v2.TrustedOperation = "assess_namespace"
	if _, err := operations.ValidateRecipeOperations(v2, registry); err == nil {
		t.Fatal("v2 carrying trustedOperation accepted")
	}
	v2 = recipeV2()
	v2.Version = "validation-recipe/v3"
	if _, err := operations.ValidateRecipeOperations(v2, registry); err == nil {
		t.Fatal("unknown recipe version accepted")
	}
}

func TestValidateRecipeObservationWindowBound(t *testing.T) {
	registry := validRegistry(t)
	window := metav1.Duration{Duration: 30 * time.Minute}
	recipe := recipeV1()
	recipe.ObservationWindow = &window
	if _, err := operations.ValidateRecipeOperations(recipe, registry); err != nil {
		t.Fatalf("valid observationWindow rejected: %v", err)
	}
	for _, invalid := range []time.Duration{0, -time.Minute, 24*time.Hour + time.Second} {
		recipe := recipeV1()
		recipe.ObservationWindow = &metav1.Duration{Duration: invalid}
		if _, err := operations.ValidateRecipeOperations(recipe, registry); err == nil {
			t.Fatalf("observationWindow %v accepted", invalid)
		}
	}
}

func TestValidateRecipeUnknownOperation(t *testing.T) {
	recipe := recipeV2()
	recipe.Operations[0].Type = "mutate_deployment"
	_, err := operations.ValidateRecipeOperations(recipe, validRegistry(t))
	if denialReason(err) != "OperationTypeUnregistered" {
		t.Fatalf("denial = %v", err)
	}
}

func TestValidateRecipeMalformedParameters(t *testing.T) {
	recipe := recipeV2()
	recipe.Operations = []validationv1alpha1.RecipeOperation{
		{Type: "admission_dry_run", Parameters: []apicommon.Parameter{{Name: "case_id", Value: "invented-case"}}},
	}
	if _, err := operations.ValidateRecipeOperations(recipe, validRegistry(t)); err == nil {
		t.Fatal("unknown enum parameter value accepted")
	}
	recipe.Operations = []validationv1alpha1.RecipeOperation{
		{Type: "admission_dry_run", Parameters: []apicommon.Parameter{}},
	}
	if _, err := operations.ValidateRecipeOperations(recipe, validRegistry(t)); err == nil {
		t.Fatal("missing required parameter accepted")
	}
	recipe.Operations = []validationv1alpha1.RecipeOperation{
		{Type: "assess_namespace", Parameters: []apicommon.Parameter{{Name: "invented", Value: "x"}}},
	}
	if _, err := operations.ValidateRecipeOperations(recipe, validRegistry(t)); err == nil {
		t.Fatal("unknown parameter accepted")
	}
}

func TestValidateRecipeRiskCeilingAndCleanup(t *testing.T) {
	registry := validRegistry(t)
	recipe := recipeV2()
	recipe.Risk = "invented_risk"
	if _, err := operations.ValidateRecipeOperations(recipe, registry); err == nil {
		t.Fatal("unknown recipe risk token accepted")
	}
	recipe = recipeV2()
	recipe.Cleanup = "invented_cleanup"
	if _, err := operations.ValidateRecipeOperations(recipe, registry); err == nil {
		t.Fatal("unknown cleanup token accepted")
	}
}

func TestValidateRecipeBudgetArithmetic(t *testing.T) {
	registry := validRegistry(t)
	recipe := recipeV2()
	recipe.Budgets.Operations = 0
	recipe.Budgets.Mutations = 0
	if _, err := operations.ValidateRecipeOperations(recipe, registry); err == nil {
		t.Fatal("operation count exceeding the recipe ceiling accepted")
	}
	recipe = recipeV2()
	recipe.Operations = append(recipe.Operations, probeOperation())
	if _, err := operations.ValidateRecipeOperations(recipe, registry); err == nil {
		t.Fatal("two operations under a one-operation ceiling accepted")
	}
	recipe.Budgets.Operations = 2
	if _, err := operations.ValidateRecipeOperations(recipe, registry); err != nil {
		t.Fatalf("two operations under a two-operation ceiling rejected: %v", err)
	}
}

func runSpec() validationv1alpha1.ValidationRunSpec {
	return validationv1alpha1.ValidationRunSpec{
		RecipeRef:    "recipe",
		RecipeDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		PlanDigest:   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Target: validationv1alpha1.RunTarget{
			Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}},
		},
		Deadline: apicommon.Timestamp("2027-06-01T00:00:00Z"),
	}
}

func ceilings() operations.OperatorCeilings {
	return operations.OperatorCeilings{Operations: 4, Mutations: 2, WallClockSeconds: 900, Concurrency: 1}
}

func validateRun(t *testing.T, run validationv1alpha1.ValidationRunSpec, recipe validationv1alpha1.ValidationRecipeSpec) error {
	t.Helper()
	registry := validRegistry(t)
	sequence, err := operations.ValidateRecipeOperations(recipe, registry)
	if err != nil {
		t.Fatalf("recipe invalid in fixture: %v", err)
	}
	return operations.ValidateRunAndRecipe(run, recipe, sequence, ceilings())
}

func TestValidateRunAndRecipeAcceptsCoherentShape(t *testing.T) {
	if err := validateRun(t, runSpec(), recipeV1()); err != nil {
		t.Fatalf("coherent run rejected: %v", err)
	}
	if err := validateRun(t, runSpec(), recipeV2()); err != nil {
		t.Fatalf("coherent v2 run rejected: %v", err)
	}
}

func TestValidateRunRejectsMultipleNamespaces(t *testing.T) {
	run := runSpec()
	run.Target.Namespaces = append(run.Target.Namespaces, validationv1alpha1.NamespaceTarget{Name: "other"})
	err := validateRun(t, run, recipeV1())
	if denialReason(err) != "ScopeTargetMismatch" {
		t.Fatalf("denial = %v", err)
	}
}

func TestValidateRunRejectsMultipleWorkloads(t *testing.T) {
	run := runSpec()
	run.Target.Namespaces[0].Workloads = []validationv1alpha1.WorkloadRef{
		{Kind: "Deployment", Name: "one", UID: "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e"},
		{Kind: "Deployment", Name: "two", UID: "2b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e"},
	}
	err := validateRun(t, run, recipeV1())
	if denialReason(err) != "ScopeTargetMismatch" {
		t.Fatalf("denial = %v", err)
	}
}

func TestValidateRunRejectsWorkloadTargetForNamespaceEntry(t *testing.T) {
	run := runSpec()
	run.Target.Namespaces[0].Workloads = []validationv1alpha1.WorkloadRef{
		{Kind: "Deployment", Name: "one", UID: "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e"},
	}
	err := validateRun(t, run, recipeV1())
	if denialReason(err) != "ScopeTargetMismatch" {
		t.Fatalf("namespace-scope operation with workload target denial = %v", err)
	}
}

func TestValidateRunRejectsNamespaceOutsideSelector(t *testing.T) {
	run := runSpec()
	run.Target.Namespaces[0].Name = "not-selected"
	err := validateRun(t, run, recipeV1())
	if denialReason(err) != "NamespaceNotEligible" {
		t.Fatalf("denial = %v", err)
	}
}

func TestValidateRunBudgetOverrideLowering(t *testing.T) {
	recipe := recipeV2()
	run := runSpec()
	run.Budget = &validationv1alpha1.RunBudget{}
	operationsCount := int32(1)
	run.Budget.Operations = &operationsCount
	if err := validateRun(t, run, recipe); err != nil {
		t.Fatalf("lowering override rejected: %v", err)
	}
	raise := int32(64)
	run.Budget.Operations = &raise
	err := validateRun(t, run, recipe)
	if denialReason(err) != "BudgetExceedsRecipe" {
		t.Fatalf("raising override denial = %v", err)
	}
	v1Run := runSpec()
	v1Run.Budget = &validationv1alpha1.RunBudget{Operations: &operationsCount}
	err = validateRun(t, v1Run, recipeV1())
	if denialReason(err) != "BudgetExceedsRecipe" {
		t.Fatalf("v1 override denial = %v", err)
	}
}

func TestValidateRunOperatorCeilings(t *testing.T) {
	recipe := recipeV2()
	recipe.Operations = append(recipe.Operations,
		probeOperation(),
		probeOperation(),
		probeOperation(),
		probeOperation(),
	)
	recipe.Budgets.Operations = 5
	err := validateRun(t, runSpec(), recipe)
	if denialReason(err) != "BudgetExceedsRecipe" {
		t.Fatalf("operator-ceiling excess denial = %v", err)
	}
	recipe.Operations = recipe.Operations[:2]
	recipe.Budgets.Operations = 2
	if err := validateRun(t, runSpec(), recipe); err != nil {
		t.Fatalf("within-ceiling run rejected: %v", err)
	}
}

func TestValidateRunReceiptReserve(t *testing.T) {
	registry := validRegistry(t)
	recipe := recipeV2()
	recipe.Budgets.Operations = 57
	for len(recipe.Operations) < 57 {
		recipe.Operations = append(recipe.Operations, probeOperation())
	}
	sequence, err := operations.ValidateRecipeOperations(recipe, registry)
	if err != nil {
		t.Fatal(err)
	}
	loose := operations.OperatorCeilings{Operations: 128, Mutations: 128, WallClockSeconds: 86400, Concurrency: 16}
	err = operations.ValidateRunAndRecipe(runSpec(), recipe, sequence, loose)
	if denialReason(err) != "ReceiptsExceedResidualReserve" {
		t.Fatalf("57 operations denial = %v", err)
	}
	recipe.Operations = recipe.Operations[:56]
	recipe.Budgets.Operations = 56
	sequence, err = operations.ValidateRecipeOperations(recipe, registry)
	if err != nil {
		t.Fatal(err)
	}
	if err := operations.ValidateRunAndRecipe(runSpec(), recipe, sequence, loose); err != nil {
		t.Fatalf("56 operations rejected: %v", err)
	}
}

func TestValidateRunDeadlineSyntax(t *testing.T) {
	run := runSpec()
	run.Deadline = "not-a-timestamp"
	if err := validateRun(t, run, recipeV1()); err == nil {
		t.Fatal("malformed deadline accepted")
	}
}

func TestPureValidationUsesNoLiveState(t *testing.T) {
	// Pure validation must accept a run pinning workload kinds it cannot resolve and a recipe
	// object that does not exist anywhere: live identity, existence, UID and digest checks are
	// preparation facts outside this layer.
	recipe := recipeV2()
	run := runSpec()
	run.RecipeRef = "nonexistent-recipe-object"
	run.Target.Namespaces[0].Workloads = []validationv1alpha1.WorkloadRef{
		{Kind: "Deployment", Name: "ghost", UID: "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e"},
	}
	err := validateRun(t, run, recipe)
	if denialReason(err) != "ScopeTargetMismatch" {
		t.Fatalf("workload-target shape rejection must be static, denial = %v", err)
	}
	if err := validateRun(t, runSpec(), recipe); err != nil {
		t.Fatalf("nonexistent recipe object influenced pure validation: %v", err)
	}
}
