package runplan_test

import (
	"testing"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

const (
	namespaceUID = "11111111-2222-4333-8444-555555555555"
	workloadUID  = "66666666-7777-4888-8999-000000000000"
)

func registry(t *testing.T) *operations.Document {
	t.Helper()
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	return document
}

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
	}
}

func recipeV2Repeated() validationv1alpha1.ValidationRecipeSpec {
	return validationv1alpha1.ValidationRecipeSpec{
		Version:              "validation-recipe/v2",
		Preconditions:        []string{"namespace_exists"},
		TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard"}},
		Risk:                 "read_only",
		ExpectedSignals:      []string{"namespace_assessed"},
		EvidenceRequirements: []string{"observation_reference"},
		Cleanup:              "none",
		Operations: []validationv1alpha1.RecipeOperation{
			{Type: "assess_namespace", Parameters: []apicommon.Parameter{}},
			{Type: "assess_namespace", Parameters: []apicommon.Parameter{}},
		},
		Budgets: &validationv1alpha1.RecipeBudgets{Operations: 2, Mutations: 1, WallClockSeconds: 600, Concurrency: 1},
	}
}

func target() validationv1alpha1.RunTarget {
	return validationv1alpha1.RunTarget{
		Namespaces: []validationv1alpha1.NamespaceTarget{{Name: "unguard"}},
	}
}

func identities() []operations.NamespaceIdentity {
	return []operations.NamespaceIdentity{{Name: "unguard", UID: namespaceUID}}
}

func bind(t *testing.T, recipe validationv1alpha1.ValidationRecipeSpec) []runplan.BoundInvocation {
	t.Helper()
	sequence, err := operations.ValidateRecipeOperations(recipe, registry(t))
	if err != nil {
		t.Fatalf("validate recipe: %v", err)
	}
	bound, err := runplan.Bind(runplan.BindingInput{
		Sequence:   sequence,
		Target:     target(),
		Namespaces: identities(),
	})
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	return bound
}

func TestBindSynthesizesV1TrustedOperationAtOrdinalZero(t *testing.T) {
	bound := bind(t, recipeV1())
	if len(bound) != 1 {
		t.Fatalf("bound %d invocations", len(bound))
	}
	invocation := bound[0]
	if invocation.Ordinal != 0 || invocation.OperationType != "assess_namespace" {
		t.Fatalf("invocation = %#v", invocation)
	}
	if len(invocation.Parameters) != 0 {
		t.Fatalf("parameters = %#v", invocation.Parameters)
	}
	if invocation.CanonicalTarget.Kind != "namespace" || invocation.CanonicalTarget.UID != namespaceUID {
		t.Fatalf("canonical target = %#v", invocation.CanonicalTarget)
	}
	if len(invocation.InvocationDigest) != 64 || len(invocation.PlanStepDigest) != 64 {
		t.Fatal("digests are not lowercase hex SHA-256")
	}
	if invocation.InvocationDigest == invocation.PlanStepDigest {
		t.Fatal("invocation and plan-step digests share one value")
	}
}

func TestBindRepeatedContentProducesDistinctPlanSteps(t *testing.T) {
	bound := bind(t, recipeV2Repeated())
	if len(bound) != 2 {
		t.Fatalf("bound %d invocations", len(bound))
	}
	if bound[0].InvocationDigest != bound[1].InvocationDigest {
		t.Fatal("byte-identical operations diverged in semantic content")
	}
	if bound[0].PlanStepDigest == bound[1].PlanStepDigest {
		t.Fatal("byte-identical operations share one plan-step digest")
	}
	if bound[0].Ordinal != 0 || bound[1].Ordinal != 1 {
		t.Fatal("ordinals are not array positions")
	}
}

func TestBindIsDeterministic(t *testing.T) {
	first := bind(t, recipeV1())
	second := bind(t, recipeV1())
	if first[0].InvocationDigest != second[0].InvocationDigest || first[0].PlanStepDigest != second[0].PlanStepDigest {
		t.Fatal("binding is nondeterministic")
	}
}

func TestBindRejectsUnboundNamespaceIdentity(t *testing.T) {
	sequence, err := operations.ValidateRecipeOperations(recipeV1(), registry(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: target(), Namespaces: nil})
	if err == nil {
		t.Fatal("binding without live namespace identity accepted")
	}
	_, err = runplan.Bind(runplan.BindingInput{
		Sequence:   sequence,
		Target:     target(),
		Namespaces: []operations.NamespaceIdentity{{Name: "other", UID: namespaceUID}},
	})
	if err == nil {
		t.Fatal("binding with a diverging namespace identity accepted")
	}
	_, err = runplan.Bind(runplan.BindingInput{
		Sequence: sequence,
		Target:   target(),
		Namespaces: []operations.NamespaceIdentity{
			{Name: "unguard", UID: namespaceUID},
			{Name: "unguard", UID: workloadUID},
		},
	})
	if err == nil {
		t.Fatal("binding with duplicate namespace identity accepted")
	}
}

func TestBindRejectsMalformedIdentity(t *testing.T) {
	sequence, err := operations.ValidateRecipeOperations(recipeV1(), registry(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = runplan.Bind(runplan.BindingInput{
		Sequence:   sequence,
		Target:     target(),
		Namespaces: []operations.NamespaceIdentity{{Name: "unguard", UID: "UPPERCASE-UUID"}},
	})
	if err == nil {
		t.Fatal("binding with a malformed namespace UID accepted")
	}
}

func TestBindPlanStepDigestExcludesNamespaceUID(t *testing.T) {
	sequence, err := operations.ValidateRecipeOperations(recipeV1(), registry(t))
	if err != nil {
		t.Fatal(err)
	}
	first, err := runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: target(), Namespaces: identities()})
	if err != nil {
		t.Fatal(err)
	}
	second, err := runplan.Bind(runplan.BindingInput{
		Sequence:   sequence,
		Target:     target(),
		Namespaces: []operations.NamespaceIdentity{{Name: "unguard", UID: workloadUID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if first[0].PlanStepDigest != second[0].PlanStepDigest {
		t.Fatal("plan-step digest changed with the live namespace UID")
	}
	if first[0].InvocationDigest == second[0].InvocationDigest {
		t.Fatal("invocation digest ignored the live namespace UID")
	}
}

func TestDeriveAccessRequirementsControllerDirect(t *testing.T) {
	bound := bind(t, recipeV1())
	rows := runplan.DeriveAccessRequirements(bound, []string{"unguard"}, "kimera-system", false)
	type key struct {
		group, resource, verb, namespace string
	}
	seen := map[key]int{}
	for _, row := range rows {
		seen[key{row.Group, row.Resource, row.Verb, row.Namespace}]++
	}
	expect := []key{
		{"apps", "deployments", "list", "unguard"},
		{"apps", "statefulsets", "list", "unguard"},
		{"apps", "daemonsets", "list", "unguard"},
		{"", "services", "list", "unguard"},
		{"networking.k8s.io", "networkpolicies", "list", "unguard"},
		{"validation.kimera.dev", "operationoutputs", "create", "kimera-system"},
		{"validation.kimera.dev", "operationoutputs", "get", "kimera-system"},
	}
	for _, want := range expect {
		if seen[want] != 1 {
			t.Fatalf("row %+v present %d times in %+v", want, seen[want], rows)
		}
	}
	for row := range seen {
		if row.resource == "jobs" || row.resource == "pods" || row.resource == "pods/log" {
			t.Fatalf("hard-coded legacy row survived: %+v", row)
		}
		if row.verb == "watch" {
			t.Fatalf("watch requirement survived: %+v", row)
		}
	}
}

func TestDeriveAccessRequirementsNeverRequiresLeaseUpdate(t *testing.T) {
	bound := bind(t, recipeV1())
	rows := runplan.DeriveAccessRequirements(bound, []string{"unguard"}, "kimera-system", true)
	exact := map[string]map[string]bool{}
	for _, row := range rows {
		key := row.Group + "/" + row.Resource + "/" + row.Namespace
		if exact[key] == nil {
			exact[key] = map[string]bool{}
		}
		exact[key][row.Verb] = true
	}
	targetLeases := exact["coordination.k8s.io/leases/unguard"]
	if !targetLeases["create"] || !targetLeases["get"] || !targetLeases["list"] || !targetLeases["delete"] {
		t.Fatalf("target-lock lease verbs = %v", targetLeases)
	}
	if targetLeases["update"] {
		t.Fatal("lease update requirement survived")
	}
	operatorLeases := exact["coordination.k8s.io/leases/kimera-system"]
	if !operatorLeases["create"] || !operatorLeases["get"] || !operatorLeases["list"] || !operatorLeases["delete"] || operatorLeases["update"] {
		t.Fatalf("semaphore lease verbs = %v", operatorLeases)
	}
	quarantines := exact["validation.kimera.dev/targetquarantines/"]
	if !quarantines["get"] || !quarantines["list"] || quarantines["watch"] {
		t.Fatalf("quarantine verbs = %v", quarantines)
	}
	controls := exact["validation.kimera.dev/emergencycontrols/"]
	if !controls["get"] || controls["list"] || controls["watch"] {
		t.Fatalf("emergency-control verbs = %v", controls)
	}
}

func TestDeriveAccessRequirementsReadOnlyOmitsGuardRows(t *testing.T) {
	bound := bind(t, recipeV1())
	rows := runplan.DeriveAccessRequirements(bound, []string{"unguard"}, "kimera-system", false)
	for _, row := range rows {
		if row.Resource == "leases" || row.Resource == "targetquarantines" || row.Resource == "emergencycontrols" {
			t.Fatalf("guard row present for a read-only run: %+v", row)
		}
	}
}

func TestDeriveAccessRequirementsRunnerFixture(t *testing.T) {
	entry := operations.Entry{
		OperationType: "fixture_runner",
		Target:        operations.TargetSpec{Kind: "namespace"},
		Execution:     operations.ExecutionSpec{Mode: "runner_job", RunnerClass: "fixture"},
		Observation: operations.ObservationSpec{
			OwnedObjectKinds: []operations.OwnedObjectKind{
				{APIGroup: "batch", Version: "v1", Kind: "Job", Resource: "jobs", Scope: "namespace"},
			},
		},
	}
	bound := []runplan.BoundInvocation{{Ordinal: 0, OperationType: "fixture_runner", Entry: entry}}
	rows := runplan.DeriveAccessRequirements(bound, []string{"unguard"}, "kimera-system", true)
	type key struct {
		group, resource, verb, namespace string
	}
	seen := map[key]bool{}
	for _, row := range rows {
		seen[key{row.Group, row.Resource, row.Verb, row.Namespace}] = true
	}
	for _, verb := range []string{"create", "get", "delete"} {
		if !seen[key{"batch", "jobs", verb, "unguard"}] {
			t.Fatalf("job orchestration verb %q missing", verb)
		}
	}
	if !seen[key{"batch", "jobs", "list", "unguard"}] {
		t.Fatal("scanner list row for the declared owned kind missing")
	}
	for row := range seen {
		if row.resource == "pods" && (row.verb == "create" || row.verb == "delete") {
			t.Fatalf("direct pod %s orchestration requirement exists: %+v", row.verb, row)
		}
	}
}

func TestDeriveAccessRequirementsRevisionOneEmitsNoJobRow(t *testing.T) {
	sequence, err := operations.ValidateRecipeOperations(validationv1alpha1.ValidationRecipeSpec{
		Version:              "validation-recipe/v2",
		Preconditions:        []string{"namespace_exists"},
		TargetSelector:       validationv1alpha1.RecipeTargetSelector{Namespaces: []string{"unguard"}},
		Risk:                 "read_only",
		ExpectedSignals:      []string{"namespace_assessed"},
		EvidenceRequirements: []string{"observation_reference"},
		Cleanup:              "none",
		Operations: []validationv1alpha1.RecipeOperation{
			{Type: "assess_namespace", Parameters: []apicommon.Parameter{}},
			{Type: "admission_dry_run", Parameters: []apicommon.Parameter{{Name: "case_id", Value: "privileged-container"}}},
		},
		Budgets: &validationv1alpha1.RecipeBudgets{Operations: 2, Mutations: 1, WallClockSeconds: 600, Concurrency: 1},
	}, registry(t))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: target(), Namespaces: identities()})
	if err != nil {
		t.Fatal(err)
	}
	rows := runplan.DeriveAccessRequirements(bound, []string{"unguard"}, "kimera-system", false)
	for _, row := range rows {
		if row.Resource == "jobs" {
			t.Fatalf("revision-1 derivation emitted a Job row: %+v", row)
		}
	}
	found := false
	for _, row := range rows {
		if row.Resource == "pods" && row.Verb == "create" && row.Namespace == "unguard" {
			found = true
		}
	}
	if !found {
		t.Fatal("admission_dry_run pod create row missing")
	}
}
