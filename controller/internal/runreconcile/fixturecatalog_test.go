package runreconcile

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

// fixtureOperationEntry is a coherent controller-direct read-only measurement entry used to
// register invented test operation types in the fixture catalog.
func fixtureOperationEntry(operationType string) operations.Entry {
	return operations.Entry{
		OperationType:  operationType,
		OperationClass: operations.OperationClassExperiment,
		RecipeVisible:  true,
		Description:    "Fixture measurement entry for lifecycle machine tests.",
		Target:         operations.TargetSpec{Kind: operations.TargetNamespace, WorkloadKinds: []string{}},
		Execution:      operations.ExecutionSpec{Mode: operations.ExecutionControllerDirect, RunnerClass: "none", KubernetesAPI: false},
		Input:          operations.InputSpec{Parameters: []operations.ParameterSpec{}},
		Verbs:          []operations.VerbRow{},
		Risk:           "read_only",
		SideEffects:    []string{},
		Idempotency:    operations.IdempotencySpec{KeyFormat: "operation-invocation/v1", AmbiguousAttempt: "no_effect"},
		Observation: operations.ObservationSpec{ObjectAdoption: "none", OwnedObjectKinds: []operations.OwnedObjectKind{
			{APIGroup: "batch", Version: "v1", Kind: "Job", Resource: "jobs", Scope: "namespace"},
			{APIGroup: "core", Version: "v1", Kind: "Pod", Resource: "pods", Scope: "namespace"},
		}},
		TimeoutSeconds: 30,
		OutputLimit:    operations.OutputLimit{MaxBytes: 8192, MaxAssertions: 8, MaxEvidenceRefs: 32},
		Cleanup:        operations.CleanupSpec{Strategy: "none", Implementation: "none", Verifier: "not_required"},
		MutationMapping: operations.MutationMapping{
			Families:      []string{},
			EffectActions: []string{},
		},
		Network: operations.NetworkSpec{Egress: "none"},
		Output: operations.OutputSpec{
			Facts:      []operations.FactSpec{{Key: "observed", Type: "boolean", Provenance: "derived"}},
			Assertions: []operations.AssertionSpec{},
		},
	}
}

// fixtureCatalog clones the embedded catalog and appends coherent fixture entries for the
// invented operation types the lifecycle machine tests drive.
func fixtureCatalog(t *testing.T, operationTypes ...string) *operations.Document {
	t.Helper()
	document, err := operations.ParseDocument(operations.EmbeddedDocumentBytes())
	if err != nil {
		t.Fatal(err)
	}
	existing := map[string]bool{}
	for _, entry := range document.Entries {
		existing[entry.OperationType] = true
	}
	for _, operationType := range operationTypes {
		if existing[operationType] {
			continue
		}
		document.Entries = append(document.Entries, fixtureOperationEntry(operationType))
		existing[operationType] = true
	}
	if err := operations.ValidateRegistry(document); err != nil {
		t.Fatalf("fixture catalog invalid: %v", err)
	}
	return document
}

// bindFixturePlan binds the harness recipe and run through the production binding path with
// the configured operator namespace identities, exactly as cleanup and recovery do.
func bindFixturePlan(t *testing.T, catalog *operations.Document, config operatorconfig.Config, run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe) []runplan.BoundInvocation {
	t.Helper()
	sequence, err := operations.ValidateRecipeOperations(recipe.Spec, catalog)
	if err != nil {
		t.Fatalf("validate harness recipe: %v", err)
	}
	identities := make([]operations.NamespaceIdentity, 0, len(config.ManagedNamespaces))
	for _, namespace := range config.ManagedNamespaces {
		identities = append(identities, operations.NamespaceIdentity{Name: namespace.Name, UID: namespace.UID})
	}
	bound, err := runplan.Bind(runplan.BindingInput{Sequence: sequence, Target: run.Spec.Target, Namespaces: identities})
	if err != nil {
		t.Fatalf("bind harness plan: %v", err)
	}
	return bound
}

// isUnstructuredJobList matches the registry-driven scanner's unstructured Job list shape.
func isUnstructuredJobList(list client.ObjectList) bool {
	unstructuredList, ok := list.(*unstructured.UnstructuredList)
	if !ok {
		return false
	}
	kind := unstructuredList.GetKind()
	kind = strings.TrimSuffix(kind, "List")
	return kind == "Job"
}
