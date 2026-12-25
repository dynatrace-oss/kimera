package operations_test

import (
	"strings"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

func validRegistry(t *testing.T) *operations.Document {
	t.Helper()
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	return document
}

func cloneDocument(t *testing.T) *operations.Document {
	t.Helper()
	document, err := operations.ParseDocument(operations.EmbeddedDocumentBytes())
	if err != nil {
		t.Fatal(err)
	}
	return document
}

// validMutationEntry is a fixture for a coherent mutation-causing entry shape. Executable
// registry v1 rejects it through runner_job, so mutation fixtures flip exactly one dimension
// under test away from this coherent baseline.
func mutationEntryFixture() operations.Entry {
	return operations.Entry{
		OperationType:  "fixture_mutation",
		OperationClass: "experiment",
		RecipeVisible:  true,
		Description:    "Fixture mutation entry for invariant validation.",
		Target:         operations.TargetSpec{Kind: "namespace", WorkloadKinds: []string{}},
		Execution:      operations.ExecutionSpec{Mode: "runner_job", RunnerClass: "fixture-runner", KubernetesAPI: false},
		Input:          operations.InputSpec{Parameters: []operations.ParameterSpec{}},
		Verbs:          []operations.VerbRow{},
		Risk:           "mutate_owned",
		SideEffects:    []string{"run_owned_object_create"},
		Idempotency:    operations.IdempotencySpec{KeyFormat: "operation-invocation/v1", AmbiguousAttempt: "observe_then_retry"},
		Observation: operations.ObservationSpec{
			ObjectAdoption: "exact_labels_and_uid",
			OwnedObjectKinds: []operations.OwnedObjectKind{{
				APIGroup: "batch", Version: "v1", Kind: "Job", Resource: "jobs", Scope: "namespace",
			}},
		},
		TimeoutSeconds:  30,
		OutputLimit:     operations.OutputLimit{MaxBytes: 8192, MaxAssertions: 8, MaxEvidenceRefs: 32},
		Cleanup:         operations.CleanupSpec{Strategy: "delete_owned", Implementation: "same_handler", Verifier: "owned_objects_absent"},
		MutationCost:    1,
		CleanupCost:     1,
		MutationMapping: operations.MutationMapping{Families: []string{"run_probe_pod"}, EffectActions: []string{"create_owned_object", "delete_owned_object"}},
		Network:         operations.NetworkSpec{Egress: "none"},
		Output: operations.OutputSpec{
			Facts: []operations.FactSpec{{
				Key: "created", Type: "boolean", Provenance: "kubernetes_api",
			}},
			Assertions: []operations.AssertionSpec{},
		},
	}
}

func withFixtureEntry(t *testing.T, mutate func(*operations.Entry)) *operations.Document {
	t.Helper()
	document := cloneDocument(t)
	entry := mutationEntryFixture()
	mutate(&entry)
	document.Entries = append(document.Entries, entry)
	return document
}

func rejects(t *testing.T, document *operations.Document, dimension string) {
	t.Helper()
	err := operations.ValidateRegistry(document)
	if err == nil {
		t.Fatalf("dimension %q accepted", dimension)
	}
	if !strings.Contains(err.Error(), dimension) {
		t.Fatalf("error %q does not name dimension %q", err.Error(), dimension)
	}
}

func TestEmbeddedRegistrySatisfiesEveryInvariant(t *testing.T) {
	if err := operations.ValidateRegistry(validRegistry(t)); err != nil {
		t.Fatalf("embedded registry invalid: %v", err)
	}
}

func TestClosedLookup(t *testing.T) {
	document := validRegistry(t)
	entry, ok := document.LookupOperation("assess_namespace")
	if !ok || entry.OperationType != "assess_namespace" {
		t.Fatal("registered operation not found")
	}
	if _, ok := document.LookupOperation("mutate_deployment"); ok {
		t.Fatal("unknown operation lookup succeeded")
	}
	if _, err := document.RecipeOperation("mutate_deployment"); err == nil {
		t.Fatal("unknown operation admitted for recipe use")
	}
}

func TestMutationVocabularyMembership(t *testing.T) {
	document := withFixtureEntry(t, func(entry *operations.Entry) {
		entry.MutationMapping.Families = []string{"invented_family"}
	})
	rejects(t, document, "invariant 25")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.MutationMapping.EffectActions = []string{"invented_action"}
	})
	rejects(t, document, "invariant 25")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.MutationMapping.EffectActions = []string{"create_owned_object", "delete_collection"}
	})
	rejects(t, document, "delete_collection")
	document = cloneDocument(t)
	document.DeniedEffectActions = []string{"invented_action"}
	rejects(t, document, "invariant 25")
}

func TestOperationIDCollisionWithVocabulary(t *testing.T) {
	for _, token := range []string{"mutate_deployment", "create_owned_object", "run_owned_object_create"} {
		rejects(t, withFixtureEntry(t, func(entry *operations.Entry) {
			entry.OperationType = token
		}), "invariant 24")
	}
}

func TestVerbHardDenials(t *testing.T) {
	row := func(group, resource, subresource, scope string, verbs ...string) operations.VerbRow {
		return operations.VerbRow{APIGroup: group, Resource: resource, Subresource: subresource, Scope: scope, Verbs: verbs}
	}
	cases := []struct {
		name string
		row  operations.VerbRow
	}{
		{"deletecollection", row("apps", "deployments", "", "namespace", "deletecollection")},
		{"secrets-read", row("core", "secrets", "", "namespace", "get")},
		{"secrets-create", row("core", "secrets", "", "namespace", "create")},
		{"pods-exec", row("core", "pods", "exec", "namespace", "create")},
		{"serviceaccounts-token", row("core", "serviceaccounts", "token", "namespace", "create")},
		{"node-mutation", row("core", "nodes", "", "cluster", "patch")},
		{"clusterrole-mutation", row("rbac.authorization.k8s.io", "clusterroles", "", "cluster", "create")},
		{"clusterrolebinding-mutation", row("rbac.authorization.k8s.io", "clusterrolebindings", "", "cluster", "delete")},
		{"webhook-mutation", row("admissionregistration.k8s.io", "validatingwebhookconfigurations", "", "cluster", "update")},
		{"crd-mutation", row("apiextensions.k8s.io", "customresourcedefinitions", "", "cluster", "patch")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			document := cloneDocument(t)
			document.Entries[1].Verbs = append(document.Entries[1].Verbs, tc.row)
			rejects(t, document, "invariant 13")
		})
	}
}

func TestReadOnlyDeleteRejection(t *testing.T) {
	document := cloneDocument(t)
	document.Entries[1].Verbs = append(document.Entries[1].Verbs, operations.VerbRow{
		APIGroup: "core", Resource: "pods", Scope: "namespace", Verbs: []string{"delete"},
	})
	rejects(t, document, "invariant 34")
}

func TestMeasurementTokenCoherence(t *testing.T) {
	document := cloneDocument(t)
	// permission_probe carries the SSAR create row; removing the review token must reject.
	document.Entries[2].SideEffects = []string{}
	rejects(t, document, "invariant 34")
	document = cloneDocument(t)
	// the token without any covering SSAR row must reject.
	document.Entries[2].Verbs = []operations.VerbRow{}
	rejects(t, document, "invariant 34")
	document = cloneDocument(t)
	// admission_dry_run without its dry-run covering row must reject.
	var podsOnly []operations.VerbRow
	for _, row := range document.Entries[0].Verbs {
		if row.Resource == "selfsubjectaccessreviews" {
			podsOnly = append(podsOnly, row)
		}
	}
	document.Entries[0].Verbs = podsOnly
	rejects(t, document, "invariant 34")
	document = cloneDocument(t)
	// dry-run measurement never uses update.
	document.Entries[0].Verbs = append(document.Entries[0].Verbs, operations.VerbRow{
		APIGroup: "core", Resource: "pods", Scope: "namespace", Verbs: []string{"update"},
	})
	rejects(t, document, "invariant 34")
}

func TestRunnerJobRejectionAcrossRiskClasses(t *testing.T) {
	for _, risk := range []string{"read_only", "ephemeral_workload", "mutate_owned", "mutate_preexisting", "destructive"} {
		rejects(t, withFixtureEntry(t, func(entry *operations.Entry) {
			entry.Risk = risk
		}), "invariant 35")
	}
}

func TestMutatePreexistingDenials(t *testing.T) {
	document := withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Execution.Mode = "controller_direct"
		entry.Execution.RunnerClass = "none"
	})
	_ = document
	mutateRisk := withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Risk = "mutate_preexisting"
	})
	rejects(t, mutateRisk, "invariant 20")
	patchSideEffect := withFixtureEntry(t, func(entry *operations.Entry) {
		entry.SideEffects = []string{"preexisting_object_patch"}
	})
	rejects(t, patchSideEffect, "invariant 20")
}

func TestOwnedKindConsistency(t *testing.T) {
	document := withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Observation.OwnedObjectKinds = []operations.OwnedObjectKind{}
	})
	rejects(t, document, "invariant 21")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Observation.OwnedObjectKinds = []operations.OwnedObjectKind{{
			APIGroup: "validation.kimera.dev", Version: "v1alpha1", Kind: "OperationOutput", Resource: "operationoutputs", Scope: "namespace",
		}}
	})
	rejects(t, document, "invariant 21")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Observation.OwnedObjectKinds = []operations.OwnedObjectKind{{
			APIGroup: "batch", Version: "v1", Kind: "Job", Resource: "jobs", Scope: "cluster",
		}}
	})
	rejects(t, document, "scope")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Observation.ObjectAdoption = "none"
	})
	rejects(t, document, "invariant 9")
}

func TestClusterTargetRejection(t *testing.T) {
	document := cloneDocument(t)
	document.Entries[1].Target.Kind = "cluster"
	rejects(t, document, "invariant 23")
}

func TestCostAndTokenCoherence(t *testing.T) {
	document := cloneDocument(t)
	document.Entries[1].MutationCost = 1
	rejects(t, document, "invariant 29")
	document = cloneDocument(t)
	document.Entries[1].MutationMapping.Families = []string{"mutate_deployment"}
	rejects(t, document, "invariant 29")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Risk = "read_only"
	})
	rejects(t, document, "invariant 29")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.MutationCost = 0
	})
	rejects(t, document, "invariant 6")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.CleanupCost = 0
	})
	rejects(t, document, "invariant 6")
	document = cloneDocument(t)
	document.Entries[1].CleanupCost = 1
	rejects(t, document, "invariant 6")
}

func TestCleanupCrossFieldConsistency(t *testing.T) {
	document := withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Cleanup = operations.CleanupSpec{Strategy: "delete_owned", Implementation: "manual_procedure", Verifier: "owned_objects_absent"}
	})
	rejects(t, document, "cleanup cross-field")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Cleanup = operations.CleanupSpec{Strategy: "delete_owned", Implementation: "same_handler", Verifier: "preexisting_state_restored"}
	})
	rejects(t, document, "cleanup cross-field")
	document = cloneDocument(t)
	document.Entries[1].Cleanup = operations.CleanupSpec{Strategy: "manual_recovery", Implementation: "manual_procedure", Verifier: "manual_evidence"}
	rejects(t, document, "invariant 33")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Cleanup = operations.CleanupSpec{Strategy: "none", Implementation: "none", Verifier: "not_required"}
	})
	rejects(t, document, "invariant 16")
}

func TestParameterSpecFieldMisuse(t *testing.T) {
	misuse := func(mutate func(*operations.ParameterSpec)) *operations.Document {
		return withFixtureEntry(t, func(entry *operations.Entry) {
			entry.Execution.Mode = "controller_direct"
			entry.Execution.RunnerClass = "none"
			spec := operations.ParameterSpec{Name: "fixture", Type: "integer", Required: true}
			mutate(&spec)
			entry.Input.Parameters = []operations.ParameterSpec{spec}
		})
	}
	one, two := int64(1), int64(2)
	length := 5
	rejects(t, misuse(func(spec *operations.ParameterSpec) { spec.Values = []string{"a", "b"} }), "invariant 28")
	rejects(t, misuse(func(spec *operations.ParameterSpec) { spec.MaxLength = &length }), "invariant 28")
	rejects(t, misuse(func(spec *operations.ParameterSpec) { spec.Min = &two; spec.Max = &one }), "invariant 28")
	outside := int64(9007199254740992)
	rejects(t, misuse(func(spec *operations.ParameterSpec) { spec.Max = &outside }), "invariant 27")
	enumMisuse := withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Execution.Mode = "controller_direct"
		entry.Execution.RunnerClass = "none"
		entry.Input.Parameters = []operations.ParameterSpec{{Name: "fixture", Type: "enum", Required: true, Values: []string{"onlyone"}}}
	})
	rejects(t, enumMisuse, "invariant 28")
	reserved := withFixtureEntry(t, func(entry *operations.Entry) {
		entry.Execution.Mode = "controller_direct"
		entry.Execution.RunnerClass = "none"
		entry.Input.Parameters = []operations.ParameterSpec{{Name: "image", Type: "enum", Required: true, Values: []string{"a", "b"}}}
	})
	rejects(t, reserved, "invariant 28")
}

func TestOutputSchemaInvariants(t *testing.T) {
	document := cloneDocument(t)
	document.Entries[1].OutputLimit.MaxBytes = 16385
	rejects(t, document, "invariant 19")
	document = cloneDocument(t)
	document.Entries[1].Output.Facts[0].Provenance = "invented_source"
	rejects(t, document, "invariant 26")
	document = cloneDocument(t)
	document.Entries[1].Output.Assertions[0].FactKey = "missing_fact"
	rejects(t, document, "invariant 4")
	document = cloneDocument(t)
	document.Entries[1].Output.Assertions[0].Comparator = "set_equals"
	rejects(t, document, "invariant 4")
	document = cloneDocument(t)
	document.Entries[1].Output.Facts[0].Type = "string"
	rejects(t, document, "invariant 26")
	document = cloneDocument(t)
	facts := append([]operations.FactSpec{}, document.Entries[1].Output.Facts...)
	facts = append(facts, facts[0])
	document.Entries[1].Output.Facts = facts
	rejects(t, document, "invariant 1")
	document = cloneDocument(t)
	document.Entries[1].Output.Facts[1].Values = []string{"a"}
	rejects(t, document, "invariant 30")
}

func TestNetworkAndProbeInvariants(t *testing.T) {
	document := cloneDocument(t)
	document.Entries[1].Network.Egress = "fixed_destination"
	rejects(t, document, "invariant 11")
	document = withFixtureEntry(t, func(entry *operations.Entry) {
		entry.SideEffects = append(entry.SideEffects, "network_traffic")
	})
	rejects(t, document, "invariant 11")
	document = cloneDocument(t)
	document.Entries[1].SideEffects = append(document.Entries[1].SideEffects, "probe_process_execution")
	rejects(t, document, "invariant 32")
}

func TestDocumentLevelInvariants(t *testing.T) {
	document := cloneDocument(t)
	document.RiskOrder = []string{"read_only", "destructive"}
	rejects(t, document, "invariant 15")
	document = cloneDocument(t)
	document.Entries[1].OperationClass = "recovery"
	document.Entries[1].RecipeVisible = true
	rejects(t, document, "invariant 2")
	document = cloneDocument(t)
	document.Entries[1].OperationClass = "recovery"
	document.Entries[1].RecipeVisible = false
	rejects(t, document, "invariant 3")
	document = cloneDocument(t)
	document.Entries[1].Target.Kind = "none"
	rejects(t, document, "invariant 18")
	document = cloneDocument(t)
	document.Entries[1].Description = ""
	rejects(t, document, "description")
	document = cloneDocument(t)
	document.Entries[1].TimeoutSeconds = 3601
	rejects(t, document, "invariant 5")
}

func TestRecoveryReferenceGraph(t *testing.T) {
	cyclic := cloneDocument(t)
	recovery := mutationEntryFixture()
	recovery.OperationType = "fixture_recovery"
	recovery.OperationClass = "recovery"
	recovery.RecipeVisible = false
	recovery.Risk = ""
	recovery.Cleanup.RecoveryOperation = "fixture_recovery"
	cyclic.Entries = append(cyclic.Entries, recovery)
	rejects(t, cyclic, "invariant 31")
}
