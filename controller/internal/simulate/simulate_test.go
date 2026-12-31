package simulate

import (
	"bytes"
	"slices"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

func registryEntry(t *testing.T, operationType string) operations.Entry {
	t.Helper()
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatalf("load registry: %v", err)
	}
	for _, entry := range document.Entries {
		if entry.OperationType == operationType {
			return entry
		}
	}
	t.Fatalf("registry lacks %q", operationType)
	return operations.Entry{}
}

func step(ordinal int, entry operations.Entry, namespace string) runplan.BoundInvocation {
	return runplan.BoundInvocation{
		Ordinal:         ordinal,
		OperationType:   entry.OperationType,
		CanonicalTarget: operations.CanonicalTarget{Kind: operations.TargetNamespace, Namespace: namespace, NamespaceUID: "uid-" + namespace},
		PlanStepDigest:  "digest-" + entry.OperationType + "-" + string(rune('a'+ordinal)),
		Entry:           entry,
	}
}

func TestSimulateListsExactVerbsAndNamespaces(t *testing.T) {
	assess := registryEntry(t, "assess_namespace")
	probe := registryEntry(t, "permission_probe")
	response, err := Simulate([]runplan.BoundInvocation{step(0, probe, "team-b"), step(1, assess, "team-a"), step(2, assess, "team-a")}, []string{"team-b", "team-a", "team-a"}, "kimera-system")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"team-a", "team-b"}; !slices.Equal(response.Namespaces, want) {
		t.Fatalf("namespaces = %v, want %v", response.Namespaces, want)
	}
	seen := map[string][]string{}
	for _, row := range response.Verbs {
		key := row.APIGroup + "/" + row.Resource
		if _, dup := seen[key]; dup {
			t.Fatalf("verb row %s duplicated", key)
		}
		seen[key] = row.Verbs
	}
	for _, source := range []operations.Entry{assess, probe} {
		for _, row := range source.Verbs {
			if got := seen[row.APIGroup+"/"+row.Resource]; !slices.Equal(got, row.Verbs) {
				t.Fatalf("%s/%s verbs = %v, want %v", row.APIGroup, row.Resource, got, row.Verbs)
			}
		}
	}
	if !slices.IsSortedFunc(response.Verbs, func(a, b operations.VerbRow) int {
		return slices.Compare([]string{a.APIGroup, a.Resource}, []string{b.APIGroup, b.Resource})
	}) {
		t.Fatalf("verbs not sorted: %v", response.Verbs)
	}
	if len(response.Targets) != 2 {
		t.Fatalf("targets = %v, want 2 distinct", response.Targets)
	}
}

func TestSimulateMutationAndObjectCounts(t *testing.T) {
	read := registryEntry(t, "assess_namespace")
	mutating := registryEntry(t, "permission_probe")
	mutating.MutationCost = 3
	mutating.SideEffects = []string{operations.SideEffectRunOwnedObjectCreate}
	mutating.Cleanup.Strategy = operations.CleanupDeleteOwned
	response, err := Simulate([]runplan.BoundInvocation{step(0, read, "ns"), step(1, mutating, "ns"), step(2, mutating, "ns")}, []string{"ns"}, "kimera-system")
	if err != nil {
		t.Fatal(err)
	}
	if response.MutationCount != 6 || response.ObjectCount != 2 {
		t.Fatalf("mutations = %d objects = %d, want 6 and 2", response.MutationCount, response.ObjectCount)
	}
	if want := 3 * read.TimeoutSeconds; response.DurationSeconds != want {
		t.Fatalf("duration = %d, want %d", response.DurationSeconds, want)
	}
	if want := []string{operations.CleanupDeleteOwned}; !slices.Equal(response.CleanupMethods, want) {
		t.Fatalf("cleanup = %v, want %v", response.CleanupMethods, want)
	}
	readOnly, err := Simulate([]runplan.BoundInvocation{step(0, read, "ns")}, []string{"ns"}, "kimera-system")
	if err != nil {
		t.Fatal(err)
	}
	if readOnly.MutationCount != 0 || readOnly.ObjectCount != 0 || len(readOnly.CleanupMethods) != 0 {
		t.Fatalf("read-only plan reports effects: %+v", readOnly)
	}
}

func TestSimulateRequiredPrivilegesMatchDeriveAccessRequirements(t *testing.T) {
	plan := []runplan.BoundInvocation{step(0, registryEntry(t, "assess_namespace"), "ns"), step(1, registryEntry(t, "admission_dry_run"), "ns")}
	response, err := Simulate(plan, []string{"ns"}, "kimera-system")
	if err != nil {
		t.Fatal(err)
	}
	want := runplan.DeriveAccessRequirements(plan, []string{"ns"}, "kimera-system", false)
	if len(want) == 0 || !slices.Equal(response.RequiredPrivileges, want) {
		t.Fatalf("privileges = %v, want %v", response.RequiredPrivileges, want)
	}
	digest, err := runplan.RenderedPlanDigest(plan)
	if err != nil || response.PlanDigest != digest {
		t.Fatalf("plan digest = %q, want %q (%v)", response.PlanDigest, digest, err)
	}
}

func TestSimulateIsDeterministic(t *testing.T) {
	entries := []operations.Entry{registryEntry(t, "assess_namespace"), registryEntry(t, "permission_probe"), registryEntry(t, "limits_assessment")}
	var first []byte
	for range 20 {
		plan := make([]runplan.BoundInvocation, 0, len(entries))
		for i, entry := range entries {
			plan = append(plan, step(i, entry, "ns"))
		}
		response, err := Simulate(plan, []string{"ns-b", "ns"}, "kimera-system")
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := response.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = encoded
		} else if !bytes.Equal(first, encoded) {
			t.Fatalf("canonical bytes differ:\n%s\n%s", first, encoded)
		}
	}
}

func TestSimulateReportsIrreversibleEffects(t *testing.T) {
	read := registryEntry(t, "assess_namespace")
	manual := registryEntry(t, "permission_probe")
	manual.OperationType = "manual_op"
	manual.MutationCost = 1
	manual.SideEffects = []string{operations.SideEffectPreexistingObjectPatch}
	manual.Cleanup.Strategy = operations.CleanupManualRecovery
	destructive := registryEntry(t, "admission_dry_run")
	destructive.OperationType = "destructive_op"
	destructive.Risk = "destructive"
	destructive.SideEffects = nil
	destructive.Output.Facts = append([]operations.FactSpec{{Key: "bundle_fact", Type: "string", Provenance: providerProvenance}}, destructive.Output.Facts...)
	response, err := Simulate([]runplan.BoundInvocation{step(0, read, "ns"), step(1, manual, "ns"), step(2, destructive, "ns")}, []string{"ns"}, "kimera-system")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"destructive_op: destructive", "manual_op: " + operations.SideEffectPreexistingObjectPatch}
	if !slices.Equal(response.IrreversibleEffects, want) {
		t.Fatalf("irreversible = %v, want %v", response.IrreversibleEffects, want)
	}
	if want := []string{"destructive_op: bundle_fact"}; !slices.Equal(response.ProviderQueries, want) {
		t.Fatalf("provider queries = %v, want %v", response.ProviderQueries, want)
	}
	clean, err := Simulate([]runplan.BoundInvocation{step(0, read, "ns")}, []string{"ns"}, "kimera-system")
	if err != nil {
		t.Fatal(err)
	}
	if len(clean.IrreversibleEffects) != 0 {
		t.Fatalf("read-only plan reports irreversible effects: %v", clean.IrreversibleEffects)
	}
}

func TestSimulateRejectsEmptyPlan(t *testing.T) {
	if _, err := Simulate(nil, []string{"ns"}, "kimera-system"); err == nil {
		t.Fatal("empty plan accepted")
	}
}

func TestSimulateEmptyNamespacesEncodeAsEmptyList(t *testing.T) {
	response, err := Simulate([]runplan.BoundInvocation{step(0, registryEntry(t, "assess_namespace"), "team-a")}, nil, "kimera-system")
	if err != nil {
		t.Fatal(err)
	}
	if response.Namespaces == nil {
		t.Fatal("namespaces is nil, want an empty list")
	}
}
