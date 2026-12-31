package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/internal/rbacgen"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

func closedMatrix(t *testing.T) *rbacgen.Matrix {
	t.Helper()
	m, err := rbacgen.ParseMatrix("../../config/rbac/permission-matrix.yaml")
	if err != nil {
		t.Fatalf("parse closed matrix: %v", err)
	}
	return m
}

func closedRegistry(t *testing.T) *operations.Document {
	t.Helper()
	doc, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// fixtureRegistry builds a synthetic typed registry carrying one controller-direct
// entry, one runner entry and one scanner entry with a target-side owned kind. Runner
// entries are rejected by executable-registry v1 validation, so the fixtures are typed
// documents that exercise the derivation machinery directly.
func fixtureRegistry(t *testing.T) *operations.Document {
	t.Helper()
	return &operations.Document{
		Version:  "operation-registry/v1",
		Revision: 1,
		Entries: []operations.Entry{
			{
				OperationType:  "fixture_direct",
				OperationClass: "experiment",
				RecipeVisible:  true,
				Risk:           "read_only",
				Execution:      operations.ExecutionSpec{Mode: "controller_direct", RunnerClass: "none"},
				Verbs: []operations.VerbRow{
					{APIGroup: "core", Resource: "pods", Scope: "namespace", Verbs: []string{"create"}},
				},
			},
			{
				OperationType:  "fixture_runner",
				OperationClass: "experiment",
				RecipeVisible:  false,
				Risk:           "ephemeral_workload",
				Execution:      operations.ExecutionSpec{Mode: "runner_job", RunnerClass: "fixture-runner", KubernetesAPI: true},
				Verbs: []operations.VerbRow{
					{APIGroup: "core", Resource: "configmaps", Scope: "namespace", Verbs: []string{"get", "list"}},
				},
			},
			{
				OperationType:  "fixture_scanner",
				OperationClass: "experiment",
				RecipeVisible:  true,
				Risk:           "read_only",
				Execution:      operations.ExecutionSpec{Mode: "controller_direct", RunnerClass: "none"},
				Observation: operations.ObservationSpec{
					OwnedObjectKinds: []operations.OwnedObjectKind{
						{APIGroup: "fixture.kimera.dev", Version: "v1alpha1", Kind: "ScanState", Resource: "scanstates", Scope: "namespace"},
					},
				},
			},
		},
	}
}

// fixtureMatrix is the typed matrix coherent with the fixture registry: the audit rows,
// the direct pod create, the runner class reads, job orchestration and scanner list rows.
func fixtureMatrix() *rbacgen.Matrix {
	m := &rbacgen.Matrix{}
	m.Render.OperatorNamespace = "kimera-system"
	m.Render.ManagedNamespaces = []string{"unguard"}
	m.Controller.ServiceAccount = "kimera-controller"
	m.Revoker.ServiceAccount = "kimera-revoker"
	m.Controller.Roles = []rbacgen.Role{
		{
			Name: "kimera-controller-cluster", Scope: rbacgen.ScopeCluster, Concern: "cluster rows",
			Rules: []rbacgen.Rule{
				{Concern: "ssar", APIGroups: []string{"authorization.k8s.io"}, Resources: []string{"selfsubjectaccessreviews"}, Verbs: []string{"create"}},
			},
		},
		{
			Name: "kimera-controller-operator", Scope: rbacgen.ScopeOperatorNamespace, Concern: "operator rows",
			Rules: []rbacgen.Rule{
				{Concern: "outputs", APIGroups: []string{"validation.kimera.dev"}, Resources: []string{"operationoutputs"}, Verbs: []string{"create", "get"}},
			},
		},
		{
			Name: "kimera-controller-managed", Scope: rbacgen.ScopeManagedNamespaces, Concern: "managed rows",
			Rules: []rbacgen.Rule{
				{Concern: "dry-run measurement", APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}},
				{Concern: "pinned-target verification", APIGroups: []string{"apps"}, Resources: []string{"deployments", "statefulsets", "daemonsets"}, Verbs: []string{"get"}},
				{Concern: "service verification", APIGroups: []string{""}, Resources: []string{"services"}, Verbs: []string{"get"}},
				{Concern: "networkpolicy verification", APIGroups: []string{"networking.k8s.io"}, Resources: []string{"networkpolicies"}, Verbs: []string{"get"}},
				{Concern: "job orchestration", APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"create", "get", "delete"}},
				{Concern: "scanner enumeration", APIGroups: []string{"fixture.kimera.dev"}, Resources: []string{"scanstates"}, Verbs: []string{"list"}},
			},
		},
	}
	m.Runners = []rbacgen.Runner{
		{
			Class: "fixture-runner", APIAccess: rbacgen.APIAccessReadOnly, Concern: "fixture",
			Roles: []rbacgen.Role{
				{
					Name: "kimera-runner-fixture-runner", Scope: rbacgen.ScopeManagedNamespaces,
					Rules: []rbacgen.Rule{
						{Concern: "runner reads", APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get", "list"}},
					},
				},
			},
		},
	}
	if err := m.Validate(); err != nil {
		panic("fixture matrix invalid: " + err.Error())
	}
	return m
}

// cloneMatrix deep-copies through the JSON shape so mutations never share slices.
func cloneMatrix(t *testing.T, m *rbacgen.Matrix) *rbacgen.Matrix {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	out := &rbacgen.Matrix{}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func mutateMatrix(t *testing.T, mutate func(m *rbacgen.Matrix)) *rbacgen.Matrix {
	t.Helper()
	m := cloneMatrix(t, fixtureMatrix())
	mutate(m)
	return m
}

func managedRole(t *testing.T, m *rbacgen.Matrix) *rbacgen.Role {
	t.Helper()
	for i := range m.Controller.Roles {
		if m.Controller.Roles[i].Name == "kimera-controller-managed" {
			return &m.Controller.Roles[i]
		}
	}
	t.Fatal("managed role absent")
	return nil
}

func TestParityClosedRegistryPasses(t *testing.T) {
	for _, err := range checkParity(closedRegistry(t), closedMatrix(t)) {
		t.Errorf("closed parity: %v", err)
	}
}

func TestParityRunnerScannerFixturePasses(t *testing.T) {
	for _, err := range checkParity(fixtureRegistry(t), fixtureMatrix()) {
		t.Errorf("fixture parity: %v", err)
	}
}

func TestParityFailsClosed(t *testing.T) {
	cases := map[string]struct {
		mutate  func(m *rbacgen.Matrix)
		wantErr string
	}{
		"runner class missing": {
			mutate:  func(m *rbacgen.Matrix) { m.Runners = nil },
			wantErr: "fixture-runner",
		},
		"runner verb missing": {
			mutate: func(m *rbacgen.Matrix) {
				m.Runners[0].Roles[0].Rules[0].Verbs = []string{"get"}
			},
			wantErr: "configmaps",
		},
		"runner undeclared extra verb": {
			mutate: func(m *rbacgen.Matrix) {
				m.Runners[0].Roles[0].Rules[0].Verbs = []string{"get", "list", "delete"}
			},
			wantErr: "configmaps",
		},
		"runner rogue resource grant": {
			mutate: func(m *rbacgen.Matrix) {
				m.Runners[0].Roles[0].Rules = append(m.Runners[0].Roles[0].Rules, rbacgen.Rule{
					Concern:   "rogue grant",
					APIGroups: []string{""},
					Resources: []string{"secrets"},
					Verbs:     []string{"get"},
				})
			},
			wantErr: "secrets",
		},
		"job orchestration missing": {
			mutate: func(m *rbacgen.Matrix) {
				role := managedRole(t, m)
				kept := role.Rules[:0]
				for _, rule := range role.Rules {
					if rule.Resources[0] != "jobs" {
						kept = append(kept, rule)
					}
				}
				role.Rules = kept
			},
			wantErr: "jobs",
		},
		"job orchestration verb missing": {
			mutate: func(m *rbacgen.Matrix) {
				role := managedRole(t, m)
				for i := range role.Rules {
					if role.Rules[i].Resources[0] == "jobs" {
						role.Rules[i].Verbs = []string{"create", "get"}
					}
				}
			},
			wantErr: "jobs",
		},
		"scanner list missing": {
			mutate: func(m *rbacgen.Matrix) {
				role := managedRole(t, m)
				kept := role.Rules[:0]
				for _, rule := range role.Rules {
					if rule.Resources[0] != "scanstates" {
						kept = append(kept, rule)
					}
				}
				role.Rules = kept
			},
			wantErr: "scanstates",
		},
		"operationoutputs verb mismatch": {
			mutate: func(m *rbacgen.Matrix) {
				for i := range m.Controller.Roles {
					for j := range m.Controller.Roles[i].Rules {
						if m.Controller.Roles[i].Rules[j].Resources[0] == "operationoutputs" {
							m.Controller.Roles[i].Rules[j].Verbs = []string{"create", "get", "list"}
						}
					}
				}
			},
			wantErr: "operationoutputs",
		},
		"controller undeclared extra verb": {
			mutate: func(m *rbacgen.Matrix) {
				role := managedRole(t, m)
				for i := range role.Rules {
					if role.Rules[i].Resources[0] == "pods" {
						role.Rules[i].Verbs = []string{"create", "delete"}
					}
				}
			},
			wantErr: "pods",
		},
		"missing declared verb": {
			mutate: func(m *rbacgen.Matrix) {
				role := managedRole(t, m)
				for i := range role.Rules {
					if role.Rules[i].Resources[0] == "deployments" {
						role.Rules[i].Verbs = []string{}
					}
				}
			},
			wantErr: "deployments",
		},
		"runner entry cluster row rejected": {
			mutate:  func(m *rbacgen.Matrix) {},
			wantErr: "cluster",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			doc := fixtureRegistry(t)
			if name == "runner entry cluster row rejected" {
				// Mutate the fixture registry instead: the runner verb row moves to
				// cluster scope, which the v1 runner binding shape cannot grant.
				raw := mutateFixtureRegistryClusterScope(t)
				doc = raw
			}
			m := mutateMatrix(t, tc.mutate)
			errs := checkParity(doc, m)
			if len(errs) == 0 {
				t.Fatalf("parity passed, want failure containing %q", tc.wantErr)
			}
			joined := ""
			for _, err := range errs {
				joined += err.Error() + "\n"
			}
			if !strings.Contains(joined, tc.wantErr) {
				t.Errorf("parity errors:\n%s\nwant one containing %q", joined, tc.wantErr)
			}
		})
	}
}

func mutateFixtureRegistryClusterScope(t *testing.T) *operations.Document {
	t.Helper()
	doc := fixtureRegistry(t)
	for i := range doc.Entries {
		if doc.Entries[i].OperationType == "fixture_runner" {
			doc.Entries[i].Verbs[0].Scope = "cluster"
		}
	}
	return doc
}

func TestParityDormantJobsRowRejectedWhenClosed(t *testing.T) {
	// The closed registry has no runner entry, so any controller batch/jobs row is
	// undeclared operation surface.
	m := fixtureMatrix()
	errs := checkParity(closedRegistry(t), m)
	joined := ""
	for _, err := range errs {
		joined += err.Error() + "\n"
	}
	if !strings.Contains(joined, "jobs") {
		t.Errorf("closed registry against fixture matrix with jobs row:\n%s\nwant a jobs failure", joined)
	}
}

func TestParityOperationOutputsExclusive(t *testing.T) {
	// operationoutputs granted to any identity other than the controller operator-namespace
	// channel, or at any other scope, fails.
	m := mutateMatrix(t, func(m *rbacgen.Matrix) {
		m.Controller.Roles[0].Rules = append(m.Controller.Roles[0].Rules, rbacgen.Rule{
			Concern:   "rogue",
			APIGroups: []string{"validation.kimera.dev"},
			Resources: []string{"operationoutputs"},
			Verbs:     []string{"get"},
		})
	})
	errs := checkParity(fixtureRegistry(t), m)
	joined := ""
	for _, err := range errs {
		joined += err.Error() + "\n"
	}
	if !strings.Contains(joined, "operationoutputs") {
		t.Errorf("parity errors:\n%s\nwant an operationoutputs failure", joined)
	}
}

func TestParityRevokerOperationOutputsRejected(t *testing.T) {
	m := mutateMatrix(t, func(m *rbacgen.Matrix) {
		m.Revoker.Roles = []rbacgen.Role{{
			Name: "kimera-revoker-cluster", Scope: rbacgen.ScopeCluster,
			Rules: []rbacgen.Rule{{
				Concern:   "rogue evidence channel",
				APIGroups: []string{"validation.kimera.dev"},
				Resources: []string{"operationoutputs"},
				Verbs:     []string{"get"},
			}},
		}}
	})
	errs := checkParity(fixtureRegistry(t), m)
	joined := ""
	for _, err := range errs {
		joined += err.Error() + "\n"
	}
	if !strings.Contains(joined, "operationoutputs granted to revoker") {
		t.Errorf("parity errors:\n%s\nwant a revoker operationoutputs failure", joined)
	}
}

func TestOperationIDListSortedExcludesNonRecipeVisible(t *testing.T) {
	ids := recipeVisibleOperationIDs(fixtureRegistry(t))
	want := []string{"fixture_direct", "fixture_scanner"}
	if len(ids) != len(want) {
		t.Fatalf("ids %v, want %v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("ids %v, want %v", ids, want)
		}
	}
	closedIDs := recipeVisibleOperationIDs(closedRegistry(t))
	if len(closedIDs) != 5 {
		t.Fatalf("closed ids %v, want exactly the five executable v1 entries", closedIDs)
	}
	for i := 1; i < len(closedIDs); i++ {
		if closedIDs[i-1] >= closedIDs[i] {
			t.Errorf("ids not strictly ascending: %v", closedIDs)
		}
	}
}
