package writeinventory

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func schemaV3ContinuousEntry(verb, group, resource string) Entry {
	return Entry{
		Class: "direct.operator", Origin: "direct-operator", ExecutionIdentity: "operator-manager",
		CoverageClass: "continuous-runtime", Reachability: "active-production", PersistenceFamily: "persistent",
		DeletePreconditions: "not-applicable", PropagationPolicy: "not-applicable", Verb: verb,
		APIGroup: group, Resource: resource, Scope: scopeNamespaced, DryRun: "absent", PatchType: "not-applicable",
		FieldOwner: defaultFieldOwner, Activation: active, Instances: []Instance{{Namespace: operatorNamespace}}, Sources: []string{"fixture.go:1:Create"},
	}
}

func TestSchemaV3CanonicalOrderingAndWAssignment(t *testing.T) {
	ssar := schemaV3ContinuousEntry("create", "authorization.k8s.io", "selfsubjectaccessreviews")
	ssar.Scope = scopeCluster
	ssar.Instances = []Instance{{}}
	pod := schemaV3ContinuousEntry("create", "", "pods")
	startup := schemaV3ContinuousEntry("create", "coordination.k8s.io", "leases")
	startup.Class, startup.Origin = "framework.controller-runtime", "framework-controller-runtime"
	startup.CoverageClass, startup.CoverageReason = "startup-transition", "startup-or-leadership-transition-not-steady-state"
	startup.ShapeID = "W99"
	inactiveJob := schemaV3ContinuousEntry("create", "batch", "jobs")
	inactiveJob.Class = "executor.production-registry"
	inactiveJob.Activation = inactive
	inactiveJob.CoverageClass = "inactive"
	inactiveJob.CoverageReason = "inactive-production-registry-no-runner-job"
	inactiveJob.Reachability = inactiveJob.CoverageReason
	inactiveJob.Instances = nil

	got, err := canonicalizeEntries([]Entry{inactiveJob, startup, ssar, pod})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Resource != "pods" || got[0].ShapeID != "W01" {
		t.Fatalf("first canonical continuous entry = %+v", got[0])
	}
	if got[1].Resource != "selfsubjectaccessreviews" || got[1].ShapeID != "W02" {
		t.Fatalf("second canonical continuous entry = %+v", got[1])
	}
	for _, entry := range got[2:] {
		if entry.ShapeID != "" {
			t.Errorf("%s/%s %s carries shape ID %s", entry.Class, entry.Resource, entry.CoverageClass, entry.ShapeID)
		}
	}
	if !slices.Equal([]string{got[2].Resource, got[3].Resource}, []string{"jobs", "leases"}) {
		t.Fatalf("canonical class order = %v", []string{got[2].Resource, got[3].Resource})
	}
}

func loadCheckedInSchemaV3(t *testing.T) Manifest {
	t.Helper()
	manifest, _, err := Load(filepath.Join(controllerDir, ManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	return manifest
}

func TestSchemaV3CheckedInManifestValidation(t *testing.T) {
	manifest := loadCheckedInSchemaV3(t)
	if manifest.SchemaVersion != "kimera-kindharness/controller-write-inventory/v3" {
		t.Fatalf("schemaVersion = %q", manifest.SchemaVersion)
	}
	if len(manifest.Entries) == 0 || len(manifest.SupplementalReads) != 21 {
		t.Fatalf("entries=%d supplementalReads=%d", len(manifest.Entries), len(manifest.SupplementalReads))
	}
	continuous := 0
	for _, entry := range manifest.Entries {
		if entry.Origin == "" || entry.ExecutionIdentity == "" || entry.CoverageClass == "" {
			t.Errorf("%s/%s lacks schema-v3 classification", entry.APIGroup, entry.Resource)
		}
		if entry.CoverageClass == "continuous-runtime" {
			continuous++
			if entry.ShapeID == "" || entry.CoverageReason != "" {
				t.Errorf("continuous %s/%s shape=%q reason=%q", entry.APIGroup, entry.Resource, entry.ShapeID, entry.CoverageReason)
			}
		}
	}
	if continuous != 18 {
		t.Errorf("pre-merge continuous entries = %d, want 18", continuous)
	}
}

func TestSchemaV3ValidationNegativeControls(t *testing.T) {
	cases := map[string]struct {
		mutate func(*Manifest)
		want   string
	}{
		"empty entries rejected": {
			func(m *Manifest) { m.Entries = nil }, "entries",
		},
		"schema v2 rejected": {
			func(m *Manifest) { m.SchemaVersion = "kimera-kindharness/controller-write-inventory/v2" }, "schemaVersion",
		},
		"continuous reason rejected": {
			func(m *Manifest) {
				for index := range m.Entries {
					if m.Entries[index].CoverageClass == "continuous-runtime" {
						m.Entries[index].CoverageReason = "startup-or-leadership-transition-not-steady-state"
						return
					}
				}
			}, "coverageReason",
		},
		"startup shape rejected": {
			func(m *Manifest) {
				startup := schemaV3ContinuousEntry("create", "coordination.k8s.io", "leases")
				startup.CoverageClass, startup.CoverageReason = "startup-transition", "startup-or-leadership-transition-not-steady-state"
				startup.ShapeID = "W99"
				m.Entries = append(m.Entries, startup)
			}, "shape ID",
		},
		"inactive shape rejected": {
			func(m *Manifest) {
				for index := range m.Entries {
					if m.Entries[index].Activation == inactive {
						m.Entries[index].ShapeID = "W99"
						return
					}
				}
			}, "shape ID",
		},
		"namespaced instance lacks namespace": {
			func(m *Manifest) {
				for index := range m.Entries {
					if m.Entries[index].Scope == scopeNamespaced && len(m.Entries[index].Instances) != 0 {
						m.Entries[index].Instances[0].Namespace = ""
						return
					}
				}
			}, "instance scope",
		},
		"cluster instance carries namespace": {
			func(m *Manifest) {
				for index := range m.Entries {
					if m.Entries[index].Scope == scopeCluster && len(m.Entries[index].Instances) != 0 {
						m.Entries[index].Instances[0].Namespace = operatorNamespace
						return
					}
				}
			}, "instance scope",
		},
		"instance exclusivity": {
			func(m *Manifest) {
				for index := range m.Entries {
					if len(m.Entries[index].Instances) != 0 {
						m.Entries[index].Instances[0].Name = "exact"
						m.Entries[index].Instances[0].NamePrefix = "prefix-"
						return
					}
				}
			}, "at most one",
		},
		"active reachability exact": {
			func(m *Manifest) {
				for index := range m.Entries {
					if m.Entries[index].Activation == active {
						m.Entries[index].Reachability = "synthetic-active"
						return
					}
				}
			}, "reachability",
		},
		"lifecycle class coverage mismatch": {
			func(m *Manifest) {
				entry := schemaV3ContinuousEntry("create", "coordination.k8s.io", "leases")
				entry.Class, entry.Origin = "lifecycle.subcommand", "lifecycle-subcommand"
				entry.ExecutionIdentity = "subcommand.ensure-lock-policy"
				m.Entries = append(m.Entries, entry)
			}, "lifecycle",
		},
		"class execution identity mismatch": {
			func(m *Manifest) {
				for index := range m.Entries {
					if m.Entries[index].Class == "direct.operator" {
						m.Entries[index].ExecutionIdentity = "subcommand.ensure-controls"
						return
					}
				}
			}, "executionIdentity",
		},
		"false force rejected": {
			func(m *Manifest) {
				force := false
				m.Entries[0].Force = &force
			}, "force",
		},
		"canonical ordering": {
			func(m *Manifest) {
				m.Entries[0], m.Entries[1] = m.Entries[1], m.Entries[0]
			}, "canonical semantic order",
		},
		"W sequence": {
			func(m *Manifest) {
				for index := range m.Entries {
					if m.Entries[index].CoverageClass == "continuous-runtime" {
						m.Entries[index].ShapeID = "W99"
						return
					}
				}
			}, "W01",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			manifest := loadCheckedInSchemaV3(t)
			tc.mutate(&manifest)
			if err := validateManifest(manifest); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
	t.Run("stored inactive projection rejected", func(t *testing.T) {
		path := mutateManifestYAML(t, func(object map[string]any) {
			object["inactiveSupplementalReads"] = []any{"get jobs: controller RBAC grants no get"}
		})
		if _, _, err := Load(path); err == nil {
			t.Fatal("independently stored inactive projection accepted")
		}
	})
}

func overrideRestField(fields []RestConfigField, path, effective string) []RestConfigField {
	out := slices.Clone(fields)
	for index := range out {
		if out[index].Path == path {
			out[index].Effective = effective
			out[index].Disposition = "resolved"
		}
	}
	return out
}

func postMergeRestConfigFixture() RestConfigProjection {
	base := baseRestConfigFields()
	identity := func(identity, construction string, consumers []string, overrides map[string]string) RestConfigIdentity {
		fields := slices.Clone(base)
		for path, effective := range overrides {
			fields = overrideRestField(fields, path, effective)
		}
		return RestConfigIdentity{Identity: identity, Construction: construction, Consumers: consumers, Fields: fields}
	}
	return RestConfigProjection{
		SchemaVersion: "kimera-kindharness/rest-config-input/v2",
		ConfigSeam: RestConfigSeam{
			Constructor: "ctrl.GetConfig", StaticOccurrences: 3, ProcessOccurrences: 1,
			ExecutionMutex: "main dispatches exactly one manager or subcommand path",
			CopySeams:      []string{"rest.CopyConfig"}, MutationSeams: []string{"instrumentRESTConfig", "toolingRESTConfig"},
		},
		FieldCount: 38,
		Configs: []RestConfigIdentity{
			identity("hook-tooling", "subcommand ctrl.GetConfig, mutated in place by toolingRESTConfig", []string{"one main client in each hook mode", "copy source for lock-policy probes"}, map[string]string{
				"RateLimiter": "token-bucket(85,85)", "WrapTransport": "nil",
			}),
			identity("leader-election", "rest.CopyConfig made before shared watch-wrapper mutation", []string{"manager alternate-configuration input", "copy source for leader-lock", "copy source for isolated leader recorder provider", "inactive core Event client of the isolated leader recorder provider"}, map[string]string{
				"RateLimiter": "token-bucket(2,4)", "WrapTransport": "api-breaker-only(underlying, <BreakerCallTimeout; production default 10s>)",
			}),
			identity("leader-lock", "rest.CopyConfig(leaderConfig) inside newElectedManager, then framework mutation inside NewResourceLock", []string{"Lease coordination client", "unused core client constructor inside NewResourceLock"}, map[string]string{
				"UserAgent": `framework-added-user-agent("leader-election")`, "Timeout": "max(1s, RenewDeadline/2), default 5s",
				"RateLimiter": "token-bucket(2,4)", "WrapTransport": "api-breaker-only(underlying, <BreakerCallTimeout; production default 10s>)",
			}),
			identity("lock-policy-server-probe", "rest.CopyConfig of hook tooling config in probeFixedLease", []string{"fixed dry-run Lease proof"}, map[string]string{
				"Host": "symbolic-endpointslice-apiserver", "TLSClientConfig.ServerName": "KIMERA_APISERVER_TLS_NAME or kubernetes.default.svc", "Timeout": "5s",
				"RateLimiter": "token-bucket(85,85)", "WrapTransport": "nil",
			}),
			identity("manager-shared", "manager-mode ctrl.GetConfig, mutated in place by instrumentRESTConfig", []string{"manager cluster machinery", "executor clientset", "direct evidence client", "explicit event recorder client", "active cluster-provider election Event sink", "two framework events.k8s.io sink clients", "inactive core Event client of the unused manager-level recorder provider"}, map[string]string{
				"RateLimiter":   "observed-token-bucket(<APIQPS or 85>, <APIBurst or 85>)",
				"WrapTransport": "watch-tracker(watch-gated-api-breaker(underlying, <BreakerCallTimeout; production default 10s>, watch-bucket 0.1/5))",
			}),
		},
	}
}

func TestRestConfigInputV2SyntheticPostMergeClosure(t *testing.T) {
	projection := postMergeRestConfigFixture()
	if err := validateRestConfigProjection(projection); err != nil {
		t.Fatal(err)
	}
	wantIdentities := []string{"hook-tooling", "leader-election", "leader-lock", "lock-policy-server-probe", "manager-shared"}
	var gotIdentities []string
	for _, config := range projection.Configs {
		gotIdentities = append(gotIdentities, config.Identity)
	}
	if !slices.Equal(gotIdentities, wantIdentities) {
		t.Fatalf("identities = %v, want %v", gotIdentities, wantIdentities)
	}
	wantConsumers := map[string][]string{
		"manager-shared": {
			"manager cluster machinery", "executor clientset", "direct evidence client", "explicit event recorder client",
			"active cluster-provider election Event sink", "two framework events.k8s.io sink clients",
			"inactive core Event client of the unused manager-level recorder provider",
		},
		"leader-election": {
			"manager alternate-configuration input", "copy source for leader-lock", "copy source for isolated leader recorder provider",
			"inactive core Event client of the isolated leader recorder provider",
		},
		"leader-lock":              {"Lease coordination client", "unused core client constructor inside NewResourceLock"},
		"hook-tooling":             {"one main client in each hook mode", "copy source for lock-policy probes"},
		"lock-policy-server-probe": {"fixed dry-run Lease proof"},
	}
	for _, config := range projection.Configs {
		if !slices.Equal(config.Consumers, wantConsumers[config.Identity]) {
			t.Errorf("%s consumers = %v, want %v", config.Identity, config.Consumers, wantConsumers[config.Identity])
		}
	}
	effective := map[string]map[string]string{}
	for _, config := range projection.Configs {
		effective[config.Identity] = map[string]string{}
		for _, field := range config.Fields {
			effective[config.Identity][field.Path] = field.Effective
		}
	}
	checks := map[string]map[string]string{
		"manager-shared": {
			"RateLimiter":   "observed-token-bucket(<APIQPS or 85>, <APIBurst or 85>)",
			"WrapTransport": "watch-tracker(watch-gated-api-breaker(underlying, <BreakerCallTimeout; production default 10s>, watch-bucket 0.1/5))",
		},
		"leader-election": {
			"RateLimiter":   "token-bucket(2,4)",
			"WrapTransport": "api-breaker-only(underlying, <BreakerCallTimeout; production default 10s>)",
		},
		"leader-lock": {
			"UserAgent":     `framework-added-user-agent("leader-election")`,
			"Timeout":       "max(1s, RenewDeadline/2), default 5s",
			"RateLimiter":   "token-bucket(2,4)",
			"WrapTransport": "api-breaker-only(underlying, <BreakerCallTimeout; production default 10s>)",
		},
		"hook-tooling": {
			"RateLimiter":   "token-bucket(85,85)",
			"WrapTransport": "nil",
		},
		"lock-policy-server-probe": {
			"Host":                       "symbolic-endpointslice-apiserver",
			"TLSClientConfig.ServerName": "KIMERA_APISERVER_TLS_NAME or kubernetes.default.svc",
			"Timeout":                    "5s",
			"RateLimiter":                "token-bucket(85,85)",
			"WrapTransport":              "nil",
		},
	}
	for identity, fields := range checks {
		for path, want := range fields {
			if got := effective[identity][path]; got != want {
				t.Errorf("%s %s = %q, want %q", identity, path, got, want)
			}
		}
	}
}
