package writeinventory

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func decodeYAMLFile(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out map[string]any
	if err := yaml.UnmarshalStrict(raw, &out); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return out
}

func listValue(t *testing.T, object map[string]any, key string) []any {
	t.Helper()
	value, ok := object[key].([]any)
	if !ok {
		t.Fatalf("%s is %T, want a list", key, object[key])
	}
	return value
}

// TestRequiredArtifactClosure pins the artifacts the write inventory must carry.
func TestRequiredArtifactClosure(t *testing.T) {
	t.Run("client-go write surface artifact and oracle", func(t *testing.T) {
		surface := decodeYAMLFile(t, filepath.Join(controllerDir, "kindharness", "config", "clientgo-write-surface.yaml"))
		if got := surface["schemaVersion"]; got != "kimera-kindharness/clientgo-write-surface/v1" {
			t.Fatalf("surface schemaVersion = %v", got)
		}
		if surface["moduleResolution"] == nil {
			t.Fatal("surface lacks moduleResolution")
		}
		if got := surface["clientGoModuleContentDigest"]; got == nil || len(got.(string)) != 64 {
			t.Fatalf("surface clientGoModuleContentDigest = %v", got)
		}
		entries := listValue(t, surface, "entries")
		typed, mutating, nonmutating := 0, 0, 0
		interfaces := map[string]bool{}
		methods, mutatingMethods := map[string]bool{}, map[string]bool{}
		for _, item := range entries {
			entry, ok := item.(map[string]any)
			if !ok {
				t.Fatalf("surface entry is %T", item)
			}
			for _, key := range []string{"ownerPackage", "ownerInterface", "method", "signature", "declaringFile", "declaringLine", "expansionOrigin", "mutating", "implementationEvidence"} {
				if _, ok := entry[key]; !ok {
					t.Errorf("surface entry lacks %s: %v", key, entry)
				}
			}
			if entry["surfaceClass"] != "typed-resource" {
				continue
			}
			typed++
			iface := entry["ownerPackage"].(string) + "." + entry["ownerInterface"].(string)
			interfaces[iface] = true
			method := entry["method"].(string)
			methods[method] = true
			if entry["mutating"] == true {
				mutating++
				mutatingMethods[method] = true
			} else {
				nonmutating++
			}
		}
		if len(interfaces) != 151 || typed != 1400 || mutating != 979 || nonmutating != 421 {
			t.Errorf("typed oracle interfaces=%d pairs=%d mutating=%d nonmutating=%d", len(interfaces), typed, mutating, nonmutating)
		}
		if len(methods) != 36 || len(mutatingMethods) != 27 {
			t.Errorf("method oracle unique=%d mutating=%d", len(methods), len(mutatingMethods))
		}
	})

	t.Run("controller inventory projections and framework entries", func(t *testing.T) {
		manifest := decodeYAMLFile(t, filepath.Join(controllerDir, ManifestPath))
		for _, key := range []string{"clientGoWriteSurfaceDigest", "supplementalReads", "restConfigInputProjection", "operatorDeploymentCredentialProjection", "frameworkConfigurationProjection", "frameworkEntries", "censusFileSet"} {
			if _, ok := manifest[key]; !ok {
				t.Errorf("controller inventory lacks %s", key)
			}
		}
		rest, _ := manifest["restConfigInputProjection"].(map[string]any)
		if schema, _ := rest["schemaVersion"].(string); schema != "kimera-kindharness/rest-config-input/v2" {
			t.Errorf("rest.Config schemaVersion = %v", rest["schemaVersion"])
		}
		if count, _ := rest["fieldCount"].(float64); count != 38 {
			t.Errorf("rest.Config fieldCount = %v", rest["fieldCount"])
		}
		seam, _ := rest["configSeam"].(map[string]any)
		for _, key := range []string{"constructor", "staticOccurrences", "processOccurrences", "executionMutex", "copySeams", "mutationSeams"} {
			if _, ok := seam[key]; !ok {
				t.Errorf("rest.Config seam lacks %s", key)
			}
		}
		configs := listValue(t, rest, "configs")
		if len(configs) != 1 {
			t.Errorf("pre-merge rest.Config identities = %d, want 1", len(configs))
		}
		for _, item := range configs {
			config, _ := item.(map[string]any)
			if fields := len(listValue(t, config, "fields")); fields != 38 {
				t.Errorf("rest.Config identity %v fields = %d", config["identity"], fields)
			}
		}
		framework := listValue(t, manifest, "frameworkEntries")
		if len(framework) != 43 {
			t.Errorf("framework entries = %d, want 43", len(framework))
		}
		injections := 0
		for _, item := range framework {
			entry, _ := item.(map[string]any)
			class, _ := entry["class"].(string)
			for _, key := range []string{"frameworkModule", "frameworkVersion", "activationCondition", "wireOptions", "sourceEvidence", "measurementActivationRule"} {
				if entry[key] == nil {
					t.Errorf("%s lacks %s", class, key)
				}
			}
			if strings.HasPrefix(class, "cr.manager.injection.") {
				injections++
			}
			wantState := "inactive"
			if class == "cr.manager.leader-election.lease-lock" {
				wantState = "active"
			}
			if entry["state"] != wantState {
				t.Errorf("%s state = %v, want %s", class, entry["state"], wantState)
			}
			if proof, ok := entry["zeroCandidateProof"].(map[string]any); ok {
				for _, key := range []string{"proofState", "importCount", "constructorCount", "useCount", "candidateCount", "scannedFileCount", "censusFileSetDigest"} {
					if _, ok := proof[key]; !ok {
						t.Errorf("%s zero proof lacks %s", class, key)
					}
				}
			}
		}
		if injections != 22 {
			t.Errorf("manager injection entries = %d, want 22", injections)
		}
	})

	t.Run("per-entry write metadata", func(t *testing.T) {
		manifest := decodeYAMLFile(t, filepath.Join(controllerDir, ManifestPath))
		for _, item := range listValue(t, manifest, "entries") {
			entry, _ := item.(map[string]any)
			name, _ := entry["shapeID"].(string)
			if name == "" {
				name, _ = entry["resource"].(string)
			}
			for _, key := range []string{"class", "origin", "executionIdentity", "coverageClass", "coverageReason", "reachability", "persistenceFamily", "deletePreconditions", "propagationPolicy"} {
				if _, ok := entry[key]; !ok {
					t.Errorf("%s lacks %s", name, key)
				}
			}
		}
	})
}

func writeTempYAML(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestCanonicalInputModel rejects YAML forms outside the single-document canonical model.
func TestCanonicalInputModel(t *testing.T) {
	base, err := os.ReadFile(filepath.Join(controllerDir, ManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"multi-document": string(base) + "\n---\n{}\n",
		"alias":          "schemaVersion: &s kimera-kindharness/controller-write-inventory/v3\nagain: *s\n",
		"merge key":      "base: &b\n  x: 1\nmerged:\n  <<: *b\n  y: 2\n",
		"duplicate key":  "schemaVersion: one\nschemaVersion: two\n",
		"trailing data":  string(base) + "\nnot yaml: [\n",
		"unknown field":  strings.Replace(string(base), "schemaVersion:", "unexpectedCanonicalKey: true\nschemaVersion:", 1),
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Load(writeTempYAML(t, text)); err == nil {
				t.Fatalf("%s accepted", name)
			}
		})
	}
}

func mutateManifestYAML(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(controllerDir, ManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := yaml.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	mutate(object)
	encoded, err := yaml.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	return writeTempYAML(t, string(encoded))
}

func TestCanonicalManifestValidation(t *testing.T) {
	t.Run("zero proof file count mismatch", func(t *testing.T) {
		path := mutateManifestYAML(t, func(object map[string]any) {
			entries := object["frameworkEntries"].([]any)
			for _, item := range entries {
				entry := item.(map[string]any)
				if proof, ok := entry["zeroCandidateProof"].(map[string]any); ok {
					proof["scannedFileCount"] = 0
					return
				}
			}
			t.Fatal("no zero proof in fixture")
		})
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "scanned file count") {
			t.Fatalf("zero-proof mutation error = %v", err)
		}
	})
	t.Run("census digest mismatch", func(t *testing.T) {
		path := mutateManifestYAML(t, func(object map[string]any) {
			object["censusFileSet"].(map[string]any)["sha256"] = strings.Repeat("0", 64)
		})
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "census file set digest") {
			t.Fatalf("census mutation error = %v", err)
		}
	})
	t.Run("credential key", func(t *testing.T) {
		path := mutateManifestYAML(t, func(object map[string]any) {
			object["operatorDeploymentCredentialProjection"].(map[string]any)["unexpected"] = true
		})
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "credential projection keys") {
			t.Fatalf("credential mutation error = %v", err)
		}
	})
	t.Run("rest field missing", func(t *testing.T) {
		path := mutateManifestYAML(t, func(object map[string]any) {
			rest := object["restConfigInputProjection"].(map[string]any)
			config := rest["configs"].([]any)[0].(map[string]any)
			fields := config["fields"].([]any)
			config["fields"] = fields[:len(fields)-1]
		})
		if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "rest.Config projection") {
			t.Fatalf("rest projection mutation error = %v", err)
		}
	})
}

func TestDigestCanonicalization(t *testing.T) {
	manifest, digest, err := Load(filepath.Join(controllerDir, ManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	mutated := manifest
	for index := range mutated.Entries {
		mutated.Entries[index].Sources = []string{"diagnostic-only"}
		mutated.Entries[index].Instances = slices.Clone(mutated.Entries[index].Instances)
		slices.Reverse(mutated.Entries[index].Instances)
	}
	got, err := Digest(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if got != digest {
		t.Fatalf("digest changed under diagnostic/instance-order mutation: %s != %s", got, digest)
	}
}
