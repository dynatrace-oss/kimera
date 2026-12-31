package rbacgen

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Unit evidence for the generator itself: the canonical matrix parses and validates, a
// violating matrix is refused before any artifact exists, and generation is
// byte-deterministic. The artifact content invariants live in controller/rbacmatrix scan
// tests; the generation diff in the go gate proves tree consistency.

func repoRoot(t *testing.T) string {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate fixture")
	}
	dir := filepath.Dir(source)
	for {
		if _, err := os.Stat(filepath.Join(dir, "tools", "go-archives.sha256")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("cannot locate repository root")
		}
		dir = parent
	}
}

func matrixPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "controller", "config", "rbac", "permission-matrix.yaml")
}

func TestCanonicalMatrixParsesAndValidates(t *testing.T) {
	matrix, err := ParseMatrix(matrixPath(t))
	if err != nil {
		t.Fatalf("canonical matrix rejected: %v", err)
	}
	if len(matrix.RunnerClasses()) != 4 {
		t.Errorf("runner classes %v, want the four frozen classes", matrix.RunnerClasses())
	}
	api := matrix.APIRunnerClasses()
	if len(api) != 1 || api[0] != "api-observer" {
		t.Errorf("API-access classes %v, want exactly api-observer", api)
	}
}

func writeMatrix(t *testing.T, mutate func(string) string) string {
	t.Helper()
	raw, err := os.ReadFile(matrixPath(t))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "matrix.yaml")
	if err := os.WriteFile(path, []byte(mutate(string(raw))), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWildcardMatrixRefused(t *testing.T) {
	path := writeMatrix(t, func(in string) string {
		return strings.Replace(in, "verbs: [get, list, watch]", "verbs: ['*']", 1)
	})
	if _, err := ParseMatrix(path); err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Errorf("wildcard matrix not refused with a wildcard diagnostic: %v", err)
	}
}

func TestTokenRequestMatrixRefused(t *testing.T) {
	path := writeMatrix(t, func(in string) string {
		return strings.Replace(in, "resources: [pods]", "resources: [serviceaccounts/token]", 1)
	})
	if _, err := ParseMatrix(path); err == nil || !strings.Contains(err.Error(), "TokenRequest") {
		t.Errorf("TokenRequest matrix not refused: %v", err)
	}
}

func TestUnknownFieldRefused(t *testing.T) {
	path := writeMatrix(t, func(in string) string {
		return strings.Replace(in, "operatorNamespace:", "operatorNamespaces:", 1)
	})
	if _, err := ParseMatrix(path); err == nil {
		t.Error("matrix with an unknown field not refused; strict parsing is load-bearing")
	}
}

// TestCheckedInArtifactsCurrent is the static currency proof: a fresh render of the
// canonical matrix must reproduce the checked-in generated tree byte for byte. The
// comparison covers every file the generator owns — the admission artifacts, the
// matrix-owned rbac artifacts, the marker packages and the human document — and excludes
// only the generator inputs (permission-matrix.yaml) and the controller-gen outputs
// (clusterrole-*.yaml) that the shell loop of the go gate regenerates in the same pass.
// Extra files in the checked-in generated directories fail the test just as content drift
// does: a stale artifact is never invisible.
func TestCheckedInArtifactsCurrent(t *testing.T) {
	dir := t.TempDir()
	controller := filepath.Join(dir, "controller")
	for _, sub := range []string{"config/rbac", "config/admission", "internal/rbacmarkers"} {
		if err := os.MkdirAll(filepath.Join(controller, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	docOut := filepath.Join(dir, "permission-matrix.md")
	if err := Generate(matrixPath(t), controller, docOut); err != nil {
		t.Fatalf("generate: %v", err)
	}
	checkedIn := filepath.Join(repoRoot(t), "controller")

	exempt := func(rel string) bool {
		base := filepath.Base(rel)
		// The operation-registry policy and binding are opregistrygen output: the go gate
		// renders rbacgen first and opregistrygen immediately after, so config/admission
		// has one deterministic final state. opregistrygen carries their byte-freshness
		// oracle; they are exempt only from this generator's orphan scan.
		if base == "validatingadmissionpolicy-kimera-operation-registry.validation.kimera.dev.yaml" ||
			base == "validatingadmissionpolicybinding-kimera-operation-registry.validation.kimera.dev.yaml" {
			return true
		}
		return base == "permission-matrix.yaml" || strings.HasPrefix(base, "clusterrole-")
	}
	rendered := map[string]string{}
	for _, base := range []string{"config/rbac", "config/admission", "internal/rbacmarkers"} {
		root := filepath.Join(controller, base)
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(controller, path)
			if err != nil {
				return err
			}
			rendered[rel] = string(raw)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(rendered) == 0 {
		t.Fatal("generation produced no artifacts")
	}
	for rel, want := range rendered {
		raw, err := os.ReadFile(filepath.Join(checkedIn, rel))
		if err != nil {
			t.Errorf("checked-in artifact %s missing: %v", rel, err)
			continue
		}
		if string(raw) != want {
			t.Errorf("checked-in artifact %s is stale; regenerate with the existing generator path", rel)
		}
	}
	for _, base := range []string{"config/rbac", "config/admission", "internal/rbacmarkers"} {
		root := filepath.Join(checkedIn, base)
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(checkedIn, path)
			if err != nil {
				return err
			}
			if exempt(rel) {
				return nil
			}
			if _, ok := rendered[rel]; !ok {
				t.Errorf("checked-in artifact %s is not reproduced by the generator; stale orphan", rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	docRaw, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "architecture", "permission-matrix.md"))
	if err != nil {
		t.Fatalf("read checked-in document: %v", err)
	}
	docWant, err := os.ReadFile(docOut)
	if err != nil {
		t.Fatal(err)
	}
	if string(docRaw) != string(docWant) {
		t.Error("checked-in permission matrix document is stale; regenerate with the existing generator path")
	}
}

func TestGenerationDeterministic(t *testing.T) {
	render := func() map[string]string {
		dir := t.TempDir()
		controller := filepath.Join(dir, "controller")
		for _, sub := range []string{"config/rbac", "config/admission", "internal/rbacmarkers"} {
			if err := os.MkdirAll(filepath.Join(controller, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := Generate(matrixPath(t), controller, filepath.Join(dir, "doc.md")); err != nil {
			t.Fatalf("generate: %v", err)
		}
		out := map[string]string{}
		for _, base := range []string{"config/rbac", "config/admission", "internal/rbacmarkers"} {
			root := filepath.Join(controller, base)
			err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() {
					return nil
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				rel, err := filepath.Rel(controller, path)
				if err != nil {
					return err
				}
				out[rel] = string(raw)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	first := render()
	second := render()
	if len(first) == 0 {
		t.Fatal("generation produced no artifacts")
	}
	if len(first) != len(second) {
		t.Fatalf("artifact count differs across runs: %d vs %d", len(first), len(second))
	}
	for file, content := range first {
		if second[file] != content {
			t.Errorf("artifact %s differs across runs", file)
		}
	}
}

func TestRunnerPolicyCarriesExactDryRunExemption(t *testing.T) {
	matrix, err := ParseMatrix(matrixPath(t))
	if err != nil {
		t.Fatal(err)
	}
	artifacts := renderAdmissionArtifacts(matrix)
	var runner obj
	for _, artifact := range artifacts {
		if artifact.File == "validatingadmissionpolicy-"+PolicyName+".yaml" {
			runner = artifact.Object
		}
	}
	if runner == nil {
		t.Fatal("runner admission policy artifact absent")
	}
	spec, _ := runner["spec"].(obj)
	conditions, _ := spec["matchConditions"].([]obj)
	if len(conditions) != 1 {
		t.Fatalf("runner policy carries %d match conditions, want exactly the one approved exemption", len(conditions))
	}
	condition := conditions[0]
	if condition["name"] != "admission-probe-dry-run-exemption" {
		t.Fatalf("match condition name %v, want admission-probe-dry-run-exemption", condition["name"])
	}
	wantExpression := "!(request.userInfo.username == '" + controllerUsername(matrix) + "'" +
		" && request.operation == 'CREATE'" +
		" && has(request.dryRun) && request.dryRun == true" +
		" && object.kind == 'Pod'" +
		" && has(object.metadata.labels)" +
		" && 'kimera.dev/admission-probe' in object.metadata.labels" +
		" && object.metadata.labels['kimera.dev/admission-probe'] == 'true')"
	if condition["expression"] != wantExpression {
		t.Fatalf("exemption expression:\n%v\nwant:\n%s", condition["expression"], wantExpression)
	}
	// No other generated policy carries the exemption: the CREATE-only clause and the
	// probe marker bind exactly the runner admission measurement surface.
	for _, artifact := range artifacts {
		if artifact.File == "validatingadmissionpolicy-"+PolicyName+".yaml" {
			continue
		}
		spec, _ := artifact.Object["spec"].(obj)
		if others, _ := spec["matchConditions"].([]obj); len(others) != 0 {
			t.Errorf("%s carries unexpected match conditions", artifact.File)
		}
	}
}
