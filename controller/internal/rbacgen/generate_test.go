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
