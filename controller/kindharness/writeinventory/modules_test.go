package writeinventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
)

func TestCatalogedMetricsFilterInModuleGraph(t *testing.T) {
	if runtime.FuncForPC(reflect.ValueOf(filters.WithAuthenticationAndAuthorization).Pointer()) == nil {
		t.Fatal("cataloged metrics authentication filter missing")
	}
}

func TestEffectiveModuleResolutionControl(t *testing.T) {
	replacement := t.TempDir()
	nominal := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(replacement, "a.go"), "package a")
	write(filepath.Join(nominal, "a.go"), "package nominal")
	listing := func(dir string) []byte {
		var out []byte
		for _, path := range []string{clientGoModule, controllerRuntimeModule, apiServerModule} {
			raw, err := json.Marshal(map[string]any{"Path": path, "Version": "v1.0.0", "Dir": nominal, "Replace": map[string]any{"Path": "../local", "Dir": dir}})
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, raw...)
		}
		return out
	}
	noDownload := func(string, string) (string, error) { t.Fatal("unexpected download"); return "", nil }
	before, err := resolveModules(listing(replacement), noDownload)
	if err != nil {
		t.Fatal(err)
	}
	record := before[controllerRuntimeModule].Resolution.Module
	if record.Replace == nil || !record.Replace.Local || record.Replace.Path != "" {
		t.Fatalf("replacement record = %+v", record.Replace)
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	var identity map[string]any
	if err := json.Unmarshal(encoded, &identity); err != nil {
		t.Fatal(err)
	}
	replacementObject, ok := identity["replace"].(map[string]any)
	if !ok {
		t.Fatalf("replace object = %v", identity["replace"])
	}
	if _, nested := replacementObject["replace"]; nested {
		t.Fatalf("replacement identity has nested replace key: %v", replacementObject)
	}
	write(filepath.Join(replacement, "a.go"), "package a // changed")
	after, err := resolveModules(listing(replacement), noDownload)
	if err != nil {
		t.Fatal(err)
	}
	if before[apiServerModule].Resolution.digest() == after[apiServerModule].Resolution.digest() {
		t.Fatal("replacement content change did not change the digest")
	}

	_, err = resolveModules(listing(""), noDownload)
	requireError(t, err, "empty Dir")
	_, err = resolveModules(nil, noDownload)
	requireError(t, err, "exactly one")

	write(filepath.Join(replacement, ".git", "config"), "x")
	_, err = resolveModules(listing(replacement), noDownload)
	requireError(t, err, ".git")
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(nominal, "a.go"), filepath.Join(linked, "a.go")); err != nil {
		t.Fatal(err)
	}
	_, err = resolveModules(listing(linked), noDownload)
	requireError(t, err, "non-regular")

	env := goEnv([]string{"PATH=/bin", "GOFLAGS=-overlay=x", "GOAMD64=v3", "GOENV=/tmp/env", "GOEXPERIMENT=x", "GOCACHE=/c", "GOMODCACHE=/m", "GOPATH=/p", "CGO_ENABLED=1"})
	slices.Sort(env)
	want := []string{"CGO_ENABLED=0", "GO111MODULE=on", "GOARCH=amd64", "GOCACHE=/c", "GOENV=off", "GOFLAGS=", "GOMODCACHE=/m", "GOOS=linux", "GOPATH=/p", "GOPROXY=off", "GOTOOLCHAIN=go1.27.5", "GOWORK=off", "PATH=/bin"}
	if !slices.Equal(env, want) {
		t.Fatalf("env = %v", env)
	}
}

// TestLiveGoEnvironmentNegativeControls proves the environment scrub against real go execution.
func TestLiveGoEnvironmentNegativeControls(t *testing.T) {
	root := t.TempDir()
	write := func(path, text string) {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/main\n\ngo 1.27.0\n\nrequire example.com/poison v1.0.0\n\nreplace example.com/poison => ./realdep\n")
	write("main.go", "package main\n\nimport _ \"example.com/poison\"\n\nfunc main() {}\n")
	write("realdep/go.mod", "module example.com/poison\n\ngo 1.27.0\n")
	write("realdep/poison.go", "package poison\n\nconst Source = \"real\"\n")
	write("vendor/example.com/poison/poison.go", "package poison\n\nconst Source = \"vendor\"\n")
	write("vendor/modules.txt", "# example.com/poison v1.0.0\n## explicit; go 1.27.0\nexample.com/poison\n")
	write("go.work", "go 1.27.0\n\nuse ./elsewhere\n")
	write("elsewhere/go.mod", "module example.com/elsewhere\n\ngo 1.27.0\n")
	t.Setenv("GOWORK", filepath.Join(root, "go.work"))
	t.Setenv("GOFLAGS", "-overlay="+filepath.Join(root, "missing-overlay.json"))
	t.Setenv("GOAMD64", "v99")
	t.Setenv("GOPROXY", "https://invalid.invalid")
	out, err := goCommand(t.Context(), root, "list", "-mod=readonly", "-f", "{{.Dir}}", "example.com/poison")
	if err != nil {
		t.Fatalf("live go list: %v\n%s", err, out)
	}
	real, err := filepath.EvalSymlinks(filepath.Join(root, "realdep"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != real {
		t.Fatalf("go list selected %q, want replacement %q not vendor/workspace/overlay", strings.TrimSpace(string(out)), real)
	}
}
