package settle

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeOracleFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func oracleTestRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeOracleFile(t, root, "controller/cmd/harnessctl/main.go", "package main\n")
	writeOracleFile(t, root, "controller/cmd/harnessctl/cgo.go", "package main\n/*\n*/\nimport \"C\"\n")
	writeOracleFile(t, root, "controller/kindharness/config/cluster.yaml", "cluster: test\n")
	writeOracleFile(t, root, "controller/kindharness/config/evidence/generated.json", "{}\n")
	writeOracleFile(t, root, "controller/kindharness/config/pins.yaml", "pins: excluded\n")
	writeOracleFile(t, root, "tools/kind-harness/lib.sh", "#!/bin/sh\n")
	for _, rel := range []string{
		".github/workflows/kind-harness.yml",
		"makefile",
		"tools/go-checks.sh",
		"tools/go-archives.sha256",
		"tools/kind-archives.sha256",
		"controller/go.mod",
	} {
		writeOracleFile(t, root, rel, rel+"\n")
	}
	writeOracleFile(t, root, "controller/go.sum", "example.com/dep v1.0.0 h1:content=\nexample.com/dep v1.0.0/go.mod h1:gomod=\n")
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func oracleListOutput(root, modulePath, moduleVersion string, replace string) ([]byte, []byte) {
	module := fmt.Sprintf(`{"Path":%q,"Main":true}`, modulePath)
	if moduleVersion != "" {
		module = fmt.Sprintf(`{"Path":%q,"Version":%q}`, modulePath, moduleVersion)
	}
	if replace != "" {
		module = fmt.Sprintf(`{"Path":%q,"Version":%q,"Replace":{"Path":%q}}`, modulePath, moduleVersion, replace)
	}
	packages := fmt.Sprintf(`{"ImportPath":"github.com/dynatrace-oss/kimera/controller/cmd/harnessctl","Dir":%q,"Module":{"Path":"github.com/dynatrace-oss/kimera/controller","Main":true},"GoFiles":["main.go"]}`+"\n"+
		`{"ImportPath":"example.com/dep","Dir":"/tmp/mod","Module":{"Path":%q,"Version":%q},"GoFiles":["dep.go"]}`+"\n", filepath.Join(root, "controller", "cmd", "harnessctl"), modulePath, moduleVersion)
	modules := `{"Path":"github.com/dynatrace-oss/kimera/controller","Main":true}` + "\n" + module + "\n"
	return []byte(packages), []byte(modules)
}

func oracleRunner(t *testing.T, packages, modules []byte, calls *[]string) oracleGoRunner {
	t.Helper()
	return func(_ context.Context, dir string, args ...string) ([]byte, error) {
		*calls = append(*calls, dir+" "+strings.Join(args, " "))
		if slices.Contains(args, "-deps") {
			return packages, nil
		}
		return modules, nil
	}
}

func TestOracleGoEnv(t *testing.T) {
	got := oracleGoEnv([]string{"PATH=/bin", "HOME=/home/test", "GOPATH=/poison", "GOCACHE=/poison", "GO111MODULE=off", "CGO_ENABLED=1"})
	want := []string{
		"PATH=/bin", "HOME=/home/test",
		"GO111MODULE=on", "GOENV=off", "GOTOOLCHAIN=local", "GOWORK=off", "CGO_ENABLED=0",
		"GOFLAGS=-mod=readonly", "GOPROXY=off", "GOOS=linux", "GOARCH=amd64",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("environment = %v, want %v", got, want)
	}
}

func TestScanSettleOracle(t *testing.T) {
	root := oracleTestRepo(t)
	packages, modules := oracleListOutput(root, "example.com/dep", "v1.0.0", "")
	var calls []string
	manifest, err := scanSettleOracle(root, oracleRunner(t, packages, modules, &calls))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SchemaVersion != OracleSchemaVersion {
		t.Fatalf("schema = %q", manifest.SchemaVersion)
	}
	recomputed, err := FileSetDigest(manifest.Files)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Digest != recomputed {
		t.Fatalf("digest = %s, recomputed %s", manifest.Digest, recomputed)
	}
	paths := []string{}
	for _, entry := range manifest.Files {
		paths = append(paths, entry.Path)
	}
	for _, excluded := range []string{"controller/kindharness/config/evidence/generated.json", "controller/kindharness/config/pins.yaml"} {
		if slices.Contains(paths, excluded) {
			t.Errorf("excluded oracle input present: %s", excluded)
		}
	}
	for _, want := range []string{
		".github/workflows/kind-harness.yml", "controller/cmd/harnessctl/main.go", "controller/go.mod", "controller/go.sum",
		"controller/kindharness/config/cluster.yaml", "makefile", "tools/go-archives.sha256", "tools/go-checks.sh",
		"tools/kind-archives.sha256", "tools/kind-harness/lib.sh",
	} {
		if !slices.Contains(paths, want) {
			t.Errorf("oracle input missing %s in %v", want, paths)
		}
	}
	if len(paths) != 10 {
		t.Fatalf("oracle input count = %d: %v", len(paths), paths)
	}
	wantPackageCommand := filepath.Join(root, "controller") + " list -mod=readonly -deps -json=ImportPath,Dir,Module,GoFiles,CgoFiles,CFiles,CXXFiles,MFiles,HFiles,FFiles,SFiles,SwigFiles,SwigCXXFiles,SysoFiles,EmbedFiles ./cmd/harnessctl"
	if len(calls) != 2 || calls[0] != wantPackageCommand {
		t.Fatalf("go list calls = %v", calls)
	}
	if calls[1] != filepath.Join(root, "controller")+" list -mod=readonly -m -json all" {
		t.Fatalf("module list call = %q", calls[1])
	}
}

func TestScanSettleOracleExcludesPinsFromEmbedFiles(t *testing.T) {
	scan := func(t *testing.T, pinsContent string) OracleManifest {
		t.Helper()
		root := oracleTestRepo(t)
		writeOracleFile(t, root, "controller/kindharness/config/config.go", "package config\n")
		writeOracleFile(t, root, "controller/kindharness/config/pins.yaml", pinsContent)
		packages, modules := oracleListOutput(root, "example.com/dep", "v1.0.0", "")
		configPackage := fmt.Sprintf(`{"ImportPath":"github.com/dynatrace-oss/kimera/controller/kindharness/config","Dir":%q,"Module":{"Path":%q,"Main":true},"GoFiles":["config.go"],"EmbedFiles":["pins.yaml"]}`+"\n",
			filepath.Join(root, "controller", "kindharness", "config"), settleControllerModule)
		packages = append(packages, configPackage...)
		var calls []string
		manifest, err := scanSettleOracle(root, oracleRunner(t, packages, modules, &calls))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range manifest.Files {
			if entry.Path == "controller/kindharness/config/pins.yaml" {
				t.Fatal("pins.yaml reported by EmbedFiles entered the oracle")
			}
		}
		return manifest
	}
	before := scan(t, "pins: excluded\n")
	after := scan(t, "pins: changed\n")
	if before.Digest != after.Digest {
		t.Fatalf("digest changed with pins.yaml bytes: %s != %s", before.Digest, after.Digest)
	}
}

func TestScanSettleOracleRejectsMalformedInputs(t *testing.T) {
	t.Run("missing sums", func(t *testing.T) {
		root := oracleTestRepo(t)
		writeOracleFile(t, root, "controller/go.sum", "")
		packages, modules := oracleListOutput(root, "example.com/dep", "v1.0.0", "")
		var calls []string
		if _, err := scanSettleOracle(root, oracleRunner(t, packages, modules, &calls)); err == nil {
			t.Fatal("missing go.sum entries accepted")
		}
	})
	t.Run("malformed sum line", func(t *testing.T) {
		root := oracleTestRepo(t)
		writeOracleFile(t, root, "controller/go.sum", "example.com/dep v1.0.0\n")
		packages, modules := oracleListOutput(root, "example.com/dep", "v1.0.0", "")
		var calls []string
		if _, err := scanSettleOracle(root, oracleRunner(t, packages, modules, &calls)); err == nil {
			t.Fatal("malformed go.sum line accepted")
		}
	})
	t.Run("unapproved filesystem replacement", func(t *testing.T) {
		root := oracleTestRepo(t)
		packages, modules := oracleListOutput(root, "example.com/dep", "v1.0.0", "../dep")
		var calls []string
		if _, err := scanSettleOracle(root, oracleRunner(t, packages, modules, &calls)); err == nil {
			t.Fatal("filesystem replacement accepted")
		}
	})
	t.Run("digest-bound filesystem replacement", func(t *testing.T) {
		root := oracleTestRepo(t)
		packages, modules := oracleListOutput(root, "k8s.io/client-go", "v0.35.0", "../client-go")
		var calls []string
		if _, err := scanSettleOracle(root, oracleRunner(t, packages, modules, &calls)); err != nil {
			t.Fatalf("digest-bound filesystem replacement rejected: %v", err)
		}
	})
	t.Run("unreported go input", func(t *testing.T) {
		root := oracleTestRepo(t)
		writeOracleFile(t, root, "controller/cmd/harnessctl/extra.go", "package main\n")
		packages, modules := oracleListOutput(root, "example.com/dep", "v1.0.0", "")
		var calls []string
		if _, err := scanSettleOracle(root, oracleRunner(t, packages, modules, &calls)); err == nil {
			t.Fatal("unreported Go input accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		root := oracleTestRepo(t)
		if err := os.Symlink(filepath.Join(root, "makefile"), filepath.Join(root, "tools", "kind-harness", "link")); err != nil {
			t.Fatal(err)
		}
		packages, modules := oracleListOutput(root, "example.com/dep", "v1.0.0", "")
		var calls []string
		if _, err := scanSettleOracle(root, oracleRunner(t, packages, modules, &calls)); err == nil {
			t.Fatal("symlink oracle input accepted")
		}
	})
	t.Run("outside input", func(t *testing.T) {
		root := oracleTestRepo(t)
		writeOracleFile(t, root, "outside", "outside\n")
		packages, modules := oracleListOutput(root, "example.com/dep", "v1.0.0", "")
		packages = []byte(strings.Replace(string(packages), `"GoFiles":["main.go"]}`, `"GoFiles":["main.go"],"CFiles":["../../../../outside"]}`, 1))
		var calls []string
		if _, err := scanSettleOracle(root, oracleRunner(t, packages, modules, &calls)); err == nil {
			t.Fatal("outside oracle input accepted")
		}
	})
}
