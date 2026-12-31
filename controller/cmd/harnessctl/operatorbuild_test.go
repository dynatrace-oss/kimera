package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBuildOperatorCommandContract(t *testing.T) {
	if commands["build-operator"] == nil {
		t.Error("build-operator command is not registered")
	}

	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "controller", "kindharness", "image", "Dockerfile.operator"))
	if err != nil {
		t.Fatal(err)
	}
	wantDockerfile := []string{"FROM scratch", "COPY /kimera-operator /kimera-operator", "USER 65532", "ENTRYPOINT [\"/kimera-operator\"]"}
	if got := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n"); !slices.Equal(got, wantDockerfile) {
		t.Errorf("operator Dockerfile instructions = %v", got)
	}

	t.Setenv("GOOS", "darwin")
	t.Setenv("GOFLAGS", "-tags=uncertified")
	t.Setenv("GO111MODULE", "off")
	env := buildEnv("amd64")
	wantSuffix := []string{
		"GO111MODULE=on", "GOENV=off", "GOTOOLCHAIN=go1.27.5", "GOWORK=off", "CGO_ENABLED=0",
		"GOFLAGS=", "GOPROXY=off", "GOOS=linux", "GOARCH=amd64",
	}
	if len(env) < len(wantSuffix) || !slices.Equal(env[len(env)-len(wantSuffix):], wantSuffix) {
		t.Errorf("certified build environment suffix = %v", env)
	}
	seen := map[string]int{}
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "GO") {
			seen[key]++
		}
	}
	for key, count := range seen {
		if count != 1 {
			t.Errorf("%s occurs %d times", key, count)
		}
		switch key {
		case "GO111MODULE", "GOENV", "GOTOOLCHAIN", "GOWORK", "CGO_ENABLED", "GOFLAGS", "GOPROXY", "GOOS", "GOARCH", "GOCACHE", "GOMODCACHE", "GOPATH":
		default:
			t.Errorf("uncertified GO variable %s survived", key)
		}
	}
}
