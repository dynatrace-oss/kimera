package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHarnessBuildCertifiedShape(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly go build"
	for _, rel := range []string{"makefile", filepath.Join("tools", "kind-harness", "lib.sh")} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), prefix) {
			t.Errorf("%s lacks certified harness build prefix %q", rel, prefix)
		}
	}
}
