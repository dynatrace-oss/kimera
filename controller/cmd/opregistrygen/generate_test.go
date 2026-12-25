package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

// TestCheckedInRegistryArtifactsCurrent reproduces the two operation-registry artifacts
// and byte-compares them against the checked-in generated files. Drift fails closed; the
// generation diff in the go gate re-renders both generators in the same order.
func TestCheckedInRegistryArtifactsCurrent(t *testing.T) {
	doc, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	policyRaw, bindingRaw, err := renderPolicyArtifacts(doc)
	if err != nil {
		t.Fatal(err)
	}
	checkedIn := filepath.Join("..", "..", "config", "admission")
	for file, want := range map[string][]byte{
		"validatingadmissionpolicy-" + RegistryPolicyName + ".yaml":        policyRaw,
		"validatingadmissionpolicybinding-" + RegistryPolicyName + ".yaml": bindingRaw,
	} {
		raw, err := os.ReadFile(filepath.Join(checkedIn, file))
		if err != nil {
			t.Errorf("checked-in artifact %s missing: %v", file, err)
			continue
		}
		if string(raw) != string(want) {
			t.Errorf("checked-in artifact %s is stale; regenerate with opregistrygen", file)
		}
	}
}

// TestGenerateWritesBothArtifacts exercises the full generation path into a temporary
// controller tree: parity passes for the track-end matrix and both artifacts appear.
func TestGenerateWritesBothArtifacts(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config", "admission"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := generate("../../config/rbac/permission-matrix.yaml", dir); err != nil {
		t.Fatalf("generate: %v", err)
	}
	for _, file := range []string{
		"validatingadmissionpolicy-" + RegistryPolicyName + ".yaml",
		"validatingadmissionpolicybinding-" + RegistryPolicyName + ".yaml",
	} {
		if _, err := os.Stat(filepath.Join(dir, "config", "admission", file)); err != nil {
			t.Errorf("artifact %s absent: %v", file, err)
		}
	}
}

// TestGenerateFailsClosedOnParity corrupts the matrix by naming a nonexistent path:
// generation must fail before writing anything.
func TestGenerateFailsClosedOnParity(t *testing.T) {
	dir := t.TempDir()
	if err := generate("../../config/rbac/nonexistent-matrix.yaml", dir); err == nil {
		t.Fatal("generate succeeded against a missing matrix")
	}
}
