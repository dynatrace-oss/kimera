//go:build envtest

package rbacmatrix

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

const registryPolicyVAP = "kimera-operation-registry.validation.kimera.dev"

// TestOperationRegistryAdmission carries the generated-registry admission rows at both
// pinned minors: an unknown v2 operation ID is rejected, an unknown v1 trustedOperation
// is rejected end-to-end, and recipe-visible registry IDs are admitted.
func TestOperationRegistryAdmission(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			runOperationRegistryEvidence(t, version)
		})
	}
}

func recipeV1For(name, operation string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ValidationRecipe",
		"metadata": obj{"name": name},
		"spec": obj{
			"version":              "validation-recipe/v1",
			"preconditions":        []string{"namespace_exists"},
			"targetSelector":       obj{"namespaces": []string{managedNamespace}},
			"risk":                 "read_only",
			"trustedOperation":     operation,
			"expectedSignals":      []string{"namespace_assessed"},
			"evidenceRequirements": []string{"observation_reference"},
			"cleanup":              "none",
			"requiredCapabilities": []string{},
		},
	}
}

func recipeV2For(name, operation string) obj {
	recipe := recipeV1For(name, operation)
	spec, _ := recipe["spec"].(obj)
	delete(spec, "trustedOperation")
	spec["version"] = "validation-recipe/v2"
	spec["operations"] = []obj{{"type": operation, "parameters": []obj{}}}
	spec["requiredCapabilities"] = []string{}
	spec["budgets"] = obj{"operations": 1, "mutations": 1, "wallClockSeconds": 300, "concurrency": 1}
	spec["evidenceRequirements"] = []string{"observation_reference", "bundle_reference"}
	return recipe
}

func runOperationRegistryEvidence(t *testing.T, version string) {
	t.Helper()
	_, admin := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
	dir := filepath.Join(testenv.RepoRoot(t), "tmp", "rbacmatrix-runs")
	testenv.Check(t, os.MkdirAll(dir, 0o755))
	out, err := os.CreateTemp(dir, fmt.Sprintf("operation-registry-v%s-*.jsonl", version))
	testenv.Check(t, err)
	write := func(row obj) {
		if err := json.NewEncoder(out).Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { testenv.Check(t, out.Close()) })
	t.Log("raw:", out.Name())

	installArtifacts(t, admin, write)

	recipesPath := "/apis/validation.kimera.dev/v1alpha1/validationrecipes"
	// Convergence: the binding is live exactly when an unknown-ID v2 recipe is denied by
	// the registry policy. The v2 shape passes CRD validation with any lower-snake type
	// token, so the policy denial is the only possible rejection source; the admin
	// identity carries every RBAC grant, so no RBAC noise can imitate it.
	err = wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
		r := admin("POST", recipesPath, jsonStrict, recipeV2For("activation-probe", "zz_unknown_activation"))
		write(obj{"control": "activation", "code": r.Code, "message": r.Body["message"]})
		return strings.Contains(fmt.Sprint(r.Body["message"]), registryPolicyVAP), nil
	})
	testenv.Check(t, err)

	row := func(name string, recipe obj, wantAdmitted bool, wantPolicyDenial bool) {
		t.Helper()
		r := admin("POST", recipesPath, jsonStrict, recipe)
		denied := strings.Contains(fmt.Sprint(r.Body["message"]), registryPolicyVAP)
		write(obj{"row": name, "code": r.Code, "message": r.Body["message"]})
		if wantAdmitted && r.Code != 201 {
			t.Errorf("%s: HTTP %d message %v — a recipe-visible registry ID must be admitted", name, r.Code, r.Body["message"])
		}
		if !wantAdmitted && r.Code == 201 {
			t.Errorf("%s: HTTP 201 — an unknown operation ID must be rejected end-to-end", name)
		}
		if wantPolicyDenial && !denied {
			t.Errorf("%s: HTTP %d message %v — the registry policy must be the rejection source", name, r.Code, r.Body["message"])
		}
	}

	// Unknown v2 operation IDs are rejected by the generated registry policy itself: the
	// v2 schema admits any lower-snake type token, so the policy is the only control.
	row("v2-unknown-operation-rejected", recipeV2For("opreg-v2-unknown", "zz_unknown_v2_operation"), false, true)
	// Unknown v1 trusted operations are rejected end-to-end. The CRD schema pins v1 to
	// exactly assess_namespace, so the schema may be the first rejection source; the
	// generated policy carries the same closed list as defense in depth.
	row("v1-unknown-trusted-operation-rejected", recipeV1For("opreg-v1-unknown", "zz_unknown_v1_operation"), false, false)
	// Recipe-visible registry IDs are admitted. v1 admits exactly assess_namespace by
	// schema; v2 admits every registry ID.
	row("v1-known-assess_namespace", recipeV1For("opreg-v1-assess-namespace", "assess_namespace"), true, false)
	for _, id := range []string{"admission_dry_run", "assess_namespace", "permission_probe"} {
		row("v2-known-"+id, recipeV2For("opreg-v2-"+strings.ReplaceAll(id, "_", "-"), id), true, false)
	}
}
