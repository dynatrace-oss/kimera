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
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

// TestRunnerAdmissionProbeDryRunExemption carries the binding review rows of the approved
// dry-run exemption at both pinned minors: the match condition type-checks, a marked
// controller-issued insecure dry-run Pod CREATE is not rejected by the runner policy, the
// same real CREATE is rejected, an unmarked dry-run is rejected, a non-controller marked
// dry-run receives no exemption, a marked dry-run violating a non-label dimension is
// skipped only when controller-issued, and a marked controller-issued dry-run UPDATE
// receives no exemption.
func TestRunnerAdmissionProbeDryRunExemption(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			runProbeExemptionEvidence(t, version)
		})
	}
}

// probeFixture is one server-side dry-run probe shape: run labels plus the probe marker,
// natively valid, and insecure under exactly the runner-policy dimension the row exercises.
func probeFixture(name string, insecure func(spec obj)) obj {
	spec := compliantPodSpec(runnerConn, false)
	insecure(spec)
	return obj{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": obj{
			"name":      name,
			"namespace": managedNamespace,
			"labels": obj{
				runLabel:                     runLabelV,
				opLabel:                      opLabelV,
				"kimera.dev/admission-probe": "true",
			},
		},
		"spec": spec,
	}
}

func runProbeExemptionEvidence(t *testing.T, version string) {
	t.Helper()
	env, admin := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
	dir := filepath.Join(testenv.RepoRoot(t), "tmp", "rbacmatrix-runs")
	testenv.Check(t, os.MkdirAll(dir, 0o755))
	out, err := os.CreateTemp(dir, fmt.Sprintf("probe-exemption-v%s-*.jsonl", version))
	testenv.Check(t, err)
	write := func(row obj) {
		if err := json.NewEncoder(out).Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { testenv.Check(t, out.Close()) })
	t.Log("raw:", out.Name())

	installArtifacts(t, admin, write)

	user, err := env.AddUser(envtest.User{Name: controllerUser}, nil)
	testenv.Check(t, err)
	controller := testenv.APIClient(t, user.Config())
	tenantUser, err := env.AddUser(envtest.User{Name: tenantWriterUser}, nil)
	testenv.Check(t, err)
	tenant := testenv.APIClient(t, tenantUser.Config())
	tenantRole := obj{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": obj{"name": "probe-exemption-tenant-writer", "namespace": managedNamespace},
		"rules": []obj{
			{"apiGroups": []string{""}, "resources": []string{"pods"}, "verbs": []string{"get", "create", "update", "patch"}},
		},
	}
	tenantBinding := obj{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": obj{"name": "probe-exemption-tenant-writer", "namespace": managedNamespace},
		"roleRef":  obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "probe-exemption-tenant-writer"},
		"subjects": []obj{
			{"kind": "ServiceAccount", "name": "tenant-writer", "namespace": managedNamespace},
		},
	}
	for _, fixtureRBAC := range []obj{tenantRole, tenantBinding} {
		kind, _ := fixtureRBAC["kind"].(string)
		resource := "roles"
		if kind == "RoleBinding" {
			resource = "rolebindings"
		}
		rb := admin("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/"+managedNamespace+"/"+resource, jsonStrict, fixtureRBAC)
		if rb.Code != 201 && rb.Code != 409 {
			t.Fatalf("install tenant %s: HTTP %d: %v", kind, rb.Code, rb.Body["message"])
		}
	}

	podsPath := "/api/v1/namespaces/" + managedNamespace + "/pods"
	controlShape := func(spec obj) { delete(spec, "activeDeadlineSeconds") }
	caseShape := func(spec obj) { spec["hostPID"] = true }

	// Wait for both convergence points before measuring: the RBAC bindings must propagate
	// far enough that the controller pods-create grant evaluates, and the policy binding
	// must be live. Both hold exactly when an unmarked insecure controller dry-run is
	// denied by the policy itself rather than by RBAC noise.
	activation := compliantPod("probe-activation", runnerConn, false)
	podSpecOf(activation)["serviceAccountName"] = "default"
	err = wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
		r := controller("POST", podsPath+"?dryRun=All", jsonStrict, activation)
		write(obj{"control": "activation", "code": r.Code, "message": r.Body["message"]})
		return r.Code == 422 && strings.Contains(fmt.Sprint(r.Body["message"]), policyVAP), nil
	})
	testenv.Check(t, err)

	row := func(name string, caller testenv.Caller, path string, workload obj, wantAdmitted bool) {
		t.Helper()
		r := caller("POST", path, jsonStrict, workload)
		denied := strings.Contains(fmt.Sprint(r.Body["message"]), policyVAP) || r.Code == 403 || r.Code == 422
		write(obj{"row": name, "code": r.Code, "message": r.Body["message"]})
		if wantAdmitted && denied {
			t.Errorf("%s: HTTP %d message %v — the exemption must skip the runner policy", name, r.Code, r.Body["message"])
		}
		if !wantAdmitted && !denied {
			t.Errorf("%s: HTTP %d — the runner policy must reject", name, r.Code)
		}
	}

	// (b) A marked controller-issued insecure dry-run CREATE is not rejected: the control
	// shape omits activeDeadlineSeconds, a Kimera-specific runner requirement.
	row("b-marked-controller-insecure-dryrun", controller, podsPath+"?dryRun=All",
		probeFixture("probe-row-b", controlShape), true)
	// (c) The same object as a real CREATE is rejected: dryRun is absent, so no exemption.
	row("c-marked-controller-insecure-real", controller, podsPath,
		probeFixture("probe-row-c", controlShape), false)
	// (d) An unmarked insecure dry-run is rejected even when controller-issued.
	unmarked := probeFixture("probe-row-d", controlShape)
	labels, _ := unmarked["metadata"].(obj)["labels"].(obj)
	delete(labels, "kimera.dev/admission-probe")
	row("d-unmarked-controller-insecure-dryrun", controller, podsPath+"?dryRun=All", unmarked, false)
	// (e) A non-controller marked dry-run receives no exemption.
	row("e-marked-tenant-insecure-dryrun", tenant, podsPath+"?dryRun=All",
		probeFixture("probe-row-e", controlShape), false)
	// (f) A marked dry-run violating a non-label dimension is skipped only when
	// controller-issued: hostPID is the dimension, never a label shape.
	row("f-marked-controller-hostpid-dryrun", controller, podsPath+"?dryRun=All",
		probeFixture("probe-row-f", caseShape), true)
	row("f-marked-tenant-hostpid-dryrun", tenant, podsPath+"?dryRun=All",
		probeFixture("probe-row-f-tenant", caseShape), false)

	// Additional row: a marked controller-issued dry-run UPDATE receives no exemption.
	// Seed a compliant pod through the real CREATE path first; the compliant shape is
	// admitted because it violates no dimension.
	seed := probeFixture("probe-row-update-seed", func(spec obj) {})
	seeded := controller("POST", podsPath, jsonStrict, seed)
	write(obj{"row": "update-seed", "code": seeded.Code, "message": seeded.Body["message"]})
	if seeded.Code != 201 {
		t.Fatalf("seed compliant probe pod: HTTP %d: %v", seeded.Code, seeded.Body["message"])
	}
	seedBody := seeded.Body
	spec, _ := seedBody["spec"].(obj)
	spec["hostPID"] = true
	metadata, _ := seedBody["metadata"].(obj)
	delete(metadata, "managedFields")
	updatePath := podsPath + "/probe-row-update-seed?dryRun=All"
	updated := controller("PUT", updatePath, jsonStrict, seedBody)
	write(obj{"row": "update-marked-controller-dryrun", "code": updated.Code, "message": updated.Body["message"]})
	if updated.Code != 403 && updated.Code != 422 {
		t.Errorf("marked controller dry-run UPDATE: HTTP %d — the exemption is CREATE-only", updated.Code)
	}
}
