//go:build envtest

package apimatrix

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

func TestLifecycleAPIValidationMatrix(t *testing.T) {
	for _, version := range matrixVersions {
		t.Run("v"+version, func(t *testing.T) {
			runMatrix(t, version)
		})
	}
}

type recorder struct {
	t   *testing.T
	out *os.File
}

func (r recorder) write(row obj) {
	r.t.Helper()
	if err := json.NewEncoder(r.out).Encode(row); err != nil {
		r.t.Fatal(err)
	}
}

// statusAttributionStripped records the measured minor difference in status-subresource
// attribution: the floor minor reports causes relative to the status root. Subtests run
// sequentially, so a package variable is race-free here.
var statusAttributionStripped bool

func runMatrix(t *testing.T, version string) {
	t.Helper()
	statusAttributionStripped = strings.HasPrefix(version, "1.30")
	env, admin := startAPI(t, version)
	root := repoRoot(t)
	dir := filepath.Join(root, "tmp", "matrix-runs")
	check(t, os.MkdirAll(dir, 0o755))
	out, err := os.CreateTemp(dir, fmt.Sprintf("matrix-v%s-*.jsonl", version))
	check(t, err)
	rec := recorder{t: t, out: out}
	write := rec.write
	t.Cleanup(func() { check(t, out.Close()) })
	t.Log("raw:", out.Name())

	build := admin("GET", "/version", jsonType, nil)
	write(obj{"control": "server", "version": version, "response": build, "go": runtime.Version()})
	if build.Code != 200 || build.Body["gitVersion"] != "v"+version {
		t.Fatalf("unexpected server version: %v", build.Body["gitVersion"])
	}

	setup := func(path string, body obj) {
		r := admin("POST", path+strictQuery, jsonType, body)
		write(obj{"control": "install", "path": path, "request": body, "response": r})
		if r.Code != 201 {
			t.Fatalf("fixture %s: HTTP %d: %v", path, r.Code, r.Body["message"])
		}
	}

	setup("/api/v1/namespaces", obj{"apiVersion": "v1", "kind": "Namespace", "metadata": obj{"name": namespace}})

	writers := map[string]caller{}
	resources := []string{}
	statusResources := []string{}
	for _, k := range kindsUnderTest() {
		resources = append(resources, k.Plural)
		statusResources = append(statusResources, k.Plural+"/status")
	}
	groups := []string{"validation.kimera.dev", "remediation.kimera.dev", "evidence.kimera.dev"}
	for _, writer := range []string{"ordinary", "status"} {
		name := "fixture-" + writer
		rules := []obj{{"apiGroups": groups, "resources": resources, "verbs": []string{"create", "update", "patch"}}}
		if writer == "status" {
			rules = []obj{{"apiGroups": groups, "resources": statusResources, "verbs": []string{"update", "patch"}}}
		}
		setup("/apis/rbac.authorization.k8s.io/v1/clusterroles", obj{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": obj{"name": name},
			"rules": rules})
		setup("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", obj{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": obj{"name": name},
			"subjects": []obj{{"kind": "User", "name": name, "apiGroup": "rbac.authorization.k8s.io"}},
			"roleRef":  obj{"kind": "ClusterRole", "name": name, "apiGroup": "rbac.authorization.k8s.io"}})
		user, err := env.AddUser(envtest.User{Name: name}, nil)
		check(t, err)
		writers[writer] = apiClient(t, user.Config())
	}
	setup("/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies", policyObject())
	setup("/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings", bindingObject())

	kinds := kindsUnderTest()
	probe := validRun("activation-probe")
	activation := func(bound bool) {
		err := wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(context.Context) (bool, error) {
			r := writers["ordinary"]("POST", collectionOf(kinds[1])+"?dryRun=All&fieldManager=fixture", jsonType, probe)
			write(obj{"control": "activation", "bound": bound, "response": r})
			if bound {
				msg := fmt.Sprint(r.Body["message"])
				return r.Code == 403 && strings.Contains(msg, policyName) && strings.Contains(msg, policyMessage), nil
			}
			return r.Code == 201, nil
		})
		check(t, err)
	}
	activation(true)
	write(obj{"control": "admin-subject", "response": admin("POST", collectionOf(kinds[1])+"?dryRun=All&fieldManager=fixture", jsonType, probe)})

	// Family accept: every kind accepts a valid object under strict validation and returns the
	// identical spec on read-back.
	for _, k := range kinds {
		collection := collectionOf(k)
		object := k.Factory(k.Prefix + "-accept")
		r := writers["ordinary"]("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/"+k.Prefix+"-accept", jsonType, nil)
		write(obj{"family": "accept", "kind": k.Kind, "plural": k.Plural, "request": object, "response": r, "get": get})
		if r.Code != 201 || get.Code != 200 {
			t.Errorf("accept %s: POST %d GET %d: %v", k.Kind, r.Code, get.Code, r.Body["message"])
		}
	}
	// ApprovalNonce in state Revoked is a second acceptance shape.
	{
		k := kinds[3]
		object := validNonceRevoked("apnc-accept-revoked")
		collection := collectionOf(k)
		r := writers["ordinary"]("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/apnc-accept-revoked", jsonType, nil)
		write(obj{"family": "accept", "kind": k.Kind, "variant": "revoked", "plural": k.Plural, "request": object, "response": r, "get": get})
		if r.Code != 201 {
			t.Errorf("accept revoked nonce: HTTP %d: %v", r.Code, r.Body["message"])
		}
	}

	// Negative RBAC controls: fixture separation must be real. RBAC denial precedes admission,
	// so these 403s name the RBAC verb and never the policy message.
	{
		denied := writers["status"]("POST", collectionOf(kinds[1])+strictQuery, jsonType, validRun("rbac-probe"))
		write(obj{"control": "rbac-status-create", "response": denied})
		msg := fmt.Sprint(denied.Body["message"])
		if denied.Code != 403 || !strings.Contains(msg, "cannot create") || strings.Contains(msg, policyMessage) {
			t.Errorf("status writer create: HTTP %d message %v", denied.Code, denied.Body["message"])
		}
		probe := validRun("run-accept")
		probe["status"] = obj{"phase": "Pending"}
		deniedStatus := writers["ordinary"]("PUT", collectionOf(kinds[1])+"/run-accept/status"+strictQuery, jsonType, probe)
		write(obj{"control": "rbac-ordinary-status", "response": deniedStatus})
		msg = fmt.Sprint(deniedStatus.Body["message"])
		if deniedStatus.Code != 403 || !strings.Contains(msg, "cannot update") || strings.Contains(msg, policyMessage) {
			t.Errorf("ordinary writer status: HTTP %d message %v", deniedStatus.Code, deniedStatus.Body["message"])
		}
	}

	testRecipeRejections(t, admin, writers["ordinary"], write)
	testRunRejections(t, admin, writers["ordinary"], write)
	testRunStatus(t, admin, writers["ordinary"], writers["status"], write)
	testApprovalRejections(t, admin, writers["ordinary"], writers["status"], write)
	testNonceRejections(t, admin, writers["ordinary"], write)
	testPlanRejections(t, admin, writers["ordinary"], write)
	testPlanStatus(t, admin, writers["ordinary"], writers["status"], write)
	testEvidenceParity(t, admin, writers["ordinary"], writers["status"], write)
	testImmutabilityAndControl(t, admin, writers["ordinary"], writers["status"], write)
	testUnknownFields(t, admin, writers["ordinary"], writers["status"], write)
	testNonceScope(t, admin, writers["ordinary"], write)
	testStatusSize(t, admin, writers["ordinary"], writers["status"], write)
	testExamples(t, admin, write, root)

	del := admin("DELETE", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/"+policyName, jsonType, nil)
	write(obj{"control": "unbind", "response": del})
	if del.Code != 200 {
		t.Fatalf("remove fixture binding: HTTP %d", del.Code)
	}
	activation(false)
	last := validRun("binding-removed")
	last["spec"].(obj)["undeclared"] = "probe"
	write(obj{"control": "binding-removed", "response": writers["ordinary"]("POST", collectionOf(kinds[1])+"?fieldValidation=Ignore&fieldManager=fixture", jsonType, last),
		"get": admin("GET", collectionOf(kinds[1])+"/binding-removed", jsonType, nil)})

	// Negative oracle control (R4): a fabricated rejection row whose structured attribution
	// deliberately mismatches its expectation. The oracle must judge this row not-ok; the
	// control fails if attribution matching is ever vacuous.
	write(obj{"control": "wrong-attribution", "row": obj{
		"family": "create-reject", "kind": "ValidationRun", "defect": "fabricated",
		"expect":       []string{"spec.nonexistent"},
		"attributions": []string{"spec.recipeRef"},
		"response":     obj{"code": 422, "body": obj{"details": obj{"causes": []obj{{"field": "spec.recipeRef", "message": "fabricated"}}}}},
		"get":          obj{"code": 404, "body": obj{}},
	}})

	check(t, out.Sync())
	runOracle(t, out.Name(), version)
}

func runOracle(t *testing.T, rawPath, version string) {
	t.Helper()
	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Fatalf("jq is required for the independent oracle: %v", err)
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate fixture")
	}
	oracle := filepath.Join(filepath.Dir(source), "oracle.jq")
	cmd := exec.CommandContext(t.Context(), jq, "-s", "-f", oracle, rawPath)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("oracle execution failed: %v\n%s", err, output)
	}
	oracleOut := strings.TrimSuffix(string(output), "\n") + "\n"
	artifact := strings.TrimSuffix(rawPath, ".jsonl") + "-oracle.out"
	check(t, os.WriteFile(artifact, []byte(oracleOut), 0o644))
	lines := strings.Split(strings.TrimSpace(oracleOut), "\n")
	verdict := lines[len(lines)-1]
	summary := ""
	if len(lines) > 1 {
		summary = lines[len(lines)-2]
	}
	t.Logf("oracle v%s: verdict %s", version, verdict)
	if verdict != "true" {
		t.Errorf("oracle verdict for v%s: %s (artifact %s)", version, verdict, artifact)
	}
	_ = summary
}

// mutateSpec applies fn to a fresh valid object of the kind and returns it.
func mutateSpec(factory func(string) obj, name string, fn func(obj)) obj {
	object := factory(name)
	fn(object)
	return object
}

// defectCase is one creation-rejection row. base overrides the kind factory when set. fields
// is the exact set of acceptable structured field attributions: the apiserver must reject with
// a proper 4xx whose details.causes entries carry a field exactly equal to one of them. Whole
// message text is never matched (review finding R4); a rejection without structured
// attribution fails the case.
type defectCase struct {
	name   string
	base   func(string) obj
	mutate func(obj)
	fields []string
}

// causes extracts the structured field attribution of a rejection: the field path of every
// entry in details.causes. Absent details, absent causes or entries without a field yield no
// attribution at all.
func causes(body obj) []string {
	details, _ := body["details"].(obj)
	list, _ := details["causes"].([]any)
	out := []string{}
	for _, entry := range list {
		cause, _ := entry.(obj)
		if field, ok := cause["field"].(string); ok && field != "" {
			out = append(out, field)
		}
	}
	return out
}

// attributionMatch reports whether any apiserver attribution is exactly equal to one of the
// expected fields. For status-subresource writes the v1.30 floor apiserver reports paths
// relative to the status root where newer minors carry the full status. prefix (measured
// minor difference), so expectations in the full form also match their stripped form.
func attributionMatch(attributions, expected []string, stripStatusPrefix bool) bool {
	for _, got := range attributions {
		for _, want := range expected {
			if got == want {
				return true
			}
			if stripStatusPrefix && got == strings.TrimPrefix(want, "status.") {
				return true
			}
		}
	}
	return false
}

// rejectRows runs one creation-rejection table: each case must be rejected with a proper 4xx
// attributed exactly to an expected field, and nothing may be stored.
func rejectRows(t *testing.T, ordinary caller, admin caller, write func(obj), k kindUnderTest, family string, cases []defectCase) {
	t.Helper()
	collection := collectionOf(k)
	for _, c := range cases {
		objectName := fmt.Sprintf("%s-%s", k.Prefix, c.name)
		factory := k.Factory
		if c.base != nil {
			factory = c.base
		}
		object := mutateSpec(factory, objectName, c.mutate)
		r := ordinary("POST", collection+strictQuery, jsonType, object)
		get := admin("GET", collection+"/"+objectName, jsonType, nil)
		attributions := causes(r.Body)
		write(obj{"family": family, "kind": k.Kind, "plural": k.Plural, "defect": c.name, "expect": c.fields,
			"attributions": attributions, "request": object, "response": r, "get": get})
		if r.Code < 400 || r.Code >= 500 || len(attributions) == 0 || !attributionMatch(attributions, c.fields, false) || get.Code != 404 {
			t.Errorf("%s reject %s: HTTP %d attributions=%v want=%v get=%d message=%v", k.Kind, c.name, r.Code, attributions, c.fields, get.Code, r.Body["message"])
		}
	}
}

// rejectStatusWrite asserts the same structured-attribution rejection discipline for a write
// against the status subresource, where the floor minor strips the status. prefix.
func rejectStatusWrite(t *testing.T, kind string, plural string, defect string, expect []string, seed obj, request obj, r reply, get reply, write func(obj)) {
	t.Helper()
	attributions := causes(r.Body)
	write(obj{"family": "status-reject", "kind": kind, "plural": plural, "defect": defect, "expect": expect,
		"attributions": attributions, "request": request, "before": seed, "response": r, "get": get})
	if r.Code < 400 || r.Code >= 500 || len(attributions) == 0 || !attributionMatch(attributions, expect, statusAttributionStripped) {
		t.Errorf("%s status reject %s: HTTP %d attributions=%v want=%v message=%v", kind, defect, r.Code, attributions, expect, r.Body["message"])
	}
}

// rejectImmutable asserts the same discipline for a spec transition rejection: exact 422,
// exact attribution, stored object unchanged.
func rejectImmutable(t *testing.T, k kindUnderTest, defect string, expect []string, before obj, request obj, r reply, get reply, write func(obj)) {
	t.Helper()
	attributions := causes(r.Body)
	write(obj{"family": "immutability", "kind": k.Kind, "plural": k.Plural, "defect": defect, "expect": expect,
		"attributions": attributions, "request": request, "before": before, "response": r, "get": get})
	if r.Code != 422 || len(attributions) == 0 || !attributionMatch(attributions, expect, false) || fmt.Sprint(get.Body) != fmt.Sprint(before) {
		t.Errorf("%s immutable %s: HTTP %d attributions=%v want=%v message=%v", k.Kind, defect, r.Code, attributions, expect, r.Body["message"])
	}
}

func specOf(object obj) obj {
	return object["spec"].(obj)
}
