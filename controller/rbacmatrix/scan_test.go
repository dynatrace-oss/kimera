package rbacmatrix

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// Mechanized scan of the checked-in RBAC and admission artifacts against the frozen hard
// denial set (rbac-design-decisions.md, task list 313/697). No envtest needed: this proves
// the artifact content invariants on every plain go test run. The envtest suites prove the
// enforcement behavior; the regeneration diff proves matrix-to-artifact consistency.

type obj = map[string]any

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

func loadYAML(t *testing.T, path string) obj {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var document obj
	if err := yaml.Unmarshal(raw, &document); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return document
}

func rbacDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "controller", "config", "rbac")
}

func admissionDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "controller", "config", "admission")
}

func listObjects(t *testing.T, dir string) []obj {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	out := []obj{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") || entry.Name() == "permission-matrix.yaml" {
			continue
		}
		out = append(out, loadYAML(t, filepath.Join(dir, entry.Name())))
	}
	if len(out) == 0 {
		t.Fatalf("no manifests in %s", dir)
	}
	return out
}

func stringsOf(v any) []string {
	list, _ := v.([]any)
	out := []string{}
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestMatrixExistsAndParses(t *testing.T) {
	matrix := loadYAML(t, filepath.Join(rbacDir(t), "permission-matrix.yaml"))
	if matrix["apiVersion"] != "kimera-rbac-matrix/v1" {
		t.Errorf("matrix apiVersion = %v, want kimera-rbac-matrix/v1", matrix["apiVersion"])
	}
	if matrix["kind"] != "PermissionMatrix" {
		t.Errorf("matrix kind = %v, want PermissionMatrix", matrix["kind"])
	}
}

// hardDenialViolations inspects every rule of every Role and ClusterRole in the artifacts
// and the matrix itself, returning one line per frozen-denial hit.
func hardDenialViolations(owner string, rules []any) []string {
	out := []string{}
	mutationVerbs := map[string]bool{"create": true, "update": true, "patch": true, "delete": true, "deletecollection": true}
	for _, item := range rules {
		rule, _ := item.(obj)
		groups := stringsOf(rule["apiGroups"])
		resources := stringsOf(rule["resources"])
		verbs := stringsOf(rule["verbs"])
		for _, group := range groups {
			for _, resource := range resources {
				base, _, _ := strings.Cut(resource, "/")
				for _, verb := range verbs {
					at := fmt.Sprintf("%s: %s/%s verb %s", owner, group, resource, verb)
					if group == "*" || resource == "*" || verb == "*" {
						out = append(out, at+" — wildcard")
					}
					if group == "" && base == "secrets" && (verb == "list" || verb == "watch") {
						out = append(out, at+" — secret list/watch")
					}
					if group == "rbac.authorization.k8s.io" && mutationVerbs[verb] {
						out = append(out, at+" — cluster-RBAC mutation")
					}
					if verb == "bind" || verb == "escalate" || verb == "impersonate" {
						out = append(out, at+" — bind/escalate/impersonate")
					}
					if group == "" && resource == "serviceaccounts/token" {
						out = append(out, at+" — TokenRequest creation")
					}
					if group == "" && base == "nodes" && mutationVerbs[verb] {
						out = append(out, at+" — node mutation")
					}
					if group == "admissionregistration.k8s.io" && mutationVerbs[verb] &&
						(base == "mutatingwebhookconfigurations" || base == "validatingwebhookconfigurations") {
						out = append(out, at+" — webhook-configuration mutation")
					}
					if group == "apiextensions.k8s.io" && base == "customresourcedefinitions" && mutationVerbs[verb] {
						out = append(out, at+" — CRD mutation")
					}
				}
			}
		}
	}
	return out
}

func rulesOfRole(document obj) []any {
	spec, _ := document["rules"].([]any)
	return spec
}

func TestNoHardDenialInGeneratedRBAC(t *testing.T) {
	violations := []string{}
	roles := 0
	for _, document := range listObjects(t, rbacDir(t)) {
		kind, _ := document["kind"].(string)
		if kind != "ClusterRole" && kind != "Role" {
			continue
		}
		roles++
		meta, _ := document["metadata"].(obj)
		name, _ := meta["name"].(string)
		violations = append(violations, hardDenialViolations(kind+"/"+name, rulesOfRole(document))...)
	}
	if roles == 0 {
		t.Fatal("no ClusterRole/Role artifacts found")
	}
	sort.Strings(violations)
	if len(violations) > 0 {
		t.Errorf("hard-denial violations (%d):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

// matrixHardDenials walks the parsed matrix document and scans every rules[] list wherever
// it nests. The walker descends into both list-valued and map-valued children: controller
// and revoker are maps, and an earlier recursion that descended only into lists never
// scanned their roles — a hard denial nested there passed the scan silently.
func matrixHardDenials(matrix obj) []string {
	violations := []string{}
	var collect func(owner string, node any)
	collect = func(owner string, node any) {
		m, _ := node.(obj)
		if m == nil {
			return
		}
		if rules, ok := m["rules"].([]any); ok {
			violations = append(violations, hardDenialViolations(owner, rules)...)
		}
		for key, child := range m {
			if key == "rules" {
				continue
			}
			switch typed := child.(type) {
			case []any:
				for _, element := range typed {
					collect(owner+"."+key, element)
				}
			case obj:
				collect(owner+"."+key, typed)
			}
		}
	}
	collect("matrix", matrix)
	return violations
}

func TestNoHardDenialInMatrix(t *testing.T) {
	matrix := loadYAML(t, filepath.Join(rbacDir(t), "permission-matrix.yaml"))
	violations := matrixHardDenials(matrix)
	sort.Strings(violations)
	if len(violations) > 0 {
		t.Errorf("matrix hard-denial violations (%d):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

// TestMatrixScanPositiveControl is the oracle proof of TestNoHardDenialInMatrix: a hard
// denial nested under the map-valued controller roles must surface. Without this control
// the scan could silently skip whole subtrees again while passing green.
func TestMatrixScanPositiveControl(t *testing.T) {
	synthetic := obj{
		"controller": obj{
			"roles": []any{
				obj{
					"name": "kimera-controller-evil",
					"rules": []any{
						obj{
							"apiGroups": []any{""},
							"resources": []any{"secrets"},
							"verbs":     []any{"list"},
						},
					},
				},
			},
		},
	}
	violations := matrixHardDenials(synthetic)
	if len(violations) == 0 {
		t.Fatal("positive control: nested controller hard denial not caught; the scan oracle is blind")
	}
	joined := strings.Join(violations, "\n")
	if !strings.Contains(joined, "secret list/watch") {
		t.Errorf("positive control: violation does not name the secret list/watch dimension: %s", joined)
	}
}

func TestNoForbiddenSubjectsOrRoleRefs(t *testing.T) {
	for _, document := range listObjects(t, rbacDir(t)) {
		kind, _ := document["kind"].(string)
		if kind != "ClusterRoleBinding" && kind != "RoleBinding" {
			continue
		}
		meta, _ := document["metadata"].(obj)
		name, _ := meta["name"].(string)
		for _, item := range stringsOfSubjects(document) {
			if item == "system:masters" {
				t.Errorf("%s binds system:masters", name)
			}
		}
		ref, _ := document["roleRef"].(obj)
		if refname, _ := ref["name"].(string); refname == "cluster-admin" {
			t.Errorf("%s references cluster-admin", name)
		}
	}
}

func stringsOfSubjects(document obj) []string {
	out := []string{}
	list, _ := document["subjects"].([]any)
	for _, item := range list {
		subject, _ := item.(obj)
		if name, ok := subject["name"].(string); ok {
			out = append(out, name)
		}
	}
	return out
}

func TestAdmissionArtifactsExist(t *testing.T) {
	documents := listObjects(t, admissionDir(t))
	policies := 0
	bindings := 0
	for _, document := range documents {
		switch document["kind"] {
		case "ValidatingAdmissionPolicy":
			policies++
			spec, _ := document["spec"].(obj)
			if spec["failurePolicy"] != "Fail" {
				t.Errorf("policy failurePolicy = %v, want Fail", spec["failurePolicy"])
			}
			match, _ := spec["matchConstraints"].(obj)
			rules, _ := match["resourceRules"].([]any)
			resources := map[string]bool{}
			for _, item := range rules {
				rule, _ := item.(obj)
				for _, resource := range stringsOf(rule["resources"]) {
					resources[resource] = true
				}
			}
			meta, _ := document["metadata"].(obj)
			policyName, _ := meta["name"].(string)
			if policyName == "kimera-runner-admission.validation.kimera.dev" || policyName == "kimera-run-deletion.validation.kimera.dev" {
				for _, want := range []string{"pods", "jobs"} {
					if !resources[want] {
						t.Errorf("policy %s does not match %s", policyName, want)
					}
				}
			}
		case "ValidatingAdmissionPolicyBinding":
			bindings++
			spec, _ := document["spec"].(obj)
			actions := stringsOf(spec["validationActions"])
			found := false
			for _, action := range actions {
				if action == "Deny" {
					found = true
				}
			}
			if !found {
				t.Error("binding does not Deny")
			}
		}
	}
	// The admission suite now renders the original runner pair plus the TICKET lock,
	// finalizer and recovery-attestation policies.
	// TICKET adds the generated operation-registry policy as the sixth pair: five
	// matrix-owned pairs plus the opregistrygen pair.
	if policies != 6 || bindings != 6 {
		t.Errorf("want exactly 6 policies and 6 bindings, got %d/%d", policies, bindings)
	}
}

// TestRunnerAdmissionAuthorshipValidation pins the amended B12 authorship reservation on
// the generated artifacts: exactly one leading authorship validation, the Pod-only
// job-controller exemption, no ownerReference condition, and template-label closure in both
// the authorship expression and the scope escape wrapping every shape validation. The
// behavioral proof is the envtest authorship family; this scan keeps the expressions
// exactly-once and current on every plain go test run.
func TestRunnerAdmissionAuthorshipValidation(t *testing.T) {
	const authorshipMsg = "only the controller may create or update run-labeled workloads, " +
		"except that job-controller identities may create or update run-labeled Pods"
	const controllerIdentity = "system:serviceaccount:kimera-system:kimera-controller"
	const jobControllerIdentity = "system:serviceaccount:kube-system:job-controller"
	const kubeManagerIdentity = "system:kube-controller-manager"
	const templateLabelsMsg = "job pod template must carry Kimera run labels"
	occurrences := 0
	shapeValidations := 0
	for _, document := range listObjects(t, admissionDir(t)) {
		if document["kind"] != "ValidatingAdmissionPolicy" {
			continue
		}
		meta, _ := document["metadata"].(obj)
		policyName, _ := meta["name"].(string)
		spec, _ := document["spec"].(obj)
		validations, _ := spec["validations"].([]any)
		if policyName == "kimera-runner-admission.validation.kimera.dev" && len(validations) < 2 {
			t.Errorf("create/update policy has %d validations, want authorship plus shape validations", len(validations))
		}
		for index, item := range validations {
			entry, _ := item.(obj)
			expression, _ := entry["expression"].(string)
			if policyName == "kimera-runner-admission.validation.kimera.dev" && index > 0 {
				shapeValidations++
				objectFragment := "object.spec.template.metadata.labels"
				wantObjectReferences := 2
				if entry["message"] == templateLabelsMsg {
					// The scope escape carries two references; that validation's own dimension
					// carries three more.
					wantObjectReferences = 5
				}
				if count := strings.Count(expression, objectFragment); count != wantObjectReferences {
					t.Errorf("shape validation %d references %s %d times, want %d including the scope escape: %s", index, objectFragment, count, wantObjectReferences, expression)
				}
				oldFragment := "oldObject.spec.template.metadata.labels"
				if count := strings.Count(expression, oldFragment); count != 2 {
					t.Errorf("shape validation %d references %s %d times, want two scope-escape references: %s", index, oldFragment, count, expression)
				}
			}
			if entry["message"] != authorshipMsg {
				continue
			}
			occurrences++
			if policyName != "kimera-runner-admission.validation.kimera.dev" {
				t.Errorf("authorship validation found in wrong policy %s", policyName)
			}
			if index != 0 {
				t.Errorf("authorship validation at index %d, want leading position 0", index)
			}
			for _, fragment := range []string{
				"request.userInfo.username",
				controllerIdentity,
				"kimera.dev/run-id",
				"oldObject",
				"object.spec.template.metadata.labels",
				"oldObject.spec.template.metadata.labels",
				"object.kind == 'Job' && has(object.spec.template.metadata)",
				"object.kind == 'Job' && has(oldObject.spec.template.metadata)",
				"object.kind == 'Pod' && request.userInfo.username in ['" + controllerIdentity + "', '" + jobControllerIdentity + "', '" + kubeManagerIdentity + "']",
				"object.kind == 'Job' && request.userInfo.username == '" + controllerIdentity + "'",
			} {
				if !strings.Contains(expression, fragment) {
					t.Errorf("authorship expression does not reference %s: %s", fragment, expression)
				}
			}
			for _, identity := range []string{jobControllerIdentity, kubeManagerIdentity} {
				if count := strings.Count(expression, identity); count != 1 {
					t.Errorf("authorship expression references %s %d times, want exactly one Pod-scoped exemption", identity, count)
				}
			}
			if strings.Contains(expression, "ownerReference") {
				t.Errorf("authorship expression carries an ownerReference condition: %s", expression)
			}
		}
	}
	if occurrences != 1 {
		t.Errorf("authorship validation occurrences = %d, want exactly 1 across every admission artifact", occurrences)
	}
	if shapeValidations == 0 {
		t.Error("no create/update shape validations scanned; template-closure oracle would be vacuous")
	}
}

// TestRunnerIsolationPolicyShape pins the network isolation contract of B10.7 on the
// artifacts: every kimera-runner-isolation policy selects run-labeled pods and carries
// both policyTypes with empty rule lists — default-deny in both directions, relaxable
// only through additive operation-specific policies. The test fails if egress is omitted
// or either direction is absent, and it is non-vacuous: no artifact is a hard failure.
func TestRunnerIsolationPolicyShape(t *testing.T) {
	found := 0
	for _, document := range listObjects(t, rbacDir(t)) {
		kind, _ := document["kind"].(string)
		meta, _ := document["metadata"].(obj)
		name, _ := meta["name"].(string)
		if kind != "NetworkPolicy" || name != "kimera-runner-isolation" {
			continue
		}
		found++
		spec, _ := document["spec"].(obj)
		selector, _ := spec["podSelector"].(obj)
		expressions, _ := selector["matchExpressions"].([]any)
		selects := false
		for _, item := range expressions {
			expr, _ := item.(obj)
			if expr["key"] == "kimera.dev/run-id" && expr["operator"] == "Exists" {
				selects = true
			}
		}
		if !selects {
			t.Errorf("%s: podSelector does not select kimera.dev/run-id Exists", name)
		}
		types := map[string]bool{}
		for _, item := range stringsOf(spec["policyTypes"]) {
			types[item] = true
		}
		for _, want := range []string{"Ingress", "Egress"} {
			if !types[want] {
				t.Errorf("%s: policyTypes missing %s — that direction is not default-denied", name, want)
			}
		}
		for _, direction := range []string{"ingress", "egress"} {
			rules, ok := spec[direction].([]any)
			if !ok {
				t.Errorf("%s: %s rule list absent — default-deny not provable from the artifact", name, direction)
				continue
			}
			if len(rules) != 0 {
				t.Errorf("%s: %s carries %d rules, want the empty default-deny list", name, direction, len(rules))
			}
		}
	}
	if found == 0 {
		t.Fatal("no kimera-runner-isolation NetworkPolicy artifact found")
	}
}

func TestRunnerAndIdentityArtifactsExist(t *testing.T) {
	documents := listObjects(t, rbacDir(t))
	sas := map[string]bool{}
	bindings := map[string]bool{}
	for _, document := range documents {
		meta, _ := document["metadata"].(obj)
		name, _ := meta["name"].(string)
		ns, _ := meta["namespace"].(string)
		switch document["kind"] {
		case "ServiceAccount":
			sas[ns+"/"+name] = true
		case "RoleBinding", "ClusterRoleBinding":
			bindings[ns+"/"+name] = true
		}
	}
	for _, want := range []string{
		"kimera-system/kimera-controller",
		"kimera-system/kimera-revoker",
		"unguard/kimera-runner-api-observer",
		"unguard/kimera-runner-connectivity-probe",
		"unguard/kimera-runner-boundary-probe",
		"unguard/kimera-runner-measurement",
	} {
		if !sas[want] {
			t.Errorf("missing ServiceAccount %s", want)
		}
	}
	for _, want := range []string{
		"/kimera-controller-cluster",
		"/kimera-controller-nonce-retention",
		"/kimera-revoker",
		"kimera-system/kimera-controller-operator",
		"unguard/kimera-controller-managed",
		"unguard/kimera-runner-api-observer",
	} {
		if !bindings[want] {
			t.Errorf("missing binding %s", want)
		}
	}
}
