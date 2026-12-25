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

// TestRunnerAdmissionPolicy is the ValidatingAdmissionPolicy evidence of acceptance line
// 4 and task list line 315/321: a Job or Pod carrying Kimera run labels is admitted only
// when it names an approved runner ServiceAccount, pins images by digest and carries the
// probe security defaults. The corrected contract of B10 additionally proves the
// controller-identity boundary, label-removal denial, the token and secret-consumption
// boundaries and the deletion control. Measured at both pinned minors — stability at the
// v1.30.3 floor is load-bearing evidence.
func TestRunnerAdmissionPolicy(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			runVAPEvidence(t, version)
		})
	}
}

// Contractual validation messages of the boundary dimensions, shared by the table cases
// and the boundary evidence block.
const (
	denyRunLabelsMsg  = "run workloads must carry the run-id and operation-id labels"
	denyAuthorshipMsg = "only the controller may create or update run-labeled workloads, " +
		"except that job-controller identities may create or update run-labeled Pods"
	denyDeleteMsg = "the controller may delete only run-labeled pods and jobs"
)

// vapCase is one admission table row: a mutated workload that must be admitted or denied,
// with the exact validation message fragment proving the denying dimension.
type vapCase struct {
	name    string
	kind    string // Pod or Job
	mutate  func(obj)
	deny    bool
	message string
}

func podSpecOf(workload obj) obj {
	spec, _ := workload["spec"].(obj)
	return spec
}

func jobTemplateSpecOf(workload obj) obj {
	template, _ := podSpecOf(workload)["template"].(obj)
	spec, _ := template["spec"].(obj)
	return spec
}

// containerOf returns the first container of a podspec. Cloned workloads carry the
// JSON-round-tripped shape, so the container list is []any, never the fixture's []obj.
func containerOf(spec obj) obj {
	list, _ := spec["containers"].([]any)
	if len(list) == 0 {
		return obj{}
	}
	c, _ := list[0].(obj)
	return c
}

func securityOf(spec obj) obj {
	c := containerOf(spec)
	sc, _ := c["securityContext"].(obj)
	return sc
}

// mutateWorkload applies fn to the podspec-bearing part of the workload: the pod spec for
// a Pod, the template spec for a Job.
func mutateWorkload(workload obj, kind string, fn func(spec obj)) {
	if kind == "Job" {
		fn(jobTemplateSpecOf(workload))
		return
	}
	fn(podSpecOf(workload))
}

func requireTemplateOnlyRunLabel(t *testing.T, workload obj) {
	t.Helper()
	metadata, _ := workload["metadata"].(obj)
	labels, _ := metadata["labels"].(obj)
	if _, found := labels[runLabel]; found {
		t.Fatal("template-only fixture carries the run label in object metadata")
	}
	spec, _ := workload["spec"].(obj)
	template, _ := spec["template"].(obj)
	templateMetadata, _ := template["metadata"].(obj)
	templateLabels, _ := templateMetadata["labels"].(obj)
	if _, found := templateLabels[runLabel]; !found {
		t.Fatal("template-only fixture does not carry the run label in template metadata")
	}
}

func freshWorkload(kind, name string) obj {
	if kind == "Job" {
		return testenv.CloneObj(compliantJob(name, runnerConn, false))
	}
	return testenv.CloneObj(compliantPod(name, runnerConn, false))
}

func specEditor(kind string, fn func(spec obj)) func(obj) {
	return func(workload obj) {
		mutateWorkload(workload, kind, fn)
	}
}

func vapCases() []vapCase {
	denySA := "runner serviceAccountName must name an approved runner ServiceAccount"
	denyDigest := "container images must be pinned by sha256 digest"
	denyRootfs := "read-only root filesystem is required"
	denyPrivesc := "privilege escalation must be disabled"
	denyCaps := "capabilities must be dropped"
	denyNoAddCaps := "adding capabilities is not approved"
	denyPrivileged := "privileged containers are not approved"
	denySeccomp := "seccomp RuntimeDefault is required"
	denyNonRoot := "runAsNonRoot is required"
	denyHostNS := "host namespaces are not approved"
	denyHostPath := "hostPath volumes are not approved"
	denyResources := "resource requests and limits are required"
	denyDeadline := "activeDeadlineSeconds is required"
	denyTTL := "ttlSecondsAfterFinished is required"
	denyTemplateLabels := "job pod template must carry Kimera run labels"
	// Test correction named in the fix-forward report: the standalone operation-id
	// validation is subsumed by the combined run-id+operation-id validation, so the
	// missing-operation-label case now pins the combined message.
	denyOpLabel := denyRunLabelsMsg
	denyAutomount := "API token automount requires an operation class with Kubernetes API access"
	denyProjToken := "projected service-account tokens require an operation class with Kubernetes API access"
	denySecretVolume := "secret volumes are not approved"
	denyProjSecret := "projected secret sources are not approved"
	denyEnvFromSecret := "envFrom secret references are not approved"
	denyEnvSecret := "environment secret references are not approved"
	projectedToken := obj{"name": "tok", "projected": obj{"sources": []obj{{"serviceAccountToken": obj{"path": "token", "expirationSeconds": 3600}}}}}
	cases := []vapCase{}
	for _, kind := range []string{"Pod", "Job"} {
		cases = append(cases,
			vapCase{kind: kind, name: "accept-compliant", mutate: func(obj) {}, deny: false},
			vapCase{kind: kind, name: "deny-sa-not-a-runner", deny: true, message: denySA,
				mutate: specEditor(kind, func(spec obj) { spec["serviceAccountName"] = "default" })},
			vapCase{kind: kind, name: "deny-sa-controller", deny: true, message: denySA,
				mutate: specEditor(kind, func(spec obj) { spec["serviceAccountName"] = controllerSA })},
			vapCase{kind: kind, name: "accept-sa-api-observer-automount-absent", deny: false,
				mutate: specEditor(kind, func(spec obj) {
					spec["serviceAccountName"] = runnerAPI
					delete(spec, "automountServiceAccountToken")
				})},
			vapCase{kind: kind, name: "deny-automount-true-zero-api", deny: true, message: denyAutomount,
				mutate: specEditor(kind, func(spec obj) { spec["automountServiceAccountToken"] = true })},
			vapCase{kind: kind, name: "deny-automount-absent-zero-api", deny: true, message: denyAutomount,
				mutate: specEditor(kind, func(spec obj) { delete(spec, "automountServiceAccountToken") })},
			// The token boundary covers explicit projected serviceAccountToken volumes as
			// well as automount (B10.4): denied for zero-API classes, admitted for the
			// API-declaring class.
			vapCase{kind: kind, name: "deny-projected-token-zero-api", deny: true, message: denyProjToken,
				mutate: specEditor(kind, func(spec obj) {
					spec["volumes"] = []obj{testenv.CloneObj(projectedToken)}
				})},
			vapCase{kind: kind, name: "accept-projected-token-api-observer", deny: false,
				mutate: specEditor(kind, func(spec obj) {
					spec["serviceAccountName"] = runnerAPI
					delete(spec, "automountServiceAccountToken")
					spec["volumes"] = []obj{testenv.CloneObj(projectedToken)}
				})},
			// Secret contents are out of bounds in v1 (B10.5) across every consumption
			// path; imagePullSecrets and configmap references are not Secret contents.
			vapCase{kind: kind, name: "deny-secret-volume", deny: true, message: denySecretVolume,
				mutate: specEditor(kind, func(spec obj) {
					spec["volumes"] = []obj{{"name": "s", "secret": obj{"secretName": "x"}}}
				})},
			vapCase{kind: kind, name: "deny-projected-secret", deny: true, message: denyProjSecret,
				mutate: specEditor(kind, func(spec obj) {
					spec["volumes"] = []obj{{"name": "ps", "projected": obj{"sources": []obj{{"secret": obj{"name": "x"}}}}}}
				})},
			vapCase{kind: kind, name: "deny-envfrom-secretref", deny: true, message: denyEnvFromSecret,
				mutate: specEditor(kind, func(spec obj) {
					containerOf(spec)["envFrom"] = []obj{{"secretRef": obj{"name": "x"}}}
				})},
			vapCase{kind: kind, name: "deny-env-secretkeyref", deny: true, message: denyEnvSecret,
				mutate: specEditor(kind, func(spec obj) {
					containerOf(spec)["env"] = []obj{{"name": "X", "valueFrom": obj{"secretKeyRef": obj{"name": "s", "key": "k"}}}}
				})},
			vapCase{kind: kind, name: "accept-imagepullsecret", deny: false,
				mutate: specEditor(kind, func(spec obj) {
					spec["imagePullSecrets"] = []obj{{"name": "pull"}}
				})},
			vapCase{kind: kind, name: "accept-configmap-references", deny: false,
				mutate: specEditor(kind, func(spec obj) {
					spec["volumes"] = []obj{{"name": "cm", "configMap": obj{"name": "x"}}}
					containerOf(spec)["envFrom"] = []obj{{"configMapRef": obj{"name": "x"}}}
					containerOf(spec)["env"] = []obj{{"name": "X", "valueFrom": obj{"configMapKeyRef": obj{"name": "cm", "key": "k"}}}}
				})},
			vapCase{kind: kind, name: "deny-image-tag-only", deny: true, message: denyDigest,
				mutate: specEditor(kind, func(spec obj) { containerOf(spec)["image"] = "registry.example.com/kimera/probe:v1.2.3" })},
			vapCase{kind: kind, name: "deny-image-short-digest", deny: true, message: denyDigest,
				mutate: specEditor(kind, func(spec obj) { containerOf(spec)["image"] = "registry.example.com/kimera/probe@sha256:abcdef" })},
			vapCase{kind: kind, name: "accept-image-tag-and-digest", deny: false,
				mutate: specEditor(kind, func(spec obj) {
					containerOf(spec)["image"] = "registry.example.com/kimera/probe:v1.2.3@" + digestA
				})},
			vapCase{kind: kind, name: "deny-image-uppercase-digest", deny: true, message: denyDigest,
				mutate: specEditor(kind, func(spec obj) {
					containerOf(spec)["image"] = "registry.example.com/kimera/probe@sha256:" + strings.ToUpper(strings.Repeat("a", 64))
				})},
			vapCase{kind: kind, name: "deny-rootfs-missing", deny: true, message: denyRootfs,
				mutate: specEditor(kind, func(spec obj) { delete(securityOf(spec), "readOnlyRootFilesystem") })},
			vapCase{kind: kind, name: "deny-rootfs-false", deny: true, message: denyRootfs,
				mutate: specEditor(kind, func(spec obj) { securityOf(spec)["readOnlyRootFilesystem"] = false })},
			vapCase{kind: kind, name: "deny-privesc-true", deny: true, message: denyPrivesc,
				mutate: specEditor(kind, func(spec obj) { securityOf(spec)["allowPrivilegeEscalation"] = true })},
			vapCase{kind: kind, name: "deny-privesc-missing", deny: true, message: denyPrivesc,
				mutate: specEditor(kind, func(spec obj) { delete(securityOf(spec), "allowPrivilegeEscalation") })},
			vapCase{kind: kind, name: "deny-caps-drop-missing", deny: true, message: denyCaps,
				mutate: specEditor(kind, func(spec obj) { delete(securityOf(spec), "capabilities") })},
			vapCase{kind: kind, name: "deny-caps-added", deny: true, message: denyNoAddCaps,
				mutate: specEditor(kind, func(spec obj) {
					securityOf(spec)["capabilities"] = obj{"drop": []string{"ALL"}, "add": []string{"NET_ADMIN"}}
				})},
			// Native validation rejects privileged=true with allowPrivilegeEscalation=false
			// before any policy evaluation, so the fixture drops the field: the object stays
			// natively valid and the denial is attributable to the policy dimension.
			vapCase{kind: kind, name: "deny-privileged", deny: true, message: denyPrivileged,
				mutate: specEditor(kind, func(spec obj) {
					securityOf(spec)["privileged"] = true
					delete(securityOf(spec), "allowPrivilegeEscalation")
				})},
			vapCase{kind: kind, name: "deny-seccomp-missing", deny: true, message: denySeccomp,
				mutate: specEditor(kind, func(spec obj) {
					sc, _ := spec["securityContext"].(obj)
					delete(sc, "seccompProfile")
				})},
			vapCase{kind: kind, name: "deny-seccomp-unconfined", deny: true, message: denySeccomp,
				mutate: specEditor(kind, func(spec obj) {
					sc, _ := spec["securityContext"].(obj)
					sc["seccompProfile"] = obj{"type": "Unconfined"}
				})},
			vapCase{kind: kind, name: "deny-nonroot-missing", deny: true, message: denyNonRoot,
				mutate: specEditor(kind, func(spec obj) {
					sc, _ := spec["securityContext"].(obj)
					delete(sc, "runAsNonRoot")
				})},
			vapCase{kind: kind, name: "deny-hostnetwork", deny: true, message: denyHostNS,
				mutate: specEditor(kind, func(spec obj) { spec["hostNetwork"] = true })},
			vapCase{kind: kind, name: "deny-hostpid", deny: true, message: denyHostNS,
				mutate: specEditor(kind, func(spec obj) { spec["hostPID"] = true })},
			vapCase{kind: kind, name: "deny-hostpath", deny: true, message: denyHostPath,
				mutate: specEditor(kind, func(spec obj) {
					spec["volumes"] = []obj{{"name": "host", "hostPath": obj{"path": "/etc"}}}
				})},
			vapCase{kind: kind, name: "deny-resources-missing", deny: true, message: denyResources,
				mutate: specEditor(kind, func(spec obj) { delete(containerOf(spec), "resources") })},
			vapCase{kind: kind, name: "deny-resources-no-limits", deny: true, message: denyResources,
				mutate: specEditor(kind, func(spec obj) {
					res, _ := containerOf(spec)["resources"].(obj)
					delete(res, "limits")
				})},
			vapCase{kind: kind, name: "deny-deadline-missing", deny: true, message: denyDeadline,
				mutate: specEditor(kind, func(spec obj) { delete(spec, "activeDeadlineSeconds") })},
			vapCase{kind: kind, name: "deny-operation-label-missing", deny: true, message: denyOpLabel,
				mutate: func(workload obj) {
					labels, _ := workload["metadata"].(obj)["labels"].(obj)
					delete(labels, opLabel)
				}},
		)
	}
	// Job-only dimensions: job-level deadline, TTL, template run labels.
	cases = append(cases,
		vapCase{kind: "Job", name: "deny-job-deadline-missing", deny: true, message: denyDeadline,
			mutate: func(workload obj) { delete(podSpecOf(workload), "activeDeadlineSeconds") }},
		vapCase{kind: "Job", name: "deny-job-ttl-missing", deny: true, message: denyTTL,
			mutate: func(workload obj) { delete(podSpecOf(workload), "ttlSecondsAfterFinished") }},
		vapCase{kind: "Job", name: "deny-job-template-labels-missing", deny: true, message: denyTemplateLabels,
			mutate: func(workload obj) {
				template, _ := podSpecOf(workload)["template"].(obj)
				meta, _ := template["metadata"].(obj)
				meta["labels"] = obj{}
			}},
	)
	return cases
}

func runVAPEvidence(t *testing.T, version string) {
	t.Helper()
	env, admin := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
	dir := filepath.Join(testenv.RepoRoot(t), "tmp", "rbacmatrix-runs")
	testenv.Check(t, os.MkdirAll(dir, 0o755))
	out, err := os.CreateTemp(dir, fmt.Sprintf("vap-v%s-*.jsonl", version))
	testenv.Check(t, err)
	write := func(row obj) {
		if err := json.NewEncoder(out).Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { testenv.Check(t, out.Close()) })
	t.Log("raw:", out.Name())

	// Seed the pre-policy template-only Job used by the UPDATE closure row. It cannot
	// exist once the amended policy is active, so it models an object that predates the
	// policy; its template immutability is exactly the laundering surface B12.7 closes.
	preNamespace := admin("POST", "/api/v1/namespaces", jsonStrict, obj{"apiVersion": "v1", "kind": "Namespace", "metadata": obj{"name": managedNamespace}})
	write(obj{"control": "pre-policy-namespace", "code": preNamespace.Code, "message": preNamespace.Body["message"]})
	if preNamespace.Code != 201 {
		t.Fatalf("pre-policy namespace create: HTTP %d: %v", preNamespace.Code, preNamespace.Body["message"])
	}
	legacyTemplateJob := compliantJob("vap-auth-update-template-only-job", runnerConn, false)
	delete(legacyTemplateJob["metadata"].(obj)["labels"].(obj), runLabel)
	preJob := admin("POST", "/apis/batch/v1/namespaces/"+managedNamespace+"/jobs", jsonStrict, legacyTemplateJob)
	write(obj{"control": "pre-policy-template-only-job", "code": preJob.Code, "message": preJob.Body["message"]})
	if preJob.Code != 201 {
		t.Fatalf("pre-policy template-only job create: HTTP %d: %v", preJob.Code, preJob.Body["message"])
	}
	requireTemplateOnlyRunLabel(t, preJob.Body)
	installArtifacts(t, admin, write)

	user, err := env.AddUser(envtest.User{Name: controllerUser}, nil)
	testenv.Check(t, err)
	controller := testenv.APIClient(t, user.Config())

	// The non-controller oracle of the B12 authorship evidence: a write-capable tenant in
	// the managed namespace, bound through a test-only Role/RoleBinding pair that exists
	// only inside this disposable cluster. It is never a generated artifact: the pair
	// models the F-B attacker and lets the exact job-controller cert users reach admission.
	tenantUser, err := env.AddUser(envtest.User{Name: tenantWriterUser}, nil)
	testenv.Check(t, err)
	tenant := testenv.APIClient(t, tenantUser.Config())
	jobControllerCert, err := env.AddUser(envtest.User{Name: jobControllerSAUser}, nil)
	testenv.Check(t, err)
	jobController := testenv.APIClient(t, jobControllerCert.Config())
	kubeManagerCert, err := env.AddUser(envtest.User{Name: kubeControllerManagerUser}, nil)
	testenv.Check(t, err)
	kubeManager := testenv.APIClient(t, kubeManagerCert.Config())
	tenantRole := obj{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": obj{"name": "vap-test-tenant-writer", "namespace": managedNamespace},
		"rules": []obj{
			{"apiGroups": []string{""}, "resources": []string{"pods"}, "verbs": []string{"get", "create", "update", "patch"}},
			{"apiGroups": []string{"batch"}, "resources": []string{"jobs"}, "verbs": []string{"get", "create", "update"}},
		},
	}
	tenantBinding := obj{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": obj{"name": "vap-test-tenant-writer", "namespace": managedNamespace},
		"roleRef":  obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "vap-test-tenant-writer"},
		"subjects": []obj{
			{"kind": "ServiceAccount", "name": "tenant-writer", "namespace": managedNamespace},
			{"kind": "ServiceAccount", "name": "job-controller", "namespace": "kube-system"},
			{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": kubeControllerManagerUser},
		},
	}
	for _, fixtureRBAC := range []obj{tenantRole, tenantBinding} {
		kind, _ := fixtureRBAC["kind"].(string)
		resource := "roles"
		if kind == "RoleBinding" {
			resource = "rolebindings"
		}
		rb := admin("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/"+managedNamespace+"/"+resource, jsonStrict, fixtureRBAC)
		write(obj{"control": "tenant-rbac", "kind": kind, "code": rb.Code, "message": rb.Body["message"]})
		if rb.Code != 201 {
			t.Fatalf("install tenant %s: HTTP %d: %v", kind, rb.Code, rb.Body["message"])
		}
	}

	testRole := obj{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
		"metadata": obj{"name": "vap-controller-evidence", "namespace": managedNamespace},
		"rules": []obj{
			{"apiGroups": []string{"batch"}, "resources": []string{"jobs"}, "verbs": []string{"create"}},
			{"apiGroups": []string{""}, "resources": []string{"pods"}, "verbs": []string{"delete"}},
		},
	}
	testBinding := obj{
		"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
		"metadata": obj{"name": "vap-controller-evidence", "namespace": managedNamespace},
		"roleRef":  obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "vap-controller-evidence"},
		"subjects": []obj{{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": controllerUser}},
	}
	for _, fixture := range []struct {
		resource string
		document obj
	}{
		{resource: "roles", document: testRole},
		{resource: "rolebindings", document: testBinding},
	} {
		r := admin("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/"+managedNamespace+"/"+fixture.resource, jsonStrict, fixture.document)
		write(obj{"control": "test-only-controller-grant", "kind": fixture.resource, "code": r.Code, "message": r.Body["message"]})
		if r.Code != 201 {
			t.Fatalf("install test-only controller %s: HTTP %d: %v", fixture.resource, r.Code, r.Body["message"])
		}
	}
	err = wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
		review := obj{
			"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview",
			"spec": obj{"user": controllerUser, "resourceAttributes": obj{"namespace": managedNamespace, "verb": "create", "group": "batch", "resource": "jobs"}},
		}
		r := admin("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", jsonStrict, review)
		status, _ := r.Body["status"].(obj)
		allowed, _ := status["allowed"].(bool)
		return r.Code == 201 && allowed, nil
	})
	testenv.Check(t, err)

	// The shape table runs as the exact controller identity for both kinds. The disposable
	// test-only role supplies job create so job denials attribute to shape, not authorship.
	create := func(workload obj) testenv.Reply {
		kind, _ := workload["kind"].(string)
		if kind == "Job" {
			return controller("POST", "/apis/batch/v1/namespaces/"+managedNamespace+"/jobs?dryRun=All", jsonStrict, workload)
		}
		return controller("POST", "/api/v1/namespaces/"+managedNamespace+"/pods?dryRun=All", jsonStrict, workload)
	}

	// Activation probe: a violating labeled pod must be denied once the binding is live.
	activation := freshWorkload("Pod", "vap-activation")
	podSpecOf(activation)["serviceAccountName"] = "default"
	err = wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
		r := create(activation)
		write(obj{"control": "activation", "code": r.Code, "message": r.Body["message"]})
		return r.Code == 422 && strings.Contains(fmt.Sprint(r.Body["message"]), policyVAP), nil
	})
	testenv.Check(t, err)

	for _, c := range vapCases() {
		workload := freshWorkload(c.kind, "vap-"+strings.ToLower(c.kind)+"-"+c.name)
		c.mutate(workload)
		r := create(workload)
		write(obj{"family": "vap", "case": c.name, "kind": c.kind, "code": r.Code, "message": r.Body["message"], "wantMessage": c.message})
		message := fmt.Sprint(r.Body["message"])
		if c.deny {
			if r.Code != 422 {
				t.Errorf("%s/%s: HTTP %d, want 422: %v", c.kind, c.name, r.Code, r.Body["message"])
			}
			if !strings.Contains(message, policyVAP) {
				t.Errorf("%s/%s: denial does not name the policy: %v", c.kind, c.name, message)
			}
			if c.message != "" && !strings.Contains(message, c.message) {
				t.Errorf("%s/%s: denial message %q does not carry dimension %q", c.kind, c.name, message, c.message)
			}
		} else if r.Code != 201 {
			t.Errorf("%s/%s: compliant workload denied: HTTP %d: %v", c.kind, c.name, r.Code, r.Body["message"])
		}
	}

	// Unlabeled workloads escape the policy entirely by design (B4, B12.2): namespace RBAC
	// is the boundary for other actors. The write-capable tenant is the precise oracle: a
	// non-controller with real Pod write permission, whose shape-non-compliant unlabeled
	// workload must be admitted untouched.
	unlabeled := obj{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": obj{"name": "vap-unlabeled", "namespace": managedNamespace},
		"spec": obj{
			"serviceAccountName": "default",
			"containers":         []obj{{"name": "c", "image": "registry.example.com/unclean:latest"}},
		},
	}
	ru := tenant("POST", "/api/v1/namespaces/"+managedNamespace+"/pods?dryRun=All", jsonStrict, unlabeled)
	write(obj{"control": "unlabeled", "code": ru.Code, "message": ru.Body["message"]})
	if ru.Code != 201 {
		t.Errorf("unlabeled pod affected by policy: HTTP %d: %v", ru.Code, ru.Body["message"])
	}

	// Partial labeling: the run-id label alone triggers the policy; operation-id presence
	// is enforced inside it. The actor is the controller, so authorship passes and the
	// denial is attributable to the label dimension exactly.
	partial := testenv.CloneObj(unlabeled)
	partial["metadata"].(obj)["name"] = "vap-partial-label"
	partial["metadata"].(obj)["labels"] = obj{runLabel: runLabelV}
	rp := create(partial)
	write(obj{"control": "partial-label", "code": rp.Code, "message": rp.Body["message"]})
	if rp.Code != 422 {
		t.Errorf("run-labeled non-compliant pod admitted: HTTP %d", rp.Code)
	}
	if !strings.Contains(fmt.Sprint(rp.Body["message"]), denyRunLabelsMsg) {
		t.Errorf("partial-label denial does not carry the label dimension: %v", rp.Body["message"])
	}

	testBoundaryEvidence(t, admin, controller, write)
	testAuthorshipEvidence(t, controller, tenant, jobController, kubeManager, preJob.Body, write)

	// Removing the binding removes the block: the previously denied workload is admitted.
	del := admin("DELETE", "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/"+policyVAP, jsonStrict, nil)
	write(obj{"control": "unbind", "code": del.Code})
	if del.Code != 200 {
		t.Fatalf("remove binding: HTTP %d", del.Code)
	}
	err = wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
		r := create(activation)
		write(obj{"control": "post-unbind", "code": r.Code})
		return r.Code == 201, nil
	})
	testenv.Check(t, err)
	testenv.Check(t, out.Sync())
}

// testBoundaryEvidence proves the corrected admission boundary of B10 with real objects:
// the exact controller identity cannot create an unlabeled workload, and the controller
// cannot delete foreign objects — while compliant labeled controller workloads admit,
// run-owned deletes succeed, and other actors stay outside the delete control. The
// label-shedding dimension of B10.2/B12.4 lives in testAuthorshipEvidence, because under
// B12 its precise actor is the non-controller. Every case lands as a named row in the raw
// jsonl evidence.
func testBoundaryEvidence(t *testing.T, admin, controller testenv.Caller, write func(obj)) {
	t.Helper()
	podPath := "/api/v1/namespaces/" + managedNamespace + "/pods"
	row := func(name string, r testenv.Reply) {
		write(obj{"family": "boundary", "case": name, "code": r.Code, "message": r.Body["message"]})
	}
	deny := func(name string, r testenv.Reply, policy, message string) {
		row(name, r)
		text := fmt.Sprint(r.Body["message"])
		if r.Code != 422 {
			t.Errorf("%s: HTTP %d, want 422: %v", name, r.Code, r.Body["message"])
		}
		if !strings.Contains(text, policy) {
			t.Errorf("%s: denial does not name policy %s: %v", name, policy, text)
		}
		if !strings.Contains(text, message) {
			t.Errorf("%s: denial message %q does not carry dimension %q", name, text, message)
		}
	}

	// The controller cannot escape the boundary by omitting run labels (B10.3): the
	// create is in scope through the actor clause, and the missing-labels dimension
	// denies it.
	bare := obj{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": obj{"name": "vap-boundary-bare", "namespace": managedNamespace},
		"spec":     obj{"containers": []obj{{"name": "c", "image": "registry.example.com/unclean:latest"}}},
	}
	deny("unlabeled-controller-create", controller("POST", podPath, jsonStrict, bare), policyVAP, denyRunLabelsMsg)

	// A compliant labeled controller-created workload is admitted (B10.3) and later
	// serves as the run-owned deletion fixture. The job row is the same positive control
	// for the second matched kind.
	ro := controller("POST", podPath, jsonStrict, compliantPod("vap-boundary-owned", runnerConn, false))
	row("labeled-controller-create", ro)
	if ro.Code != 201 {
		t.Fatalf("labeled-controller-create: HTTP %d, want 201: %v", ro.Code, ro.Body["message"])
	}
	jobPath := "/apis/batch/v1/namespaces/" + managedNamespace + "/jobs"
	rj := controller("POST", jobPath+"?dryRun=All", jsonStrict, compliantJob("vap-boundary-owned-job", runnerConn, false))
	row("labeled-controller-create-job", rj)
	if rj.Code != 201 {
		t.Errorf("labeled-controller-create-job: HTTP %d, want 201: %v", rj.Code, rj.Body["message"])
	}

	// The deletion boundary (B10.6): the controller may delete only run-labeled objects.
	// The foreign object is unlabeled and admin-created — outside the create/update
	// policy scope — so its persistence is not in question; only its deletion is.
	foreign := obj{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": obj{"name": "vap-boundary-foreign", "namespace": managedNamespace},
		"spec":     obj{"containers": []obj{{"name": "c", "image": "registry.example.com/unclean:latest"}}},
	}
	rf := admin("POST", podPath, jsonStrict, foreign)
	if rf.Code != 201 {
		t.Fatalf("foreign fixture create: HTTP %d: %v", rf.Code, rf.Body["message"])
	}
	deleteActivation := testenv.Reply{}
	err := wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
		r := controller("DELETE", podPath+"/vap-boundary-foreign?dryRun=All", jsonStrict, nil)
		deleteActivation = r
		return r.Code == 422 && strings.Contains(fmt.Sprint(r.Body["message"]), deletePolicyVAP), nil
	})
	testenv.Check(t, err)
	row("delete-activation", deleteActivation)
	deny("foreign-delete-controller", controller("DELETE", podPath+"/vap-boundary-foreign?dryRun=All", jsonStrict, nil), deletePolicyVAP, denyDeleteMsg)
	rd := controller("DELETE", podPath+"/vap-boundary-owned", jsonStrict, nil)
	row("run-owned-delete", rd)
	if rd.Code != 200 {
		t.Errorf("run-owned-delete: HTTP %d, want 200: %v", rd.Code, rd.Body["message"])
	}

	ra := admin("DELETE", podPath+"/vap-boundary-foreign", jsonStrict, nil)
	row("foreign-delete-admin", ra)
	if ra.Code != 200 {
		t.Errorf("foreign-delete-admin: HTTP %d, want 200: the delete control must not restrict other actors", ra.Code)
	}
}

// testAuthorshipEvidence proves the B12 run-label authorship reservation against the real
// apiserver. The oracle actor is the write-capable tenant: a non-controller holding real
// Pod/Job write permission in the managed namespace, exactly the adoption-forgery actor of
// review finding F-B. Every CREATE or UPDATE whose new or old object carries the run label
// must be denied for this actor — even when the object is fully shape-compliant, because
// shape compliance does not save a non-controller request (B12.1). Label removal is denied
// through the old-object clause (B12.4), and label stamping of a tenant-owned unlabeled
// object through the new-object clause. The amended rows also prove the Pod-only
// job-controller exemptions and template-label closure. Every denial is exact: HTTP 422
// naming the policy and the responsible dimension.
func testAuthorshipEvidence(t *testing.T, controller, tenant, jobController, kubeManager testenv.Caller, templateOnlyJob obj, write func(obj)) {
	t.Helper()
	podPath := "/api/v1/namespaces/" + managedNamespace + "/pods"
	jobPath := "/apis/batch/v1/namespaces/" + managedNamespace + "/jobs"
	row := func(name string, r testenv.Reply) {
		write(obj{"family": "authorship", "case": name, "code": r.Code, "message": r.Body["message"]})
	}
	denyExact := func(name string, r testenv.Reply, message string) {
		row(name, r)
		text := fmt.Sprint(r.Body["message"])
		if r.Code != 422 {
			t.Errorf("%s: HTTP %d, want 422: %v", name, r.Code, r.Body["message"])
		}
		if !strings.Contains(text, policyVAP) {
			t.Errorf("%s: denial does not name policy %s: %v", name, policyVAP, text)
		}
		if !strings.Contains(text, message) {
			t.Errorf("%s: denial message %q does not carry dimension %q", name, text, message)
		}
	}
	deny := func(name string, r testenv.Reply) {
		denyExact(name, r, denyAuthorshipMsg)
	}
	admit := func(name string, r testenv.Reply, want int) {
		row(name, r)
		if r.Code != want {
			t.Errorf("%s: HTTP %d, want %d: %v", name, r.Code, want, r.Body["message"])
		}
	}
	annotate := func(live obj, key string) {
		meta, _ := live["metadata"].(obj)
		annotations, _ := meta["annotations"].(obj)
		if annotations == nil {
			annotations = obj{}
			meta["annotations"] = annotations
		}
		annotations[key] = "x"
	}

	// Exact denial: fully compliant labeled creates carrying correct run and operation
	// labels — the adoption-forgery pre-create of F-B.
	deny("tenant-create-compliant-pod", tenant("POST", podPath+"?dryRun=All", jsonStrict, compliantPod("vap-auth-tcreate-pod", runnerConn, false)))
	deny("tenant-create-compliant-job", tenant("POST", jobPath+"?dryRun=All", jsonStrict, compliantJob("vap-auth-tcreate-job", runnerConn, false)))

	// B12.6: the two control-plane identities may author compliant run-labeled Pods.
	// The real create gives the PATCH-as-UPDATE row a live object, matching the writes
	// the cluster job controller makes.
	jcCreate := jobController("POST", podPath, jsonStrict, compliantPod("vap-auth-jc-create-pod", runnerConn, false))
	admit("job-controller-create-compliant-pod", jcCreate, 201)
	if jcCreate.Code == 201 {
		patch := obj{"metadata": obj{"annotations": obj{"job-controller-note": "x"}}}
		admit("job-controller-update-compliant-pod", jobController("PATCH", podPath+"/vap-auth-jc-create-pod", "application/merge-patch+json", patch), 200)
	}
	kcmCreate := kubeManager("POST", podPath, jsonStrict, compliantPod("vap-auth-kcm-create-pod", runnerConn, false))
	admit("kube-controller-manager-create-compliant-pod", kcmCreate, 201)
	if kcmCreate.Code == 201 {
		patch := obj{"metadata": obj{"annotations": obj{"kube-controller-manager-note": "x"}}}
		admit("kube-controller-manager-update-compliant-pod", kubeManager("PATCH", podPath+"/vap-auth-kcm-create-pod", "application/merge-patch+json", patch), 200)
	}

	// Jobs receive no exemption: the job-controller identity remains a non-controller
	// author for them, and shape violations still bind the exempt Pod authors.
	deny("job-controller-create-compliant-job", jobController("POST", jobPath+"?dryRun=All", jsonStrict, compliantJob("vap-auth-jc-create-job", runnerConn, false)))
	shapeViolation := compliantPod("vap-auth-jc-shape-pod", runnerConn, false)
	podSpecOf(shapeViolation)["serviceAccountName"] = "default"
	denyExact("job-controller-shape-violating-pod", jobController("POST", podPath+"?dryRun=All", jsonStrict, shapeViolation), "runner serviceAccountName must name an approved runner ServiceAccount")

	// B12.7: a Job whose run-id appears only in the pod template is still run-labeled.
	// A non-controller cannot launder exempt run-labeled Pods through it.
	laundered := compliantJob("vap-auth-template-only-job", runnerConn, false)
	delete(laundered["metadata"].(obj)["labels"].(obj), runLabel)
	requireTemplateOnlyRunLabel(t, laundered)
	deny("tenant-create-template-labeled-job", tenant("POST", jobPath+"?dryRun=All", jsonStrict, laundered))

	// Exact denial: mutation of a labeled object that keeps both labels and stays fully
	// compliant — only the actor dimension fails. The fixture POST response is the live
	// object and carries the resourceVersion the update needs.
	fixture := controller("POST", podPath, jsonStrict, compliantPod("vap-auth-update", runnerConn, false))
	if fixture.Code != 201 {
		t.Fatalf("update fixture create: HTTP %d: %v", fixture.Code, fixture.Body["message"])
	}
	live := fixture.Body
	annotate(live, "tenant-note")
	deny("tenant-update-labeled", tenant("PUT", podPath+"/vap-auth-update", jsonStrict, live))

	// The unrelated-field Job update uses the pre-policy fixture whose run-id exists only
	// in the pod template. Template immutability means the new object carries it too;
	// metadata absence is the strongest UPDATE closure evidence the API permits.
	liveJob := templateOnlyJob
	annotate(liveJob, "tenant-note")
	deny("tenant-update-template-labeled-job", tenant("PUT", jobPath+"/vap-auth-update-template-only-job", jsonStrict, liveJob))

	// Exact denial: label removal. The old object carries the run label, so the update is
	// a non-controller write of a run-labeled object whatever the new object looks like
	// (B12.4). The pod update sheds run-id, the job update sheds operation-id.
	relabel := func(name, path, objectName, label string, workload obj) {
		fixture := controller("POST", path, jsonStrict, workload)
		if fixture.Code != 201 {
			t.Fatalf("%s fixture create: HTTP %d: %v", name, fixture.Code, fixture.Body["message"])
		}
		live := fixture.Body
		labels, _ := live["metadata"].(obj)["labels"].(obj)
		delete(labels, label)
		deny(name, tenant("PUT", path+"/"+objectName, jsonStrict, live))
	}
	relabel("tenant-label-removal-pod", podPath, "vap-auth-relabel-pod", runLabel, compliantPod("vap-auth-relabel-pod", runnerConn, false))
	relabel("tenant-label-removal-job", jobPath, "vap-auth-relabel-job", opLabel, compliantJob("vap-auth-relabel-job", runnerConn, false))

	// Exact denial: label stamping. The tenant owns a compliant-spec but unlabeled pod —
	// admitted out of scope because it carries no run label — and stamps a victim run's
	// labels onto it in one UPDATE: the F-D cleanup-verification DoS primitive, closed on
	// the new-object clause.
	stamped := compliantPod("vap-auth-stamp", runnerConn, false)
	delete(stamped["metadata"].(obj), "labels")
	sc := tenant("POST", podPath, jsonStrict, stamped)
	row("tenant-create-unlabeled-compliant-spec", sc)
	if sc.Code != 201 {
		t.Fatalf("stamping fixture create: HTTP %d: %v", sc.Code, sc.Body["message"])
	}
	owned := sc.Body
	owned["metadata"].(obj)["labels"] = runLabels()
	deny("tenant-label-stamping", tenant("PUT", podPath+"/vap-auth-stamp", jsonStrict, owned))
}
