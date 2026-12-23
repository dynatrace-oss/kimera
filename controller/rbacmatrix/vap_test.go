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
	denyRunLabelsMsg = "run workloads must carry the run-id and operation-id labels"
	denyDeleteMsg    = "the controller may delete only run-labeled pods and jobs"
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
	installArtifacts(t, admin, write)

	user, err := env.AddUser(envtest.User{Name: controllerUser}, nil)
	testenv.Check(t, err)
	controller := testenv.APIClient(t, user.Config())

	create := func(workload obj) testenv.Reply {
		kind, _ := workload["kind"].(string)
		if kind == "Job" {
			return admin("POST", "/apis/batch/v1/namespaces/"+managedNamespace+"/jobs?dryRun=All", jsonStrict, workload)
		}
		return admin("POST", "/api/v1/namespaces/"+managedNamespace+"/pods?dryRun=All", jsonStrict, workload)
	}

	// Activation probe: a violating labeled job must be denied once the binding is live.
	activation := freshWorkload("Job", "vap-activation")
	podSpecOf(activation)["template"].(obj)["spec"].(obj)["serviceAccountName"] = "default"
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

	// Unlabeled workloads escape the policy entirely by design (B4): namespace RBAC is
	// the boundary for other actors.
	unlabeled := obj{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": obj{"name": "vap-unlabeled", "namespace": managedNamespace},
		"spec": obj{
			"serviceAccountName": "default",
			"containers":         []obj{{"name": "c", "image": "registry.example.com/unclean:latest"}},
		},
	}
	ru := create(unlabeled)
	write(obj{"control": "unlabeled", "code": ru.Code, "message": ru.Body["message"]})
	if ru.Code != 201 {
		t.Errorf("unlabeled pod affected by policy: HTTP %d: %v", ru.Code, ru.Body["message"])
	}

	// Partial labeling: the run-id label alone triggers the policy; operation-id presence
	// is enforced inside it.
	partial := testenv.CloneObj(unlabeled)
	partial["metadata"].(obj)["name"] = "vap-partial-label"
	partial["metadata"].(obj)["labels"] = obj{runLabel: runLabelV}
	rp := create(partial)
	write(obj{"control": "partial-label", "code": rp.Code, "message": rp.Body["message"]})
	if rp.Code != 422 {
		t.Errorf("run-labeled non-compliant pod admitted: HTTP %d", rp.Code)
	}

	testBoundaryEvidence(t, admin, controller, write)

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
// the exact controller identity cannot create an unlabeled workload, run labels cannot be
// shed through update, and the controller cannot delete foreign objects — while compliant
// labeled controller workloads admit, run-owned deletes succeed, and other actors stay
// outside the delete control. Every case lands as a named row in the raw jsonl evidence.
func testBoundaryEvidence(t *testing.T, admin, controller testenv.Caller, write func(obj)) {
	t.Helper()
	podPath := "/api/v1/namespaces/" + managedNamespace + "/pods"
	jobPath := "/apis/batch/v1/namespaces/" + managedNamespace + "/jobs"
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

	// Activation of the deletion control: the activation probe of the main policy does
	// not prove this binding live, so a dry-run delete poll does. Dry run exercises the
	// admission chain without mutating the probe object.
	probeDel := obj{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": obj{"name": "vap-deleteprobe", "namespace": managedNamespace},
		"spec":     obj{"containers": []obj{{"name": "c", "image": "registry.example.com/unclean:latest"}}},
	}
	rp := admin("POST", podPath, jsonStrict, probeDel)
	if rp.Code != 201 {
		t.Fatalf("delete-probe fixture create: HTTP %d: %v", rp.Code, rp.Body["message"])
	}
	err := wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
		r := controller("DELETE", podPath+"/vap-deleteprobe?dryRun=All", jsonStrict, nil)
		write(obj{"control": "delete-activation", "code": r.Code, "message": r.Body["message"]})
		return r.Code == 422 && strings.Contains(fmt.Sprint(r.Body["message"]), policyDelete), nil
	})
	testenv.Check(t, err)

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
	// serves as the run-owned deletion fixture.
	ro := controller("POST", podPath, jsonStrict, compliantPod("vap-boundary-owned", runnerConn, false))
	row("labeled-controller-create", ro)
	if ro.Code != 201 {
		t.Fatalf("labeled-controller-create: HTTP %d, want 201: %v", ro.Code, ro.Body["message"])
	}

	// Label removal on UPDATE is denied through the old-object scope clause (B10.2):
	// the pod update sheds run-id, the job update sheds operation-id. The updates run
	// as admin — the controller carries no pod or job update verb at all — because the
	// scope clause under test is the label path, not the actor path.
	rc := admin("POST", podPath, jsonStrict, compliantPod("vap-boundary-relabel", runnerConn, false))
	if rc.Code != 201 {
		t.Fatalf("relabel fixture create: HTTP %d: %v", rc.Code, rc.Body["message"])
	}
	gp := admin("GET", podPath+"/vap-boundary-relabel", jsonStrict, nil)
	if gp.Code != 200 {
		t.Fatalf("relabel fixture get: HTTP %d", gp.Code)
	}
	livePod := gp.Body
	podLabels, _ := livePod["metadata"].(obj)["labels"].(obj)
	delete(podLabels, runLabel)
	deny("run-label-removal", admin("PUT", podPath+"/vap-boundary-relabel", jsonStrict, livePod), policyVAP, denyRunLabelsMsg)

	rj := admin("POST", jobPath, jsonStrict, compliantJob("vap-boundary-relabel-job", runnerConn, false))
	if rj.Code != 201 {
		t.Fatalf("relabel job fixture create: HTTP %d: %v", rj.Code, rj.Body["message"])
	}
	gj := admin("GET", jobPath+"/vap-boundary-relabel-job", jsonStrict, nil)
	if gj.Code != 200 {
		t.Fatalf("relabel job fixture get: HTTP %d", gj.Code)
	}
	liveJob := gj.Body
	jobLabels, _ := liveJob["metadata"].(obj)["labels"].(obj)
	delete(jobLabels, opLabel)
	deny("operation-label-removal", admin("PUT", jobPath+"/vap-boundary-relabel-job", jsonStrict, liveJob), policyVAP, denyRunLabelsMsg)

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
	deny("foreign-delete-controller", controller("DELETE", podPath+"/vap-boundary-foreign", jsonStrict, nil), policyDelete, denyDeleteMsg)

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
