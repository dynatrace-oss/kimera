//go:build envtest

package rbacmatrix

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

// TestRBACEnforcement installs the checked-in RBAC artifacts verbatim on a real apiserver
// and probes every matrix row as the exact ServiceAccount identities, positive and
// negative, plus the frozen hard-denial set and the arbitrary-namespace confinement of the
// acceptance text. Runs at both pinned minors; missing assets are a hard failure.
func TestRBACEnforcement(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			runEnforcement(t, version)
		})
	}
}

// groupVersions pins the API version per group for probe path construction. RBAC rules
// are versionless; the probe hits exactly one serving version per group.
var groupVersions = map[string]string{
	"":                             "v1",
	"apps":                         "v1",
	"batch":                        "v1",
	"coordination.k8s.io":          "v1",
	"authorization.k8s.io":         "v1",
	"authentication.k8s.io":        "v1",
	"networking.k8s.io":            "v1",
	"rbac.authorization.k8s.io":    "v1",
	"admissionregistration.k8s.io": "v1",
	"apiextensions.k8s.io":         "v1",
	"validation.kimera.dev":        "v1alpha1",
	"remediation.kimera.dev":       "v1alpha1",
	"evidence.kimera.dev":          "v1alpha1",
}

func apiPrefix(group string) string {
	if group == "" {
		return "/api/v1"
	}
	return "/apis/" + group + "/" + groupVersions[group]
}

// collectionPath builds the collection path for a resource, and objectPath the object or
// subresource path. resource may carry a subresource suffix (pods/log).
func collectionPath(group, resource, ns string) string {
	base := strings.Split(resource, "/")[0]
	prefix := apiPrefix(group)
	if ns != "" {
		return prefix + "/namespaces/" + ns + "/" + base
	}
	return prefix + "/" + base
}

func objectPath(group, resource, ns, name string) string {
	parts := strings.Split(resource, "/")
	path := collectionPath(group, resource, ns) + "/" + name
	if len(parts) > 1 {
		path += "/" + strings.Join(parts[1:], "/")
	}
	return path
}

type probeRow struct {
	Identity string `json:"identity"`
	Scope    string `json:"scope"`
	Verb     string `json:"verb"`
	Group    string `json:"group"`
	Resource string `json:"resource"`
	NS       string `json:"ns"`
	Positive bool   `json:"positive"`
}

// probe performs one RBAC probe: positive expects any non-403 non-5xx response
// (authorization precedes existence resolution, so permitted writes to missing objects
// surface as 404/422), negative expects exactly 403.
func probe(t *testing.T, clients map[string]testenv.Caller, row probeRow, write func(obj)) testenv.Reply {
	t.Helper()
	call, ok := clients[row.Identity]
	if !ok {
		t.Fatalf("no client for identity %s", row.Identity)
	}
	var r testenv.Reply
	name := "rbac-probe-x"
	collection := collectionPath(row.Group, row.Resource, row.NS)
	switch row.Verb {
	case "get":
		r = call("GET", objectPath(row.Group, row.Resource, row.NS, name), jsonStrict, nil)
	case "list":
		r = call("GET", collection, jsonStrict, nil)
	case "watch":
		r = call("GET", collection+"?watch=true&timeoutSeconds=1", jsonStrict, nil)
	case "create":
		body := createBodyFor(row.Group, row.Resource, row.NS)
		r = call("POST", collection+"?dryRun=All", jsonStrict, body)
	case "update":
		body := createBodyFor(row.Group, row.Resource, row.NS)
		r = call("PUT", objectPath(row.Group, row.Resource, row.NS, name)+"?dryRun=All", jsonStrict, body)
	case "patch":
		r = call("PATCH", objectPath(row.Group, row.Resource, row.NS, name)+"?dryRun=All", "application/merge-patch+json", obj{"metadata": obj{"labels": obj{"probe": "1"}}})
	case "delete":
		r = call("DELETE", objectPath(row.Group, row.Resource, row.NS, name), jsonStrict, nil)
	default:
		t.Fatalf("no probe strategy for verb %s", row.Verb)
	}
	out := obj{"row": row, "code": r.Code, "message": r.Body["message"]}
	write(out)
	if row.Positive {
		if r.Code == 403 || r.Code >= 500 {
			t.Errorf("positive %+v: HTTP %d message %v", row, r.Code, r.Body["message"])
		}
	} else if r.Code != 403 {
		t.Errorf("negative %+v: HTTP %d, want 403", row, r.Code)
	}
	return r
}

func installArtifacts(t *testing.T, admin testenv.Caller, write func(obj)) {
	t.Helper()
	for _, ns := range []string{operatorNamespace, managedNamespace, otherNamespace} {
		r := admin("POST", "/api/v1/namespaces", jsonStrict, obj{"apiVersion": "v1", "kind": "Namespace", "metadata": obj{"name": ns}})
		write(obj{"control": "namespace", "ns": ns, "code": r.Code})
		// A suite may pre-create the namespace to seed a pre-policy fixture.
		if r.Code != 201 && r.Code != 409 {
			t.Fatalf("create namespace %s: HTTP %d", ns, r.Code)
		}
	}
	root := testenv.RepoRoot(t)
	for _, dir := range []string{
		filepath.Join(root, "controller", "config", "rbac"),
		filepath.Join(root, "controller", "config", "admission"),
	} {
		entries, err := os.ReadDir(dir)
		testenv.Check(t, err)
		names := []string{}
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".yaml") && entry.Name() != "permission-matrix.yaml" {
				names = append(names, entry.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			testenv.Check(t, err)
			var document obj
			testenv.Check(t, yaml.Unmarshal(raw, &document))
			installObject(t, admin, document, name, write)
		}
	}
}

func installObject(t *testing.T, admin testenv.Caller, document obj, file string, write func(obj)) {
	t.Helper()
	kind, _ := document["kind"].(string)
	meta, _ := document["metadata"].(obj)
	ns, _ := meta["namespace"].(string)
	group := ""
	resource := ""
	switch kind {
	case "ServiceAccount":
		resource = "serviceaccounts"
	case "ClusterRole":
		group, resource = "rbac.authorization.k8s.io", "clusterroles"
	case "Role":
		group, resource = "rbac.authorization.k8s.io", "roles"
	case "ClusterRoleBinding":
		group, resource = "rbac.authorization.k8s.io", "clusterrolebindings"
	case "RoleBinding":
		group, resource = "rbac.authorization.k8s.io", "rolebindings"
	case "NetworkPolicy":
		group, resource = "networking.k8s.io", "networkpolicies"
	case "ValidatingAdmissionPolicy":
		group, resource = "admissionregistration.k8s.io", "validatingadmissionpolicies"
	case "ValidatingAdmissionPolicyBinding":
		group, resource = "admissionregistration.k8s.io", "validatingadmissionpolicybindings"
	default:
		t.Fatalf("no install path for kind %s (%s)", kind, file)
	}
	path := collectionPath(group, resource, ns)
	r := admin("POST", path, jsonStrict, document)
	write(obj{"control": "install", "file": file, "kind": kind, "code": r.Code, "message": r.Body["message"]})
	if r.Code != 201 {
		t.Fatalf("install %s: HTTP %d: %v", file, r.Code, r.Body["message"])
	}
}

// matrixShape is the generic parse of permission-matrix.yaml the probes are derived from.
// The test owns an independent parse rather than trusting the generator library.
type matrixShape struct {
	Controller struct {
		Roles []struct {
			Name  string `yaml:"name"`
			Scope string `yaml:"scope"`
			Rules []struct {
				Concern   string   `yaml:"concern"`
				APIGroups []string `yaml:"apiGroups"`
				Resources []string `yaml:"resources"`
				Verbs     []string `yaml:"verbs"`
			} `yaml:"rules"`
		} `yaml:"roles"`
	} `yaml:"controller"`
	Revoker struct {
		Roles []struct {
			Name  string `yaml:"name"`
			Scope string `yaml:"scope"`
			Rules []struct {
				APIGroups []string `yaml:"apiGroups"`
				Resources []string `yaml:"resources"`
				Verbs     []string `yaml:"verbs"`
			} `yaml:"rules"`
		} `yaml:"roles"`
	} `yaml:"revoker"`
	Runners []struct {
		Class     string `yaml:"class"`
		APIAccess string `yaml:"apiAccess"`
		Roles     []struct {
			Name  string `yaml:"name"`
			Rules []struct {
				APIGroups []string `yaml:"apiGroups"`
				Resources []string `yaml:"resources"`
				Verbs     []string `yaml:"verbs"`
			} `yaml:"rules"`
		} `yaml:"roles"`
	} `yaml:"runners"`
}

func loadMatrix(t *testing.T) matrixShape {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(testenv.RepoRoot(t), "controller", "config", "rbac", "permission-matrix.yaml"))
	testenv.Check(t, err)
	var matrix matrixShape
	testenv.Check(t, yaml.Unmarshal(raw, &matrix))
	return matrix
}

func scopeNamespace(scope string) string {
	switch scope {
	case "cluster":
		return ""
	case "operator-namespace":
		return operatorNamespace
	case "managed-namespaces":
		return managedNamespace
	}
	return ""
}

var negativeVerbUniverse = []string{"update", "patch", "delete", "create", "get", "list", "watch"}

func runEnforcement(t *testing.T, version string) {
	t.Helper()
	env, admin := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
	dir := filepath.Join(testenv.RepoRoot(t), "tmp", "rbacmatrix-runs")
	testenv.Check(t, os.MkdirAll(dir, 0o755))
	out, err := os.CreateTemp(dir, fmt.Sprintf("rbac-v%s-*.jsonl", version))
	testenv.Check(t, err)
	write := func(row obj) {
		if err := json.NewEncoder(out).Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { testenv.Check(t, out.Close()) })
	t.Log("raw:", out.Name())

	build := admin("GET", "/version", jsonStrict, nil)
	write(obj{"control": "server", "version": version, "response": build})
	if build.Code != 200 || build.Body["gitVersion"] != "v"+version {
		t.Fatalf("unexpected server version: %v", build.Body["gitVersion"])
	}

	installArtifacts(t, admin, write)

	clients := map[string]testenv.Caller{"admin": admin}
	var controllerCfg *rest.Config
	identities := map[string]string{
		"controller":         "system:serviceaccount:" + operatorNamespace + ":" + controllerSA,
		"revoker":            "system:serviceaccount:" + operatorNamespace + ":" + revokerSA,
		"api-observer":       "system:serviceaccount:" + managedNamespace + ":" + runnerAPI,
		"connectivity-probe": "system:serviceaccount:" + managedNamespace + ":" + runnerConn,
		"boundary-probe":     "system:serviceaccount:" + managedNamespace + ":" + runnerBound,
		"measurement":        "system:serviceaccount:" + managedNamespace + ":" + runnerMeasure,
	}
	for key, username := range identities {
		user, err := env.AddUser(envtest.User{Name: username}, nil)
		testenv.Check(t, err)
		if key == "controller" {
			controllerCfg = user.Config()
		}
		clients[key] = testenv.APIClient(t, user.Config())
		// Authentication smoke: an always-denied cluster read proves the exact identity
		// string the apiserver authorizes. The probe is cluster-wide secret listing — a
		// frozen hard denial for every matrix identity — so it stays denied even as
		// legitimate cluster reads join the matrix. Test correction named in the report:
		// the probe was namespace listing before the namespaces-read amendment.
		r := clients[key]("GET", "/api/v1/secrets", jsonStrict, nil)
		write(obj{"control": "identity", "identity": key, "username": username, "code": r.Code, "message": r.Body["message"]})
		if r.Code != 403 || !strings.Contains(fmt.Sprint(r.Body["message"]), username) {
			t.Errorf("identity %s smoke: HTTP %d message %v", key, r.Code, r.Body["message"])
		}
	}

	matrix := loadMatrix(t)

	// Operator-namespace verb grants per group/resource: the cross-namespace probes must
	// distinguish leakage from legitimate overlap. A managed-scope operation that the
	// operator role also grants in the operator namespace is not evidence of leakage.
	operatorVerbs := map[string]map[string]bool{}
	for _, role := range matrix.Controller.Roles {
		if role.Scope != "operator-namespace" {
			continue
		}
		for _, rule := range role.Rules {
			for _, group := range rule.APIGroups {
				for _, resource := range rule.Resources {
					key := group + "/" + resource
					if operatorVerbs[key] == nil {
						operatorVerbs[key] = map[string]bool{}
					}
					for _, verb := range rule.Verbs {
						operatorVerbs[key][verb] = true
					}
				}
			}
		}
	}

	// Negative probes must use the union of every controller rule for the same scope and
	// resource. Separate concern rows may deliberately overlap, as the finalizer main-resource
	// grant does with the ordinary ValidationRun read row.
	controllerGrants := map[string]map[string]bool{}
	for _, role := range matrix.Controller.Roles {
		for _, rule := range role.Rules {
			for _, group := range rule.APIGroups {
				for _, resource := range rule.Resources {
					key := role.Scope + "\x00" + group + "/" + resource
					if controllerGrants[key] == nil {
						controllerGrants[key] = map[string]bool{}
					}
					for _, verb := range rule.Verbs {
						controllerGrants[key][verb] = true
					}
				}
			}
		}
	}

	// Matrix-derived positive and negative probes for the controller identity.
	for _, role := range matrix.Controller.Roles {
		ns := scopeNamespace(role.Scope)
		for _, rule := range role.Rules {
			for _, group := range rule.APIGroups {
				for _, resource := range rule.Resources {
					granted := map[string]bool{}
					for _, verb := range rule.Verbs {
						granted[verb] = true
						probe(t, clients, probeRow{Identity: "controller", Scope: role.Scope, Verb: verb, Group: group, Resource: resource, NS: ns, Positive: true}, write)
					}
					for _, candidate := range negativeVerbUniverse {
						if !controllerGrants[role.Scope+"\x00"+group+"/"+resource][candidate] {
							probe(t, clients, probeRow{Identity: "controller", Scope: role.Scope, Verb: candidate, Group: group, Resource: resource, NS: ns, Positive: false}, write)
							break
						}
					}
					if role.Scope == "managed-namespaces" {
						probe(t, clients, probeRow{Identity: "controller", Scope: role.Scope + "-cross", Verb: rule.Verbs[0], Group: group, Resource: resource, NS: otherNamespace, Positive: false}, write)
						// In the operator namespace the correct negative probe is a verb the
						// managed role grants but the operator role does not: everything else
						// is legitimately granted there and a 403 expectation would be false.
						for _, verb := range rule.Verbs {
							if !operatorVerbs[group+"/"+resource][verb] {
								probe(t, clients, probeRow{Identity: "controller", Scope: role.Scope + "-cross", Verb: verb, Group: group, Resource: resource, NS: operatorNamespace, Positive: false}, write)
								break
							}
						}
					}
				}
			}
		}
	}

	// Matrix-derived probes for the revoker identity.
	for _, role := range matrix.Revoker.Roles {
		for _, rule := range role.Rules {
			for _, group := range rule.APIGroups {
				for _, resource := range rule.Resources {
					granted := map[string]bool{}
					for _, verb := range rule.Verbs {
						granted[verb] = true
						probe(t, clients, probeRow{Identity: "revoker", Scope: role.Scope, Verb: verb, Group: group, Resource: resource, Positive: true}, write)
					}
					for _, candidate := range negativeVerbUniverse {
						if !granted[candidate] {
							probe(t, clients, probeRow{Identity: "revoker", Scope: role.Scope, Verb: candidate, Group: group, Resource: resource, Positive: false}, write)
							break
						}
					}
				}
			}
		}
	}

	// Matrix-derived probes for runner identities in the managed namespace.
	for _, runner := range matrix.Runners {
		for _, role := range runner.Roles {
			for _, rule := range role.Rules {
				for _, group := range rule.APIGroups {
					for _, resource := range rule.Resources {
						granted := map[string]bool{}
						for _, verb := range rule.Verbs {
							granted[verb] = true
							probe(t, clients, probeRow{Identity: runner.Class, Scope: "managed-namespaces", Verb: verb, Group: group, Resource: resource, NS: managedNamespace, Positive: true}, write)
						}
						for _, candidate := range negativeVerbUniverse {
							if !granted[candidate] {
								probe(t, clients, probeRow{Identity: runner.Class, Scope: "managed-namespaces", Verb: candidate, Group: group, Resource: resource, NS: managedNamespace, Positive: false}, write)
								break
							}
						}
						probe(t, clients, probeRow{Identity: runner.Class, Scope: "cross-namespace", Verb: rule.Verbs[0], Group: group, Resource: resource, NS: otherNamespace, Positive: false}, write)
					}
				}
			}
		}
	}

	testRunnerConfinement(t, clients, write)
	testHardDenials(t, clients, controllerCfg, write)
	testSSARPreflight(t, clients, write)
	testenv.Check(t, out.Sync())
}

// testRunnerConfinement proves acceptance line 2: each runner can perform only the
// approved operation in the approved namespace. Zero-API runners are denied even reads;
// the read-only runner cannot write, cannot watch and cannot leave the namespace.
func testRunnerConfinement(t *testing.T, clients map[string]testenv.Caller, write func(obj)) {
	t.Helper()
	for _, class := range []string{"connectivity-probe", "boundary-probe", "measurement"} {
		for _, row := range []probeRow{
			{Identity: class, Verb: "get", Group: "", Resource: "pods", NS: managedNamespace},
			{Identity: class, Verb: "list", Group: "apps", Resource: "deployments", NS: managedNamespace},
			{Identity: class, Verb: "list", Group: "", Resource: "configmaps", NS: managedNamespace},
		} {
			probe(t, clients, row, write)
		}
	}
	observerRows := []probeRow{
		{Identity: "api-observer", Verb: "create", Group: "apps", Resource: "deployments", NS: managedNamespace},
		{Identity: "api-observer", Verb: "watch", Group: "", Resource: "pods", NS: managedNamespace},
		{Identity: "api-observer", Verb: "delete", Group: "", Resource: "services", NS: managedNamespace},
		{Identity: "api-observer", Verb: "get", Group: "", Resource: "secrets", NS: managedNamespace},
		{Identity: "api-observer", Verb: "list", Group: "", Resource: "secrets", NS: managedNamespace},
		{Identity: "api-observer", Verb: "get", Group: "", Resource: "pods", NS: operatorNamespace},
		{Identity: "api-observer", Verb: "list", Group: "validation.kimera.dev", Resource: "validationruns", NS: operatorNamespace},
	}
	for _, row := range observerRows {
		probe(t, clients, row, write)
	}
	// The revoker identity creates ApprovalNonce revocation records and nothing broader:
	// even reads of its own resource are outside the grant.
	for _, row := range []probeRow{
		{Identity: "revoker", Verb: "get", Group: "validation.kimera.dev", Resource: "approvalnonces"},
		{Identity: "revoker", Verb: "list", Group: "validation.kimera.dev", Resource: "approvalnonces"},
		{Identity: "revoker", Verb: "create", Group: "", Resource: "pods", NS: managedNamespace},
	} {
		probe(t, clients, row, write)
	}
}

// testHardDenials proves the frozen negative set against the controller identity on the
// real apiserver: privilege-escalating RBAC, secret reads, token creation, impersonation,
// node mutation and webhook/CRD mutation are all 403.
func testHardDenials(t *testing.T, clients map[string]testenv.Caller, controllerCfg *rest.Config, write func(obj)) {
	t.Helper()
	rows := []probeRow{
		{Identity: "controller", Verb: "list", Group: "", Resource: "secrets", NS: managedNamespace},
		{Identity: "controller", Verb: "list", Group: "", Resource: "secrets", NS: operatorNamespace},
		{Identity: "controller", Verb: "watch", Group: "", Resource: "secrets", NS: managedNamespace},
		{Identity: "controller", Verb: "watch", Group: "", Resource: "secrets", NS: operatorNamespace},
		{Identity: "controller", Verb: "create", Group: "rbac.authorization.k8s.io", Resource: "clusterroles"},
		{Identity: "controller", Verb: "create", Group: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"},
		{Identity: "controller", Verb: "create", Group: "rbac.authorization.k8s.io", Resource: "roles", NS: managedNamespace},
		{Identity: "controller", Verb: "create", Group: "rbac.authorization.k8s.io", Resource: "rolebindings", NS: managedNamespace},
		{Identity: "controller", Verb: "patch", Group: "", Resource: "nodes"},
		{Identity: "controller", Verb: "create", Group: "admissionregistration.k8s.io", Resource: "validatingwebhookconfigurations"},
		{Identity: "controller", Verb: "create", Group: "admissionregistration.k8s.io", Resource: "mutatingwebhookconfigurations"},
		{Identity: "controller", Verb: "create", Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"},
		{Identity: "controller", Verb: "create", Group: "", Resource: "serviceaccounts/token", NS: managedNamespace},
	}
	for _, row := range rows {
		probe(t, clients, row, write)
	}
	testImpersonation(t, controllerCfg, write)
}
