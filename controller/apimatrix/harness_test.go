//go:build envtest

package apimatrix

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

const (
	strictQuery   = "?fieldValidation=Strict&fieldManager=fixture"
	jsonType      = "application/json"
	policyName    = "lifecycle-api-strict.validation.kimera.dev"
	policyMessage = "Lifecycle API writes require fieldValidation=Strict"
	namespace     = "kimera-system"
)

// matrixVersions are the control-plane minors under test: the newest tested minor and the
// floor minor. Assets missing for either are a hard failure, never a skip.
var matrixVersions = []string{"1.35.0", "1.30.3"}

// archivePin reads the sha256 pin for the version's envtest archive from
// tools/go-archives.sha256, the single provisioning source (E1). A missing pin is a hard
// failure, never a skip.
func archivePin(t *testing.T, version, host string) string {
	t.Helper()
	name := fmt.Sprintf("envtest-v%s-%s.tar.gz", version, host)
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "tools", "go-archives.sha256"))
	check(t, err)
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == name {
			return fields[0]
		}
	}
	t.Fatalf("no envtest archive pin for %s in tools/go-archives.sha256", name)
	return ""
}

type obj = map[string]any

type reply struct {
	Code    int      `json:"code"`
	Warning []string `json:"warning"`
	Body    obj      `json:"body"`
}

type caller func(method, path, format string, body any) reply

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate fixture")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
}

// assetDir verifies and extracts the pinned envtest archive for version, returning the binary
// directory. Missing archive or pin is a hard failure.
func assetDir(t *testing.T, version string) string {
	t.Helper()
	host := runtime.GOOS + "-" + runtime.GOARCH
	pin := archivePin(t, version, host)
	archive := filepath.Join(repoRoot(t), "tmp", "go-checks", fmt.Sprintf("envtest-v%s-%s.tar.gz", version, host))
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatalf("missing envtest archive %s: provision per the track report: %v", archive, err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != pin {
		t.Fatalf("envtest archive %s sha256 mismatch", archive)
	}
	dir := t.TempDir()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	check(t, err)
	tr := tar.NewReader(zr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		check(t, err)
		target := filepath.Join(dir, filepath.FromSlash(header.Name))
		if !strings.HasPrefix(target, dir) {
			t.Fatalf("archive member escapes extraction dir: %s", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			check(t, os.MkdirAll(target, 0o755))
		case tar.TypeReg:
			check(t, os.MkdirAll(filepath.Dir(target), 0o755))
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(header.Mode)|0o111)
			check(t, err)
			_, copyErr := io.Copy(out, tr)
			check(t, out.Close())
			check(t, copyErr)
		default:
			t.Fatalf("unexpected archive member type %d: %s", header.Typeflag, header.Name)
		}
	}
	check(t, zr.Close())
	bindir := filepath.Join(dir, "controller-tools", "envtest")
	for _, binary := range []string{"kube-apiserver", "etcd", "kubectl"} {
		info, err := os.Stat(filepath.Join(bindir, binary))
		if err != nil || info.Mode()&0o111 == 0 {
			t.Fatalf("envtest binary %s missing or not executable for version %s", binary, version)
		}
	}
	return bindir
}

func startAPI(t *testing.T, version string) (*envtest.Environment, caller) {
	t.Helper()
	crds := filepath.Join(repoRoot(t), "controller", "config", "crd", "bases")
	return startAPIWithCRDs(t, version, []string{crds})
}

func startAPIWithCRDs(t *testing.T, version string, crdDirs []string) (*envtest.Environment, caller) {
	t.Helper()
	bindir := assetDir(t, version)
	// TEST_ASSET_* outranks an ambient KUBEBUILDER_ASSETS in envtest's resolution order;
	// without these pins the gate's exported assets silently replace the per-version binaries.
	for binary, envVar := range map[string]string{
		"kube-apiserver": "TEST_ASSET_KUBE_APISERVER",
		"etcd":           "TEST_ASSET_ETCD",
		"kubectl":        "TEST_ASSET_KUBECTL",
	} {
		t.Setenv(envVar, filepath.Join(bindir, binary))
	}
	env := &envtest.Environment{
		BinaryAssetsDirectory:    bindir,
		UseExistingCluster:       new(bool),
		ErrorIfCRDPathMissing:    len(crdDirs) > 0,
		CRDDirectoryPaths:        crdDirs,
		ControlPlaneStartTimeout: 60 * time.Second,
		ControlPlaneStopTimeout:  30 * time.Second,
	}
	env.ControlPlane.GetAPIServer().Configure().Set("advertise-address", "127.0.0.1")
	t.Setenv("KUBECONFIG", os.DevNull)
	t.Setenv("KUBEBUILDER_ATTACH_CONTROL_PLANE_OUTPUT", "false")
	cfg, err := env.Start()
	t.Cleanup(func() {
		if env.ControlPlane.APIServer.Authn == nil {
			env.ControlPlane.APIServer = nil
		}
		if err := env.Stop(); err != nil {
			t.Errorf("stop envtest: %v", err)
		}
	})
	check(t, err)
	return env, apiClient(t, cfg)
}

func apiClient(t *testing.T, cfg *rest.Config) caller {
	t.Helper()
	u, err := url.Parse(cfg.Host)
	check(t, err)
	if u.User != nil || u.Scheme != "https" || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatal("expected disposable loopback endpoint")
	}
	copy := *cfg
	copy.Timeout = 15 * time.Second
	client, err := rest.HTTPClientFor(&copy)
	check(t, err)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(client.CloseIdleConnections)
	return func(method, path, format string, body any) reply {
		t.Helper()
		var data []byte
		if body != nil {
			encoded, err := json.Marshal(body)
			check(t, err)
			data = encoded
		}
		req, err := http.NewRequestWithContext(t.Context(), method, strings.TrimRight(cfg.Host, "/")+path, bytes.NewReader(data))
		check(t, err)
		req.Header.Set("Accept", jsonType)
		req.Header.Set("Content-Type", format)
		res, err := client.Do(req)
		check(t, err)
		r := reply{Code: res.StatusCode, Warning: append([]string{}, res.Header.Values("Warning")...)}
		raw, readErr := io.ReadAll(res.Body)
		check(t, res.Body.Close())
		check(t, readErr)
		if err := json.Unmarshal(raw, &r.Body); err != nil {
			r.Body = obj{"decodeError": err.Error(), "raw": string(raw)}
		}
		return r
	}
}

func cloneObj(in obj) obj {
	data, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	var out obj
	if err := json.Unmarshal(data, &out); err != nil {
		panic(err)
	}
	return out
}

func hex64(c byte) string {
	return strings.Repeat(string(c), 64)
}

// kindUnderTest describes one of the seven kinds the matrix covers.
type kindUnderTest struct {
	Prefix  string
	Kind    string
	Group   string
	Plural  string
	Cluster bool
	Factory func(name string) obj
}

func collectionOf(k kindUnderTest) string {
	base := "/apis/" + k.Group + "/v1alpha1"
	if k.Cluster {
		return base + "/" + k.Plural
	}
	return base + "/namespaces/" + namespace + "/" + k.Plural
}

func validRecipeV1(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ValidationRecipe",
		"metadata": obj{"name": name},
		"spec": obj{
			"version":              "validation-recipe/v1",
			"preconditions":        []string{"namespace_exists", "workload_present"},
			"targetSelector":       obj{"namespaces": []string{"unguard"}},
			"risk":                 "read_only",
			"trustedOperation":     "assess_namespace",
			"expectedSignals":      []string{"namespace_assessed", "workload_observed"},
			"evidenceRequirements": []string{"observation_reference"},
			"cleanup":              "none",
			"requiredCapabilities": []string{"entity_topology"},
		},
	}
}

func validRecipeV2(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ValidationRecipe",
		"metadata": obj{"name": name},
		"spec": obj{
			"version":              "validation-recipe/v2",
			"preconditions":        []string{"namespace_exists", "workload_present"},
			"targetSelector":       obj{"namespaces": []string{"unguard"}},
			"risk":                 "mutating_bounded",
			"expectedSignals":      []string{"namespace_assessed", "workload_observed"},
			"evidenceRequirements": []string{"observation_reference", "bundle_reference"},
			"cleanup":              "rollback_full",
			"requiredCapabilities": []string{"entity_topology", "runtime_events"},
			"operations": []obj{{
				"type":       "mutate_deployment",
				"parameters": []obj{{"name": "container", "value": "adservice"}},
			}},
			"budgets": obj{"operations": 4, "mutations": 8, "wallClockSeconds": 600, "concurrency": 2},
		},
	}
}

func validRun(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ValidationRun",
		"metadata": obj{"name": name, "namespace": namespace, "labels": obj{"kimera.dev/target-namespace": "unguard"}},
		"spec": obj{
			"recipeRef":    "mutate-deployment-baseline",
			"recipeDigest": hex64('a'),
			"planDigest":   hex64('b'),
			"target": obj{"namespaces": []obj{{
				"name": "unguard",
				"workloads": []obj{{
					"kind": "Deployment", "name": "adservice",
					"uid": "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e",
				}},
			}}},
			"deadline": "2027-01-15T00:00:00Z",
		},
	}
}

func validApproval(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ValidationApproval",
		"metadata": obj{"name": name, "namespace": namespace},
		"spec": obj{
			"receipt": "eyJhbGciOiJFZERTQSJ9.eyJub25jZSI6IngifQ.zmFrZS1zaWduYXR1cmU",
		},
	}
}

func validNonceConsumed(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ApprovalNonce",
		"metadata": obj{"name": name},
		"spec": obj{
			"state":         "Consumed",
			"receiptDigest": hex64('c'),
			"keyId":         hex64('d'),
			"issuer":        "kimera-trust-bundle",
			"expiresAt":     "2027-01-15T01:00:00Z",
			"consumedBy":    "1b6c8d2e-4f5a-4b6c-9d7e-0f1a2b3c4d5e",
			"consumedAt":    "2027-01-15T00:30:00Z",
		},
	}
}

func validNonceRevoked(name string) obj {
	return obj{
		"apiVersion": "validation.kimera.dev/v1alpha1", "kind": "ApprovalNonce",
		"metadata": obj{"name": name},
		"spec": obj{
			"state":            "Revoked",
			"receiptDigest":    hex64('c'),
			"keyId":            hex64('d'),
			"issuer":           "kimera-trust-bundle",
			"expiresAt":        "2027-01-15T01:00:00Z",
			"revokedAt":        "2027-01-14T12:00:00Z",
			"revocationReason": "operator key rotation",
		},
	}
}

func validPlan(name string) obj {
	return obj{
		"apiVersion": "remediation.kimera.dev/v1alpha1", "kind": "RemediationPlan",
		"metadata": obj{"name": name, "namespace": namespace},
		"spec": obj{
			"targetRef":      obj{"apiVersion": "apps/v1", "kind": "Deployment", "name": "adservice", "namespace": "unguard"},
			"proposalDigest": hex64('9'),
			"changeSet": []obj{{"kind": "PatchDeployment",
				"parameters": []obj{{"name": "field", "value": "spec.template.spec.containers"}}}},
			"ownershipAnalysis":    []obj{{"path": "spec.template.spec.containers", "manager": "kubectl", "resolution": "shared"}},
			"healthGuard":          obj{"requiredBaselines": []string{"service-health", "topology"}},
			"stabilizationSeconds": 300,
			"rollback":             obj{"changeSet": []obj{{"kind": "PatchDeployment", "parameters": []obj{{"name": "field", "value": "spec.template.spec.containers"}}}}},
			"verificationCriteria": obj{"findingRef": "kspm-finding-unguard-network", "window": obj{"notBefore": "2027-01-16T00:00:00Z", "expiresAt": "2027-01-17T00:00:00Z"}},
			"verificationWindow":   obj{"notBefore": "2027-01-15T00:00:00Z", "expiresAt": "2027-01-16T00:00:00Z"},
			"deadline":             "2027-01-17T00:00:00Z",
		},
	}
}

// validPlanGitops is the second change-material shape: gitopsRef instead of changeSet, for
// both the change material and the rollback material.
func validPlanGitops(name string) obj {
	object := validPlan(name)
	spec := specOf(object)
	delete(spec, "changeSet")
	spec["gitopsRef"] = obj{"ref": "git://github.com/dynatrace-oss/kimera-gitops/unguard/network-policy", "digest": hex64('8')}
	spec["rollback"] = obj{"gitopsRef": obj{"ref": "git://github.com/dynatrace-oss/kimera-gitops/unguard/network-policy-revert", "digest": hex64('7')}}
	return object
}

func validProviderBinding(name string) obj {
	return obj{
		"apiVersion": "evidence.kimera.dev/v1alpha1", "kind": "ProviderBinding",
		"metadata": obj{"name": name, "namespace": namespace},
		"spec": obj{
			"owner":    "security-validation-team",
			"provider": "dynatrace",
			"source":   "https://dynatrace.example.com/api/v2/settings/objects",
			"manifest": obj{"ref": "signed-manifest://dynatrace/production-binding", "digest": hex64('e')},
		},
	}
}

func validEvidenceBundle(name string) obj {
	return obj{
		"apiVersion": "evidence.kimera.dev/v1alpha1", "kind": "EvidenceBundle",
		"metadata": obj{"name": name, "namespace": namespace},
		"spec": obj{
			"owner":      "security-validation-team",
			"bindingRef": "dynatrace-production",
			"source":     "https://dynatrace.example.com/api/v2/evidence/unguard",
			"manifest":   obj{"ref": "signed-manifest://dynatrace/unguard-assessment", "digest": hex64('f')},
			"hashes": []obj{
				{"ref": "observation-unguard-2027-01-15", "sha256": hex64('7')},
			},
			"schemaVersions": []obj{{"document": "evidence-bundle", "version": "evidence-bundle/v1"}},
			"providerRefs": []obj{
				{"source": "dynatrace", "environment": "production", "kind": "observation", "nativeId": "obs-unguard-2027-01-15"},
			},
			"retention":    obj{"days": 90, "expiresAt": "2027-04-15T00:00:00Z"},
			"redaction":    obj{"state": "unredacted"},
			"evidenceRefs": []string{"observation-unguard-2027-01-15"},
		},
	}
}

func kindsUnderTest() []kindUnderTest {
	return []kindUnderTest{
		{Prefix: "rc1", Kind: "ValidationRecipe", Group: "validation.kimera.dev", Plural: "validationrecipes", Cluster: true, Factory: validRecipeV1},
		{Prefix: "run", Kind: "ValidationRun", Group: "validation.kimera.dev", Plural: "validationruns", Factory: validRun},
		{Prefix: "appr", Kind: "ValidationApproval", Group: "validation.kimera.dev", Plural: "validationapprovals", Factory: validApproval},
		{Prefix: "apnc", Kind: "ApprovalNonce", Group: "validation.kimera.dev", Plural: "approvalnonces", Cluster: true, Factory: validNonceConsumed},
		{Prefix: "rplan", Kind: "RemediationPlan", Group: "remediation.kimera.dev", Plural: "remediationplans", Factory: validPlan},
		{Prefix: "pb", Kind: "ProviderBinding", Group: "evidence.kimera.dev", Plural: "providerbindings", Factory: validProviderBinding},
		{Prefix: "eb", Kind: "EvidenceBundle", Group: "evidence.kimera.dev", Plural: "evidencebundles", Factory: validEvidenceBundle},
	}
}

func policyObject() obj {
	resources := []string{}
	for _, k := range kindsUnderTest() {
		resources = append(resources, k.Plural, k.Plural+"/status")
	}
	return obj{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
		"metadata": obj{"name": policyName},
		"spec": obj{
			"failurePolicy": "Fail",
			"matchConstraints": obj{"resourceRules": []obj{{
				"operations":  []string{"CREATE", "UPDATE"},
				"apiGroups":   []string{"validation.kimera.dev", "remediation.kimera.dev", "evidence.kimera.dev"},
				"apiVersions": []string{"*"},
				"resources":   resources,
			}}},
			"validations": []obj{{
				"expression": "has(request.options) && has(request.options.fieldValidation) && request.options.fieldValidation == 'Strict'",
				"message":    policyMessage,
				"reason":     "Forbidden",
			}},
		},
	}
}

func bindingObject() obj {
	return obj{
		"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
		"metadata": obj{"name": policyName},
		"spec":     obj{"policyName": policyName, "validationActions": []string{"Deny"}},
	}
}
