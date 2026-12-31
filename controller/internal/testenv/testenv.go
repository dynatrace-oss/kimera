//go:build envtest

// Package testenv carries the shared envtest harness machinery for the controller test
// suites: pinned control-plane minors, pin-verified archive extraction, loopback API
// startup, and the raw-JSON caller. Suites fail, never skip, when assets or pins are
// missing. Extracted from the apimatrix harness so every envtest suite shares one
// provisioning and startup discipline.
package testenv

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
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

	admissionv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
)

// Versions are the control-plane minors under test: the newest tested minor and the floor
// minor. Assets missing for either are a hard failure, never a skip.
var Versions = []string{"1.35.0", "1.30.3"}

// Obj is one decoded JSON object.
type Obj = map[string]any

// Reply is one raw API response: HTTP status code, warning headers, decoded body.
type Reply struct {
	Code    int      `json:"code"`
	Warning []string `json:"warning"`
	Body    Obj      `json:"body"`
}

// Caller performs one raw JSON API call against an apiserver endpoint.
type Caller func(method, path, format string, body any) Reply

// Check fails the test on any error.
func Check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// RepoRoot locates the repository root by walking upward from this source file until the
// archive pin file appears. Location-independent so every suite shares it.
func RepoRoot(t *testing.T) string {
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
			t.Fatal("cannot locate repository root: no tools/go-archives.sha256 upward")
		}
		dir = parent
	}
}

// archivePin reads the sha256 pin for the version's envtest archive from
// tools/go-archives.sha256, the single provisioning source (E1). A missing pin is a hard
// failure, never a skip.
func archivePin(t *testing.T, version, host string) string {
	t.Helper()
	name := fmt.Sprintf("envtest-v%s-%s.tar.gz", version, host)
	data, err := os.ReadFile(filepath.Join(RepoRoot(t), "tools", "go-archives.sha256"))
	Check(t, err)
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == name {
			return fields[0]
		}
	}
	t.Fatalf("no envtest archive pin for %s in tools/go-archives.sha256", name)
	return ""
}

// AssetDir verifies and extracts the pinned envtest archive for version, returning the
// binary directory. Missing archive or pin is a hard failure.
func AssetDir(t *testing.T, version string) string {
	t.Helper()
	host := runtime.GOOS + "-" + runtime.GOARCH
	pin := archivePin(t, version, host)
	archive := filepath.Join(RepoRoot(t), "tmp", "go-checks", fmt.Sprintf("envtest-v%s-%s.tar.gz", version, host))
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatalf("missing envtest archive %s: provision it before running envtest: %v", archive, err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != pin {
		t.Fatalf("envtest archive %s sha256 mismatch", archive)
	}
	dir := t.TempDir()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	Check(t, err)
	tr := tar.NewReader(zr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		Check(t, err)
		target := filepath.Join(dir, filepath.FromSlash(header.Name))
		if !strings.HasPrefix(target, dir) {
			t.Fatalf("archive member escapes extraction dir: %s", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			Check(t, os.MkdirAll(target, 0o755))
		case tar.TypeReg:
			Check(t, os.MkdirAll(filepath.Dir(target), 0o755))
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(header.Mode)|0o111)
			Check(t, err)
			_, copyErr := io.Copy(out, tr)
			Check(t, out.Close())
			Check(t, copyErr)
		default:
			t.Fatalf("unexpected archive member type %d: %s", header.Typeflag, header.Name)
		}
	}
	Check(t, zr.Close())
	bindir := filepath.Join(dir, "controller-tools", "envtest")
	for _, binary := range []string{"kube-apiserver", "etcd", "kubectl"} {
		info, err := os.Stat(filepath.Join(bindir, binary))
		if err != nil || info.Mode()&0o111 == 0 {
			t.Fatalf("envtest binary %s missing or not executable for version %s", binary, version)
		}
	}
	return bindir
}

// StartAPI boots the pinned control plane for version with the given CRD directories
// installed and returns the environment plus the admin caller.
func StartAPI(t *testing.T, version string, crdDirs []string) (*envtest.Environment, Caller) {
	t.Helper()
	bindir := AssetDir(t, version)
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
	Check(t, err)
	return env, APIClient(t, cfg)
}

// CRDBases returns the generated CRD directory of this repository.
func CRDBases(t *testing.T) string {
	t.Helper()
	return filepath.Join(RepoRoot(t), "controller", "config", "crd", "bases")
}

// InstallAdmissionPair installs one generated ValidatingAdmissionPolicy and its binding.
func InstallAdmissionPair(t *testing.T, c client.Client, name string) {
	t.Helper()
	dir := filepath.Join(RepoRoot(t), "controller", "config", "admission")
	policyData, err := os.ReadFile(filepath.Join(dir, "validatingadmissionpolicy-"+name+".yaml"))
	Check(t, err)
	policy := &admissionv1.ValidatingAdmissionPolicy{}
	Check(t, yaml.Unmarshal(policyData, policy))
	Check(t, c.Create(t.Context(), policy))
	bindingData, err := os.ReadFile(filepath.Join(dir, "validatingadmissionpolicybinding-"+name+".yaml"))
	Check(t, err)
	binding := &admissionv1.ValidatingAdmissionPolicyBinding{}
	Check(t, yaml.Unmarshal(bindingData, binding))
	Check(t, c.Create(t.Context(), binding))
	t.Cleanup(func() {
		if err := c.Delete(context.Background(), binding); err != nil && !apierrors.IsNotFound(err) {
			t.Errorf("delete admission binding %s: %v", name, err)
		}
		if err := c.Delete(context.Background(), policy); err != nil && !apierrors.IsNotFound(err) {
			t.Errorf("delete admission policy %s: %v", name, err)
		}
	})
}

// APIClient builds a raw JSON caller for one rest config, asserting the endpoint is a
// disposable loopback one.
func APIClient(t *testing.T, cfg *rest.Config) Caller {
	t.Helper()
	u, err := url.Parse(cfg.Host)
	Check(t, err)
	if u.User != nil || u.Scheme != "https" || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatal("expected disposable loopback endpoint")
	}
	copy := *cfg
	copy.Timeout = 15 * time.Second
	client, err := rest.HTTPClientFor(&copy)
	Check(t, err)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(client.CloseIdleConnections)
	return func(method, path, format string, body any) Reply {
		t.Helper()
		var data []byte
		if body != nil {
			encoded, err := json.Marshal(body)
			Check(t, err)
			data = encoded
		}
		req, err := http.NewRequestWithContext(t.Context(), method, strings.TrimRight(cfg.Host, "/")+path, bytes.NewReader(data))
		Check(t, err)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", format)
		res, err := client.Do(req)
		Check(t, err)
		r := Reply{Code: res.StatusCode, Warning: append([]string{}, res.Header.Values("Warning")...)}
		raw, readErr := io.ReadAll(res.Body)
		Check(t, res.Body.Close())
		Check(t, readErr)
		if err := json.Unmarshal(raw, &r.Body); err != nil {
			r.Body = Obj{"decodeError": err.Error(), "raw": string(raw)}
		}
		return r
	}
}

// CloneObj deep-copies one decoded JSON object through a marshal round trip.
func CloneObj(in Obj) Obj {
	data, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	var out Obj
	if err := json.Unmarshal(data, &out); err != nil {
		panic(err)
	}
	return out
}

// Hex64 returns a 64-character repetition of c: a well-formed test digest.
func Hex64(c byte) string {
	return strings.Repeat(string(c), 64)
}
