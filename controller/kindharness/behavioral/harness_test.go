//go:build kindharness

package behavioral

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// harness-row: default-kubeconfig-isolation
// Default kubeconfig isolation.
func TestDefaultKubeconfigUntouched(t *testing.T) {
	raw, err := os.ReadFile(suite.Runtime.Artifact("kubeconfig-evidence.json"))
	if err != nil {
		t.Fatal(err)
	}
	var evidence harnesskit.KubeconfigEvidence
	if err := json.Unmarshal(raw, &evidence); err != nil {
		t.Fatal(err)
	}
	if len(evidence.Paths) == 0 || len(evidence.AfterCreate) != len(evidence.Paths) {
		t.Fatalf("incomplete captures: %+v", evidence)
	}
	if err := harnesskit.CompareCaptures(evidence.BeforeCreate, evidence.AfterCreate); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", "")
	t.Setenv("HOME", t.TempDir())
	clients, err := suite.Runtime.AdminClients()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clients.Kube.CoreV1().Nodes().List(t.Context(), metav1.ListOptions{}); err != nil {
		t.Fatalf("hidden default-context dependency: %v", err)
	}
}

// harness-row: ephemeral-apiserver-port
// Ephemeral apiserver port allocation.
func TestEphemeralApiserverPort(t *testing.T) {
	state, err := suite.State()
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := os.ReadFile(suite.Runtime.Dir + "/cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rendered), "apiServerPort") || strings.Contains(string(rendered), "extraPortMappings") {
		t.Fatal("cluster config fixes a host port")
	}
	ids, err := suite.Tools.DockerOut(t.Context(), "ps", "-aq", "--filter", "label=io.x-k8s.kind.cluster="+state.ClusterName)
	if err != nil || len(ids) != 3 {
		t.Fatalf("want 3 node containers, got %v %v", ids, err)
	}
	for _, id := range ids {
		out, err := suite.Tools.DockerOut(t.Context(), "inspect", "--format", `{{.Name}}|{{json .NetworkSettings.Ports}}`, id)
		if err != nil {
			t.Fatal(err)
		}
		name, encoded, _ := strings.Cut(strings.Join(out, ""), "|")
		var ports map[string][]struct{ HostPort string }
		if err := json.Unmarshal([]byte(encoded), &ports); err != nil {
			t.Fatal(err)
		}
		published := []string{}
		for container, bindings := range ports {
			for _, binding := range bindings {
				published = append(published, container+"="+binding.HostPort)
			}
		}
		t.Logf("%s published %v", name, published)
		if strings.HasSuffix(name, "-control-plane") {
			if len(published) != 1 || !strings.HasPrefix(published[0], "6443/tcp=") || published[0] == "6443/tcp=6443" {
				t.Fatalf("control plane ports %v", published)
			}
		} else if len(published) != 0 {
			t.Fatalf("worker %s publishes %v", name, published)
		}
	}
}

// harness-row: exact-install-surface
// Exact install surface.
func TestInstallSurfaceExact(t *testing.T) {
	state, err := suite.State()
	if err != nil {
		t.Fatal(err)
	}
	var installed struct {
		Objects      []struct{ Kind, Namespace, Name string }
		BlockedGates []string `json:"blockedGates"`
	}
	if err := json.Unmarshal(state.InstallInventory, &installed); err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, object := range installed.Objects {
		got = append(got, harnesskit.NormalizeInventory(object.Kind, object.Namespace, object.Name))
	}
	slices.Sort(got)
	want, err := harnesskit.ExpectedInventory(suite.Root + "/controller/config")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("install surface differs:\n got %v\nwant %v", got, want)
	}
	for _, gate := range installed.BlockedGates {
		t.Errorf("install gate not satisfied: %.300s", gate)
	}
}
