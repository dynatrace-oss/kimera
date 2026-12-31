package harnesskit

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestKubeconfigPathsCoverHomeAndList(t *testing.T) {
	list := filepath.Join("/a", "one") + string(os.PathListSeparator) + string(os.PathListSeparator) + "rel/two" + string(os.PathListSeparator) + "/a/one" + string(os.PathListSeparator) + "/missing"
	got := KubeconfigPaths("/home/x", list, "/work")
	want := []string{"/home/x/.kube/config", "/a/one", "/work/rel/two", "/missing"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestKubeconfigEvidenceDetectsMutationAndCreation(t *testing.T) {
	dir := t.TempDir()
	present, absent := filepath.Join(dir, "config"), filepath.Join(dir, "absent")
	if err := os.WriteFile(present, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := CaptureFiles([]string{present, absent})
	if err != nil {
		t.Fatal(err)
	}
	same, _ := CaptureFiles([]string{present, absent})
	if err := CompareCaptures(before, same); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(absent, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	after, _ := CaptureFiles([]string{present, absent})
	if err := CompareCaptures(before, after); err == nil {
		t.Fatal("created default kubeconfig not detected")
	}
}

func TestChildEnvScrubsClusterSelection(t *testing.T) {
	env := ChildEnv([]string{"PATH=/bin", "KUBECONFIG=/u", "KUBERNETES_SERVICE_HOST=h", "KIND_CLUSTER_NAME=z", "HOME=/h"}, "/rt/kubeconfig", "kimera-it-1")
	want := []string{"PATH=/bin", "HOME=/h", "KUBECONFIG=/rt/kubeconfig", "KIND_EXPERIMENTAL_DOCKER_NETWORK=kimera-it-1"}
	if !slices.Equal(env, want) {
		t.Fatalf("got %v", env)
	}
}
