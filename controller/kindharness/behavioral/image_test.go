//go:build kindharness

package behavioral

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// harness-row: digest-pinned-image-resolvable
// Digest-pinned image resolvability.
func TestDigestPinnedImageResolvable(t *testing.T) {
	ctx := t.Context()
	state, err := suite.State()
	if err != nil {
		t.Fatal(err)
	}
	probe, operator := state.Images["probe"], state.Images["operator"]
	if probe.DigestRef == "" || operator.DigestRef == "" {
		t.Fatal("state records no digest references")
	}
	nodes, err := suite.Admin.Kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil || len(nodes.Items) != 3 {
		t.Fatalf("nodes %v %v", len(nodes.Items), err)
	}
	for _, image := range []harnesskit.Image{probe, operator} {
		for _, node := range nodes.Items {
			out, err := suite.Tools.Run(ctx, nil, "docker", "exec", node.Name, "ctr", "-n", "k8s.io", "images", "ls")
			if err != nil {
				t.Fatal(err)
			}
			if err := harnesskit.VerifyDigestRef(out, image.DigestRef); err != nil {
				t.Errorf("node %s: %v", node.Name, err)
			}
		}
	}
	if err := harnesskit.EnsureNamespace(ctx, suite.Admin, harnesskit.FixtureNamespace); err != nil {
		t.Fatal(err)
	}
	for _, node := range nodes.Items {
		pod := harnesskit.ProbePod(harnesskit.FixtureNamespace, "oracle-"+node.Name[strings.LastIndex(node.Name, "-")+1:], probe.DigestRef, "sleep", "1s")
		pod.Spec.NodeName = node.Name
		created, err := suite.Runtime.CreatePod(ctx, suite.Admin, pod)
		if err != nil {
			t.Fatal(err)
		}
		done, err := harnesskit.WaitPod(ctx, suite.Admin, created.Namespace, created.Name, time.Minute, harnesskit.Finished)
		if err != nil || !harnesskit.Succeeded(done) {
			t.Errorf("oracle on %s: %v %+v", node.Name, err, done.Status.ContainerStatuses)
		}
		var evidence harnesskit.PullEvidence
		err = harnesskit.Poll(ctx, 30*time.Second, time.Second, func(ctx context.Context) (bool, error) {
			evidence, err = harnesskit.ImageEvidence(ctx, suite.Admin, created.Namespace, created.Name, string(created.UID))
			return err == nil && evidence.AlreadyPresent+len(evidence.Violations) > 0, err
		})
		if err != nil || evidence.AlreadyPresent != 1 || len(evidence.Violations) != 0 {
			t.Errorf("oracle on %s evidence %+v %v", node.Name, evidence, err)
		}
		if len(done.Status.ContainerStatuses) == 1 {
			t.Logf("node %s imageID %s", node.Name, done.Status.ContainerStatuses[0].ImageID)
		}
	}
}
