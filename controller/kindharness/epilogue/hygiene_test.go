//go:build kindharness

package epilogue

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// harness-row: zero-registry-egress
// Zero registry egress.
func TestZeroRegistryEgress(t *testing.T) {
	state, err := suite.State()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.HarnessPods) == 0 {
		t.Fatal("no harness-started pod membership")
	}
	operators := 0
	for _, member := range state.HarnessPods {
		evidence, err := harnesskit.ImageEvidence(t.Context(), suite.Admin, member.Namespace, member.Name, member.UID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evidence.Violations) != 0 {
			t.Errorf("%s/%s: %v", member.Namespace, member.Name, evidence.Violations)
		}
		if evidence.AlreadyPresent == 0 {
			t.Errorf("%s/%s (%s): no already-present Pulled event", member.Namespace, member.Name, member.Role)
		}
		if member.Role == harnesskit.RoleOperator {
			operators++
		}
		t.Logf("%s/%s role=%s alreadyPresent=%d", member.Namespace, member.Name, member.Role, evidence.AlreadyPresent)
	}
	if operators != 1 {
		t.Errorf("want one operator member, got %d", operators)
	}
	// Any pull recorded anywhere in the harness namespaces fails too.
	for _, namespace := range []string{harnesskit.FixtureNamespace, "kimera-system", "unguard"} {
		events, err := suite.Admin.Kube.CoreV1().Events(namespace).List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		pods := []corev1.Event{}
		for _, event := range events.Items {
			if event.InvolvedObject.Kind == "Pod" {
				pods = append(pods, event)
			}
		}
		if violations := harnesskit.ClassifyPullEvents(pods).Violations; len(violations) != 0 {
			t.Errorf("namespace %s: %v", namespace, violations)
		}
	}
}
