//go:build kindharness

package epilogue

import (
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
)

// harness-row: independent-cleanup-verification
// The harness does not take the controller's word for cleanup.
func TestCleanupVerifiedByHarness(t *testing.T) {
	uids, err := suite.Runtime.RunUIDs()
	if err != nil || len(uids) == 0 {
		t.Fatalf("no suite runs recorded: %v", err)
	}
	ctx, selector := t.Context(), metav1.ListOptions{LabelSelector: runexec.LabelRunID}
	jobs, err := suite.Admin.Kube.BatchV1().Jobs("").List(ctx, selector)
	if err != nil {
		t.Fatal(err)
	}
	pods, err := suite.Admin.Kube.CoreV1().Pods("").List(ctx, selector)
	if err != nil {
		t.Fatal(err)
	}
	leases, err := suite.Admin.Kube.CoordinationV1().Leases("").List(ctx, selector)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range jobs.Items {
		t.Errorf("run-labelled job %s/%s", item.Namespace, item.Name)
	}
	for _, item := range pods.Items {
		t.Errorf("run-labelled pod %s/%s", item.Namespace, item.Name)
	}
	for _, item := range leases.Items {
		t.Errorf("run-labelled lease %s/%s", item.Namespace, item.Name)
	}
	quarantines := &validationv1alpha1.TargetQuarantineList{}
	if err := suite.Admin.Client.List(ctx, quarantines); err != nil {
		t.Fatal(err)
	}
	for _, item := range quarantines.Items {
		if slices.Contains(uids, item.Spec.RunRef.UID) {
			t.Errorf("quarantine %s for suite run %s", item.Name, item.Spec.RunRef.UID)
		}
	}
}
