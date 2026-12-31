//go:build kindharness

package behavioral

import (
	"context"
	"errors"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/kindharness/transferfixture"
)

const persistingImageMessage = "container images must be pinned by sha256 digest"

// TestAdmissionProbeExemptionPersistingDenied creates a labeled controller Pod with a tagged image.
// A persisting create must be denied and must leave no Pod behind.
func TestAdmissionProbeExemptionPersistingDenied(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	name := "admission-probe-persisting-" + uuid(t)
	pod := harnesskit.ProbePod(unguard, name, "docker.io/library/kimera-canary:tagged", "sleep", "1s")
	// The runner policy reports its first failing validation, so the fixture satisfies the label and
	// ServiceAccount rules and the tagged image is the only violation.
	pod.Labels = map[string]string{"kimera.dev/admission-probe": "true", runexec.LabelRunID: uuid(t), runexec.LabelOperationID: uuid(t)}
	pod.Spec.ServiceAccountName = "kimera-runner-connectivity-probe"
	cause := transferfixture.RunnerPolicyPrefix + persistingImageMessage

	count := 1
	if _, err := ledger(t).Append(ctx, auditcompare.Expectation{
		ID: "admission-probe-persisting", Kind: auditcompare.KindExact, MatchType: auditcompare.MatchVAPDenial,
		Identity: harnesskit.ControllerUser, Verb: "create", APIGroup: "", Resource: "pods",
		Namespace: unguard, Name: name, Cause: cause, Count: &count,
	}); err != nil {
		t.Fatalf("append admission denial expectation: %v", err)
	}

	created, err := controller(t).Kube.CoreV1().Pods(unguard).Create(ctx, pod, metav1.CreateOptions{})
	if err == nil {
		deletePod(t, unguard, created.Name)
		t.Fatalf("persisting labeled controller pod %s was admitted; want denial", name)
	}
	if denialErr := checkPersistingDenial(err, cause); denialErr != nil {
		t.Fatal(denialErr)
	}

	_, getErr := suite.Admin.Kube.CoreV1().Pods(unguard).Get(ctx, name, metav1.GetOptions{})
	if !apierrors.IsNotFound(getErr) {
		t.Fatalf("pod %s after denied create: want NotFound, got %v", name, getErr)
	}
}

// checkPersistingDenial requires a 422 Invalid status whose causes include the exact runner cause.
func checkPersistingDenial(err error, cause string) error {
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		return errors.New("persisting create: want API status denial, got " + err.Error())
	}
	s := status.Status()
	if s.Code != 422 || s.Reason != metav1.StatusReasonInvalid {
		return errors.New("persisting create: want 422 Invalid, got " + err.Error())
	}
	if s.Details != nil {
		for _, c := range s.Details.Causes {
			if c.Message == cause {
				return nil
			}
		}
	}
	return errors.New("persisting create: no cause equals " + cause + ": " + err.Error())
}
