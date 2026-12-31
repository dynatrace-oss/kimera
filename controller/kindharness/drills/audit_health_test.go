//go:build kindharnessdrill

// Package drills holds manual environmental drills; they never run in the scored suite.
package drills

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

func evaluate(t *testing.T, suite *harnesskit.Suite) auditcompare.HealthVerdict {
	t.Helper()
	state, err := suite.State()
	if err != nil {
		t.Fatal(err)
	}
	var baseline struct{ Apiserver harnesskit.Identity }
	if err := json.Unmarshal(state.AuditHealth, &baseline); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(suite.Runtime.Artifact("audit-health", "baseline-metrics.txt"))
	if err != nil {
		t.Fatal(err)
	}
	after, err := harnesskit.ScrapeMetrics(t.Context(), suite.Admin)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := harnesskit.APIServerIdentity(t.Context(), suite.Admin)
	if err != nil {
		t.Fatal(err)
	}
	pod, err := harnesskit.APIServerPod(t.Context(), suite.Admin)
	if err != nil {
		t.Fatal(err)
	}
	since, err := time.Parse(time.RFC3339, state.AuditEvidenceWindowStart)
	if err != nil {
		t.Fatal(err)
	}
	log, err := suite.Admin.Kube.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{SinceTime: &metav1.Time{Time: since}}).DoRaw(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	wire := func(i harnesskit.Identity) auditcompare.APIServerIdentity {
		return auditcompare.APIServerIdentity{PodUID: i.UID, ContainerID: i.ContainerID, RestartCount: i.RestartCount}
	}
	return auditcompare.EvaluateHealth(auditcompare.HealthInput{BaselineMetrics: before, FinalMetrics: after, APIServerLog: log, Before: wire(baseline.Apiserver), After: wire(identity)})
}

// FM-11: an audit event over lumberjack's 1 MB write limit must trip the health gate on a
// cluster created with --audit-log-maxsize=1; the gate is green before the injection.
func TestAuditBackendWriteFailureTripsHealthGate(t *testing.T) {
	suite, err := harnesskit.OpenSuite()
	if err != nil {
		t.Fatal(err)
	}
	if control := evaluate(t, suite); !control.Healthy {
		t.Fatalf("uninjected control is unhealthy: %+v", control)
	}
	_, err = suite.Admin.Kube.AuthorizationV1().SelfSubjectAccessReviews().Create(t.Context(), &authorizationv1.SelfSubjectAccessReview{
		Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: "get", Resource: "pods", Name: strings.Repeat("a", 1_200_000)}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("API flow must complete despite the audit failure: %v", err)
	}
	if err := harnesskit.Poll(t.Context(), 30*time.Second, 2*time.Second, func(context.Context) (bool, error) {
		return !evaluate(t, suite).Healthy, nil
	}); err != nil {
		t.Fatalf("health gate stayed green: %v", err)
	}
	t.Logf("gate verdict %+v", evaluate(t, suite))
}
