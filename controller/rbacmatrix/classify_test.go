//go:build envtest

package rbacmatrix

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

// TestClassifierRealForbidden is the B5 envtest proof: with an expected matrix permission
// removed (the run-owned-pod deletion verb revoked from the controller's managed role),
// the controller's API call yields a genuine apiserver 403, and the permission-denial
// classifier translates it into the explicit blocked decision — PermissionsVerified=False
// with reason RBACDenied, a static message naming verb, resource and scope, and a bounded
// long requeue rather than a hot retry. Non-forbidden errors classify as not blocked.
func TestClassifierRealForbidden(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			runClassifierProof(t, version)
		})
	}
}

func runClassifierProof(t *testing.T, version string) {
	t.Helper()
	env, admin := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
	dir := filepath.Join(testenv.RepoRoot(t), "tmp", "rbacmatrix-runs")
	testenv.Check(t, os.MkdirAll(dir, 0o755))
	out, err := os.CreateTemp(dir, fmt.Sprintf("classify-v%s-*.jsonl", version))
	testenv.Check(t, err)
	write := func(row obj) {
		if err := json.NewEncoder(out).Encode(row); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { testenv.Check(t, out.Close()) })
	installArtifacts(t, admin, write)

	user, err := env.AddUser(envtest.User{Name: "system:serviceaccount:" + operatorNamespace + ":" + controllerSA}, nil)
	testenv.Check(t, err)
	clientset, err := kubernetes.NewForConfig(rest.CopyConfig(user.Config()))
	testenv.Check(t, err)
	// The revocation itself is admin surgery on the fixture, not a controller operation:
	// the controller correctly has no cluster-RBAC read or mutation permission at all.
	adminset, err := kubernetes.NewForConfig(rest.CopyConfig(env.Config))
	testenv.Check(t, err)

	// Baseline: the granted delete classifies as no error at all because it succeeds or
	// misses the object, never as a forbidden block.
	_, baselineErr := clientset.CoreV1().Pods(managedNamespace).Get(t.Context(), "no-such-pod", metav1.GetOptions{})
	write(obj{"control": "baseline-get", "error": errString(baselineErr)})
	if baselineErr != nil && !apierrors.IsNotFound(baselineErr) {
		t.Fatalf("baseline get: unexpected error %v", baselineErr)
	}
	if got := permdeny.Classify(baselineErr, permdeny.Operation{Verb: "get", Resource: "pods", Namespace: managedNamespace}); got.Blocked {
		t.Errorf("NotFound classified as blocked: %+v", got)
	}

	// Revoke the expected permission: remove the pods verbs from the controller-managed
	// ClusterRole, exactly the removal the acceptance text describes.
	role, err := adminset.RbacV1().ClusterRoles().Get(t.Context(), "kimera-controller-managed", metav1.GetOptions{})
	testenv.Check(t, err)
	kept := role.Rules[:0]
	for _, rule := range role.Rules {
		isPodRule := false
		for _, resource := range rule.Resources {
			if resource == "pods" {
				isPodRule = true
			}
		}
		if !isPodRule {
			kept = append(kept, rule)
		}
	}
	role.Rules = kept
	_, err = adminset.RbacV1().ClusterRoles().Update(t.Context(), role, metav1.UpdateOptions{})
	testenv.Check(t, err)

	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "classifier-probe", Namespace: managedNamespace}}
	_, createErr := clientset.CoreV1().Pods(managedNamespace).Create(t.Context(), pod, metav1.CreateOptions{})
	write(obj{"control": "revoked-create", "error": errString(createErr)})
	if createErr == nil || !apierrors.IsForbidden(createErr) {
		t.Fatalf("expected genuine forbidden after revocation, got %v", createErr)
	}

	got := permdeny.Classify(createErr, permdeny.Operation{Verb: "create", Resource: "pods", Namespace: managedNamespace})
	write(obj{"control": "classification", "blocked": got.Blocked, "type": got.ConditionType, "reason": got.Reason, "message": got.Message, "requeueAfter": got.RequeueAfter.String()})
	if !got.Blocked {
		t.Fatalf("real 403 not classified as blocked: %+v", got)
	}
	if got.ConditionType != "PermissionsVerified" {
		t.Errorf("condition type %q, want PermissionsVerified", got.ConditionType)
	}
	if got.Reason != "RBACDenied" {
		t.Errorf("reason %q, want RBACDenied", got.Reason)
	}
	for _, want := range []string{"create", "pods", managedNamespace} {
		if !strings.Contains(got.Message, want) {
			t.Errorf("message %q does not name %q", got.Message, want)
		}
	}
	if strings.Contains(got.Message, "system:serviceaccount") {
		t.Errorf("message echoes server text: %q", got.Message)
	}
	if got.RequeueAfter < time.Minute {
		t.Errorf("requeue %v is a hot retry, want a bounded long requeue", got.RequeueAfter)
	}
	if got.RequeueAfter > time.Hour {
		t.Errorf("requeue %v is unbounded in practice, want a bounded long requeue", got.RequeueAfter)
	}

	// A nil error classifies as not blocked.
	if clear := permdeny.Classify(nil, permdeny.Operation{Verb: "create", Resource: "pods"}); clear.Blocked {
		t.Errorf("nil error classified as blocked: %+v", clear)
	}
	testenv.Check(t, out.Sync())
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
