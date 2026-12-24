package permdeny

import (
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Unit evidence for the permission-denial classifier contract of rbac-design-decisions.md
// B5 and reconciler-design-decisions.md R9. The envtest proof against a real apiserver 403
// lives in controller/rbacmatrix/classify_test.go.

func forbiddenError() error {
	return apierrors.NewForbidden(schema.GroupResource{Group: "", Resource: "pods"}, "probe", fmt.Errorf("denied"))
}

func TestClassifyNilError(t *testing.T) {
	got := Classify(nil, Operation{Verb: "create", Resource: "pods", Namespace: "unguard"})
	if got.Blocked {
		t.Errorf("nil error classified blocked: %+v", got)
	}
}

func TestClassifyNotFoundIsNotBlocked(t *testing.T) {
	err := apierrors.NewNotFound(schema.GroupResource{Group: "", Resource: "pods"}, "probe")
	got := Classify(err, Operation{Verb: "get", Resource: "pods", Namespace: "unguard"})
	if got.Blocked {
		t.Errorf("NotFound classified blocked: %+v", got)
	}
}

func TestClassifyInvalidIsNotBlocked(t *testing.T) {
	err := apierrors.NewInvalid(schema.GroupKind{Group: "", Kind: "Pod"}, "probe", nil)
	got := Classify(err, Operation{Verb: "create", Resource: "pods", Namespace: "unguard"})
	if got.Blocked {
		t.Errorf("Invalid (admission-shaped 422) classified blocked: %+v", got)
	}
}

func TestClassifyForbidden(t *testing.T) {
	op := Operation{Verb: "create", Group: "", Resource: "pods", Namespace: "unguard"}
	got := Classify(forbiddenError(), op)
	if !got.Blocked {
		t.Fatalf("forbidden not classified blocked: %+v", got)
	}
	if got.ConditionType != "PermissionsVerified" {
		t.Errorf("type %q, want PermissionsVerified", got.ConditionType)
	}
	if got.Reason != "RBACDenied" {
		t.Errorf("reason %q, want RBACDenied", got.Reason)
	}
	for _, want := range []string{"create", "pods", "unguard"} {
		if !strings.Contains(got.Message, want) {
			t.Errorf("message %q missing %q", got.Message, want)
		}
	}
	if strings.Contains(got.Message, "denied") && strings.Contains(got.Message, "probe") {
		t.Errorf("message echoes server content: %q", got.Message)
	}
	if got.RequeueAfter != DefaultRequeueAfter {
		t.Errorf("requeue %v, want the package constant %v", got.RequeueAfter, DefaultRequeueAfter)
	}
	if got.RequeueAfter < time.Minute || got.RequeueAfter > time.Hour {
		t.Errorf("requeue %v outside the bounded long band", got.RequeueAfter)
	}
}

func TestClassifyWrappedForbidden(t *testing.T) {
	err := fmt.Errorf("create run-owned pod: %w", forbiddenError())
	got := Classify(err, Operation{Verb: "create", Resource: "pods", Namespace: "unguard"})
	if !got.Blocked {
		t.Errorf("wrapped forbidden not classified blocked: %+v", got)
	}
}

func TestClassifyClusterScopedMessage(t *testing.T) {
	got := Classify(forbiddenError(), Operation{Verb: "create", Group: "validation.kimera.dev", Resource: "approvalnonces"})
	if !got.Blocked {
		t.Fatalf("not blocked: %+v", got)
	}
	if strings.Contains(got.Message, "namespace") {
		t.Errorf("cluster-scoped message mentions a namespace: %q", got.Message)
	}
	if !strings.Contains(got.Message, "approvalnonces") || !strings.Contains(got.Message, "cluster") {
		t.Errorf("cluster-scoped message incomplete: %q", got.Message)
	}
}

func TestClassifyConflictIsNotBlocked(t *testing.T) {
	err := apierrors.NewConflict(schema.GroupResource{Group: "", Resource: "validationruns"}, "run", fmt.Errorf("resourceVersion conflict"))
	got := Classify(err, Operation{Verb: "update", Group: "validation.kimera.dev", Resource: "validationruns/status", Namespace: "kimera-system"})
	if got.Blocked {
		t.Errorf("conflict classified blocked — optimistic concurrency must retry, not block: %+v", got)
	}
}

// Corrected test oracle: this test previously asserted that a zero-valued operation still
// produced the blocked decision, encoding the invalid contract RA13 rejects. Evidence that
// names no verb and no resource cannot name the attempted operation and is invalid.
func TestOperationZeroValue(t *testing.T) {
	var zero metav1.ObjectMeta
	_ = zero
	got := Classify(forbiddenError(), Operation{})
	if got.Blocked {
		t.Fatalf("zero-valued operation evidence produced operator-facing blocked evidence: %+v", got)
	}
}

func TestClassifyRejectsPartialOperationEvidence(t *testing.T) {
	for _, tt := range []struct {
		name string
		op   Operation
		want bool
	}{
		{name: "empty verb", op: Operation{Resource: "pods", Namespace: "unguard"}, want: false},
		{name: "empty resource", op: Operation{Verb: "create", Namespace: "unguard"}, want: false},
		{name: "valid evidence", op: Operation{Verb: "create", Resource: "pods", Namespace: "unguard"}, want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := Classify(forbiddenError(), tt.op)
			if got.Blocked != tt.want {
				t.Fatalf("blocked %v, want %v: %+v", got.Blocked, tt.want, got)
			}
			if tt.want && !strings.HasSuffix(got.Message, ".") {
				t.Errorf("message %q is not a complete static sentence", got.Message)
			}
		})
	}
}

func TestForbiddenOnUnrelatedResourceStillBlocks(t *testing.T) {
	// The classifier trusts the caller's operation context, not server text: extraction
	// from unstructured server messages is forbidden by design (R9). A forbidden error is
	// blocked even when the server message names nothing useful.
	err := apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "x", fmt.Errorf("no"))
	got := Classify(err, Operation{Verb: "delete", Group: "batch", Resource: "jobs", Namespace: "unguard", Name: "job-x"})
	if !got.Blocked {
		t.Fatalf("not blocked: %+v", got)
	}
	if !strings.Contains(got.Message, "delete") || !strings.Contains(got.Message, "jobs") {
		t.Errorf("message %q missing verb or resource", got.Message)
	}
}

var _ = corev1.Pod{}
