package nonceretention

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

func TestMalformedExpiryIsRetainedAndSurfaced(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	nonce := retentionNonce("nonce-malformed-unit", "not-a-time")
	nonce.ObjectMeta = metav1.ObjectMeta{Name: nonce.Name, UID: "44444444-4444-4444-8444-444444444444"}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(nonce).Build()
	recorder := events.NewFakeRecorder(1)
	reconciler := NewReconciler(ReconcilerDependencies{Reader: c, Writer: c, Retention: time.Hour, Clock: func() time.Time { return time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC) }, Events: recorder})
	result, err := reconciler.Reconcile(context.Background(), client.ObjectKey{Name: nonce.Name})
	if err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter != 0 {
		t.Fatalf("malformed nonce requeue %s", result.RequeueAfter)
	}
	if err := c.Get(context.Background(), client.ObjectKey{Name: nonce.Name}, &validationv1alpha1.ApprovalNonce{}); err != nil {
		t.Fatalf("malformed nonce deleted: %v", err)
	}
	select {
	case event := <-recorder.Events:
		if !strings.Contains(event, "ApprovalNonceRetentionMalformed") {
			t.Fatalf("malformed event %q", event)
		}
	case <-time.After(time.Second):
		t.Fatal("malformed expiry emitted no retention event")
	}
}
