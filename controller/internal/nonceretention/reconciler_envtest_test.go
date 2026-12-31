//go:build envtest

package nonceretention

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func nonceRetentionScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, validationv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func TestEnvtestApprovalNonceRetention(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: nonceRetentionScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
			expired := retentionNonce("nonce-expired-"+strings.ReplaceAll(version, ".", "-"), now.Add(-2*time.Hour).Format(time.RFC3339))
			newer := retentionNonce("nonce-newer-"+strings.ReplaceAll(version, ".", "-"), now.Add(-30*time.Minute).Format(time.RFC3339))
			for _, nonce := range []*validationv1alpha1.ApprovalNonce{expired, newer} {
				if err := c.Create(context.Background(), nonce); err != nil {
					t.Fatal(err)
				}
			}
			var capturedUID types.UID
			captured := false
			wrapped := interceptor.NewClient(c, interceptor.Funcs{Delete: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if _, ok := obj.(*validationv1alpha1.ApprovalNonce); ok {
					options := &client.DeleteOptions{}
					for _, opt := range opts {
						opt.ApplyToDelete(options)
					}
					if options.Preconditions != nil && options.Preconditions.UID != nil {
						capturedUID = *options.Preconditions.UID
						captured = true
					}
				}
				return underlying.Delete(ctx, obj, opts...)
			}})
			reconciler := NewReconciler(ReconcilerDependencies{Reader: c, Writer: wrapped, Retention: time.Hour, Clock: func() time.Time { return now }})

			if _, err := reconciler.Reconcile(context.Background(), client.ObjectKey{Name: expired.Name}); err != nil {
				t.Fatal(err)
			}
			if err := c.Get(context.Background(), client.ObjectKey{Name: expired.Name}, &validationv1alpha1.ApprovalNonce{}); err == nil {
				t.Fatal("expired-plus-retention nonce was retained")
			}
			if !captured || capturedUID != expired.UID {
				t.Fatalf("delete preconditions captured=%v uid=%s, want %s", captured, capturedUID, expired.UID)
			}

			result, err := reconciler.Reconcile(context.Background(), client.ObjectKey{Name: newer.Name})
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Get(context.Background(), client.ObjectKey{Name: newer.Name}, &validationv1alpha1.ApprovalNonce{}); err != nil {
				t.Fatalf("newer nonce missing: %v", err)
			}
			if result.RequeueAfter < 29*time.Minute || result.RequeueAfter > 31*time.Minute {
				t.Fatalf("newer nonce requeue %s, want about 30m", result.RequeueAfter)
			}

		})
	}
}
