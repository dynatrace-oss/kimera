//go:build envtest

package controlreconcile

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func controlScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{corev1.AddToScheme, validationv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return scheme
}

func TestEnvtestEmergencyControlObservedGeneration(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, []string{testenv.CRDBases(t)})
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: controlScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			control := &validationv1alpha1.EmergencyControl{ObjectMeta: metav1.ObjectMeta{Name: "global"}}
			other := &validationv1alpha1.EmergencyControl{ObjectMeta: metav1.ObjectMeta{Name: "ignored"}}
			for _, object := range []*validationv1alpha1.EmergencyControl{control, other} {
				if err := c.Create(context.Background(), object); err != nil {
					t.Fatal(err)
				}
			}
			reconciler := NewReconciler(ReconcilerDependencies{Reader: c, Writer: c, ControlName: "global"})
			if _, err := reconciler.Reconcile(context.Background(), client.ObjectKey{Name: "ignored"}); err != nil {
				t.Fatal(err)
			}
			stored := &validationv1alpha1.EmergencyControl{}
			if err := c.Get(context.Background(), client.ObjectKey{Name: "ignored"}, stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.ObservedGeneration != 0 {
				t.Fatalf("ignored control observedGeneration %d", stored.Status.ObservedGeneration)
			}
			if _, err := reconciler.Reconcile(context.Background(), client.ObjectKey{Name: "global"}); err != nil {
				t.Fatal(err)
			}
			if err := c.Get(context.Background(), client.ObjectKey{Name: "global"}, stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.ObservedGeneration != stored.Generation || stored.Generation == 0 {
				t.Fatalf("initial status observedGeneration=%d generation=%d", stored.Status.ObservedGeneration, stored.Generation)
			}
			stored.Spec.GlobalSuspend = true
			if err := c.Update(context.Background(), stored); err != nil {
				t.Fatal(err)
			}
			if _, err := reconciler.Reconcile(context.Background(), client.ObjectKey{Name: "global"}); err != nil {
				t.Fatal(err)
			}
			if err := c.Get(context.Background(), client.ObjectKey{Name: "global"}, stored); err != nil {
				t.Fatal(err)
			}
			if stored.Status.ObservedGeneration != stored.Generation || stored.Generation < 2 {
				t.Fatalf("updated status observedGeneration=%d generation=%d", stored.Status.ObservedGeneration, stored.Generation)
			}
		})
	}
}
