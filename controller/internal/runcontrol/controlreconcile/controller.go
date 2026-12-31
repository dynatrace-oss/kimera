package controlreconcile

import (
	"context"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

type Controller struct {
	reconciler *Reconciler
}

func NewController(reconciler *Reconciler) *Controller {
	return &Controller{reconciler: reconciler}
}

func (c *Controller) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	return c.reconciler.Reconcile(ctx, client.ObjectKey(request.NamespacedName))
}

func (c *Controller) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&validationv1alpha1.EmergencyControl{}).
		Named("emergencycontrol-status").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Complete(c)
}
