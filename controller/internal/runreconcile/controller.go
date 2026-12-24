package runreconcile

import (
	"context"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

const phaseProgressRequeue = 10 * time.Millisecond

type Controller struct {
	reconciler *Reconciler
}

func NewController(reconciler *Reconciler) *Controller {
	return &Controller{reconciler: reconciler}
}

func (c *Controller) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	result, err := c.reconciler.Reconcile(ctx, request.NamespacedName)
	requeueAfter := result.RequeueAfter
	if result.Requeue && requeueAfter == 0 {
		requeueAfter = phaseProgressRequeue
	}
	return ctrl.Result{RequeueAfter: requeueAfter}, err
}

func (c *Controller) SetupWithManager(mgr manager.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&validationv1alpha1.ValidationRun{}).
		Named("validationrun").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Complete(c)
}
