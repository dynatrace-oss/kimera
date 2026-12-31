package runreconcile

import (
	"context"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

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
	controlName := emergencyControlName(c.reconciler.config.EmergencyControlName)
	operatorNamespace := c.reconciler.config.OperatorNamespace
	return ctrl.NewControllerManagedBy(mgr).
		For(&validationv1alpha1.ValidationRun{}).
		Watches(&validationv1alpha1.EmergencyControl{}, handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, object client.Object) []reconcile.Request {
			if object.GetName() != controlName {
				return nil
			}
			runs := &validationv1alpha1.ValidationRunList{}
			if err := mgr.GetClient().List(ctx, runs, client.InNamespace(operatorNamespace)); err != nil {
				return nil
			}
			requests := []reconcile.Request{}
			for _, run := range runs.Items {
				if forwardSuspendPhase(run.Status.Phase) {
					requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&run)})
				}
			}
			return requests
		})).
		Named("validationrun").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Complete(c)
}
