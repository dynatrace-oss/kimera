package controlreconcile

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

type ReconcilerDependencies struct {
	Reader      client.Reader
	Writer      client.Client
	ControlName string
}

type Reconciler struct {
	reader      client.Reader
	writer      client.Client
	controlName string
}

func NewReconciler(deps ReconcilerDependencies) *Reconciler {
	name := deps.ControlName
	if name == "" {
		name = "global"
	}
	return &Reconciler{reader: deps.Reader, writer: deps.Writer, controlName: name}
}

func (r *Reconciler) Reconcile(ctx context.Context, key client.ObjectKey) (reconcile.Result, error) {
	if key.Name != r.controlName {
		return reconcile.Result{}, nil
	}
	control := &validationv1alpha1.EmergencyControl{}
	if err := r.reader.Get(ctx, key, control); err != nil {
		if apierrors.IsNotFound(err) {
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, fmt.Errorf("read emergencycontrol: %w", err)
	}
	if control.Status.ObservedGeneration == control.Generation {
		return reconcile.Result{}, nil
	}
	control.Status.ObservedGeneration = control.Generation
	if err := r.writer.Status().Update(ctx, control); err != nil {
		return reconcile.Result{}, fmt.Errorf("write emergencycontrol status: %w", err)
	}
	stored := &validationv1alpha1.EmergencyControl{}
	if err := r.reader.Get(ctx, key, stored); err != nil {
		return reconcile.Result{}, fmt.Errorf("read back emergencycontrol status: %w", err)
	}
	if stored.Status.ObservedGeneration != stored.Generation {
		return reconcile.Result{}, fmt.Errorf("verify emergencycontrol status: observedGeneration %d, generation %d", stored.Status.ObservedGeneration, stored.Generation)
	}
	return reconcile.Result{}, nil
}
