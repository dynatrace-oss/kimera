package nonceretention

import (
	"context"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

const defaultRetention = 168 * time.Hour

type ReconcilerDependencies struct {
	Reader    client.Reader
	Writer    client.Client
	Retention time.Duration
	Clock     func() time.Time
	Events    events.EventRecorder
}

type Reconciler struct {
	reader    client.Reader
	writer    client.Client
	retention time.Duration
	clock     func() time.Time
	events    events.EventRecorder
}

func NewReconciler(deps ReconcilerDependencies) *Reconciler {
	clock := deps.Clock
	if clock == nil {
		clock = time.Now
	}
	retention := deps.Retention
	if retention == 0 {
		retention = defaultRetention
	}
	return &Reconciler{reader: deps.Reader, writer: deps.Writer, retention: retention, clock: clock, events: deps.Events}
}

func (r *Reconciler) Reconcile(ctx context.Context, key client.ObjectKey) (reconcile.Result, error) {
	nonce := &validationv1alpha1.ApprovalNonce{}
	if err := r.reader.Get(ctx, key, nonce); err != nil {
		if apierrors.IsNotFound(err) {
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, fmt.Errorf("read approvalnonce: %w", err)
	}
	expiresAt, err := time.Parse(time.RFC3339, string(nonce.Spec.ExpiresAt))
	if err != nil {
		if r.events != nil {
			r.events.Eventf(nonce, nil, "Warning", "ApprovalNonceRetentionMalformed", "RetainApprovalNonce", "ApprovalNonce expiry is malformed; retention deletion is disabled for this record.")
		}
		return reconcile.Result{}, nil
	}
	deleteAt := expiresAt.Add(r.retention)
	now := r.clock()
	if now.Before(deleteAt) {
		return reconcile.Result{RequeueAfter: deleteAt.Sub(now)}, nil
	}
	uid := nonce.UID
	resourceVersion := nonce.ResourceVersion
	if err := r.writer.Delete(ctx, nonce, &client.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &resourceVersion}}); err != nil {
		if apierrors.IsNotFound(err) {
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, fmt.Errorf("delete retained approvalnonce: %w", err)
	}
	return reconcile.Result{}, nil
}
