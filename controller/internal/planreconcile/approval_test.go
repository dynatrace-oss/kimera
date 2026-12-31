package planreconcile

import (
	"context"
	"errors"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	remediationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
)

const (
	gatePlanUID    = "11111111-1111-4111-8111-111111111111"
	gateOtherUID   = "22222222-2222-4222-8222-222222222222"
	gateWorkload   = "33333333-3333-4333-8333-333333333333"
	gateNamespace  = "44444444-4444-4444-8444-444444444444"
	gateOperatorNS = "kimera-system"
	gateDigest     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	gateOtherDig   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// digestVerifier accepts only a receipt bound to boundDigest, as the real verifier does.
type digestVerifier struct {
	boundDigest string
	calls       int
	facts       approval.RunFacts
}

func (v *digestVerifier) Verify(_ context.Context, _ string, run approval.RunFacts) (*approval.Grant, error) {
	v.calls++
	v.facts = run
	if run.PlanDigest != v.boundDigest {
		return nil, approval.ErrPlanDigestMismatch
	}
	return &approval.Grant{PlanDigest: run.PlanDigest}, nil
}

type noQuarantine struct{ blocked bool }

func (q noQuarantine) Blocks(context.Context, validationv1alpha1.RunTarget, []operatorconfig.NamespaceIdentity) (bool, error) {
	return q.blocked, nil
}

type recordingLocker struct {
	acquires int
	inner    TargetLocker
}

func (l *recordingLocker) Acquire(ctx context.Context, set []runcontrol.TargetLock, holder string) (runcontrol.LockAcquisition, error) {
	l.acquires++
	return l.inner.Acquire(ctx, set, holder)
}

func (l *recordingLocker) Release(ctx context.Context, set []runcontrol.TargetLock, holder string) error {
	return l.inner.Release(ctx, set, holder)
}

func gatePlan() *remediationv1alpha1.RemediationPlan {
	return &remediationv1alpha1.RemediationPlan{
		ObjectMeta: metav1.ObjectMeta{Name: "plan", UID: types.UID(gatePlanUID)},
		Spec:       remediationv1alpha1.RemediationPlanSpec{ProposalDigest: gateDigest},
	}
}

func gateBinding() PlanBinding {
	return PlanBinding{
		ClusterUID: "cluster",
		Target: validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{
			{Name: "unguard", Workloads: []validationv1alpha1.WorkloadRef{{UID: gateWorkload}}},
		}},
		Managed: []operatorconfig.NamespaceIdentity{{Name: "unguard", UID: gateNamespace}},
	}
}

func gateLocker(t *testing.T, objects ...client.Object) (*recordingLocker, client.Client) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := coordinationv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
	manager := runcontrol.NewTargetLockManager(c, c, gateOperatorNS, func() time.Time { return time.Unix(100, 0) })
	return &recordingLocker{inner: manager}, c
}

func TestPlanApprovalBindsPlanDigest(t *testing.T) {
	locker, _ := gateLocker(t)
	verifier := &digestVerifier{boundDigest: gateOtherDig}
	gate := &PlanApprovalGate{Verifier: verifier, Locker: locker, Quarantine: noQuarantine{}}

	_, err := gate.Authorize(t.Context(), gatePlan(), "receipt", gateBinding())
	if !errors.Is(err, ErrApprovalInvalid) || !errors.Is(err, approval.ErrPlanDigestMismatch) {
		t.Fatalf("receipt for another digest: got %v", err)
	}
	if verifier.facts.PlanDigest != gateDigest {
		t.Fatalf("facts plan digest %q, want spec.proposalDigest", verifier.facts.PlanDigest)
	}
	if locker.acquires != 0 {
		t.Fatal("lock acquired before a valid receipt")
	}

	verifier.boundDigest = gateDigest
	auth, err := gate.Authorize(t.Context(), gatePlan(), "receipt", gateBinding())
	if err != nil {
		t.Fatal(err)
	}
	if auth.Grant.PlanDigest != gateDigest || len(auth.Locks) != 1 || auth.Holder != gatePlanUID {
		t.Fatalf("unexpected authorization: %+v", auth)
	}
	if got := verifier.facts; got.ClusterUID != "cluster" || len(got.NamespaceUIDs) != 1 || got.NamespaceUIDs[0] != gateNamespace || len(got.TargetUIDs) != 1 || got.TargetUIDs[0] != gateWorkload {
		t.Fatalf("facts not mapped from binding: %+v", got)
	}
}

func TestPlanRefusedWithoutReceipt(t *testing.T) {
	locker, _ := gateLocker(t)
	verifier := &digestVerifier{boundDigest: gateDigest}
	gate := &PlanApprovalGate{Verifier: verifier, Locker: locker, Quarantine: noQuarantine{}}

	_, err := gate.Authorize(t.Context(), gatePlan(), "", gateBinding())
	if !errors.Is(err, ErrApprovalMissing) {
		t.Fatalf("empty receipt: got %v", err)
	}
	if verifier.calls != 0 || locker.acquires != 0 {
		t.Fatalf("side effect before receipt: verify %d, acquire %d", verifier.calls, locker.acquires)
	}
}

func TestPlanRefusedWhenTargetLocked(t *testing.T) {
	heldLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: "unguard", Name: runcontrol.WorkloadLockPrefix + gateWorkload},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: new(gateOtherUID)},
	}
	otherRun := &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{Namespace: gateOperatorNS, Name: "other", UID: types.UID(gateOtherUID)},
		Status:     validationv1alpha1.ValidationRunStatus{Phase: validationv1alpha1.PhaseExecuting},
	}
	locker, c := gateLocker(t, heldLease, otherRun)
	verifier := &digestVerifier{boundDigest: gateDigest}

	gate := &PlanApprovalGate{Verifier: verifier, Locker: locker, Quarantine: noQuarantine{}}
	if _, err := gate.Authorize(t.Context(), gatePlan(), "receipt", gateBinding()); !errors.Is(err, ErrTargetLocked) {
		t.Fatalf("lock held by another holder: got %v", err)
	}
	lease := &coordinationv1.Lease{}
	key := client.ObjectKey{Namespace: "unguard", Name: runcontrol.WorkloadLockPrefix + gateWorkload}
	if err := c.Get(t.Context(), key, lease); err != nil || *lease.Spec.HolderIdentity != gateOtherUID {
		t.Fatalf("foreign lock disturbed: %v", err)
	}

	quarantined := &PlanApprovalGate{Verifier: verifier, Locker: locker, Quarantine: noQuarantine{blocked: true}}
	acquires := locker.acquires
	if _, err := quarantined.Authorize(t.Context(), gatePlan(), "receipt", gateBinding()); !errors.Is(err, ErrTargetQuarantined) {
		t.Fatalf("quarantine active: got %v", err)
	}
	if locker.acquires != acquires {
		t.Fatal("lock attempted while quarantined")
	}
}
