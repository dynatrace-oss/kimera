package planreconcile

import (
	"context"
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	v1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
)

type fakeApplier struct {
	applies, reverts int
	applyErr         error
}

func (a *fakeApplier) Apply(context.Context, *v1alpha1.RemediationPlan, string) (bool, error) {
	a.applies++
	return a.applyErr == nil, a.applyErr
}

func (a *fakeApplier) Revert(context.Context, *v1alpha1.RemediationPlan, string) (bool, error) {
	a.reverts++
	return true, nil
}

// scriptedObserver returns its readings in order and repeats the last one.
type scriptedObserver struct {
	readings []Observation
	calls    int
}

func (o *scriptedObserver) Observe(context.Context, *v1alpha1.RemediationPlan) (Observation, error) {
	i := min(o.calls, len(o.readings)-1)
	o.calls++
	return o.readings[i], nil
}

type memoryBaselines map[string]Observation

func (m memoryBaselines) Save(_ context.Context, id string, o Observation) error {
	m[id] = o
	return nil
}

func (m memoryBaselines) Load(_ context.Context, id string) (Observation, bool, error) {
	o, ok := m[id]
	return o, ok, nil
}

type heldLocker struct{ acquires, releases int }

func (l *heldLocker) Acquire(context.Context, []runcontrol.TargetLock, string) (runcontrol.LockAcquisition, error) {
	l.acquires++
	return runcontrol.LockAcquisition{Held: true}, nil
}

func (l *heldLocker) Release(context.Context, []runcontrol.TargetLock, string) error {
	l.releases++
	return nil
}

func reading(findingPresent, serviceHealthy, topologyHealthy bool) Observation {
	return Observation{
		FindingPresent: findingPresent,
		Health:         map[v1alpha1.BaselineName]bool{v1alpha1.BaselineServiceHealth: serviceHealthy, v1alpha1.BaselineTopology: topologyHealthy},
		Coverage:       map[v1alpha1.BaselineName]bool{v1alpha1.BaselineServiceHealth: true, v1alpha1.BaselineTopology: true},
	}
}

type harness struct {
	r        *Reconciler
	c        client.Client
	applier  *fakeApplier
	observer *scriptedObserver
	verifier *digestVerifier
	locker   *heldLocker
	now      time.Time
}

func newHarness(t *testing.T, approvalRef string, readings ...Observation) *harness {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	plan := &v1alpha1.RemediationPlan{
		ObjectMeta: metav1.ObjectMeta{Namespace: gateOperatorNS, Name: "plan", UID: types.UID(gatePlanUID), Generation: 1},
		Spec: v1alpha1.RemediationPlanSpec{
			ProposalDigest:       gateDigest,
			ApprovalRef:          approvalRef,
			HealthGuard:          v1alpha1.HealthGuard{RequiredBaselines: []string{"service-health", "topology"}},
			StabilizationSeconds: 60,
		},
		Status: v1alpha1.RemediationPlanStatus{Phase: v1alpha1.PlanPhaseAwaitingApproval},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(plan).WithStatusSubresource(plan).Build()
	h := &harness{
		c: c, applier: &fakeApplier{}, observer: &scriptedObserver{readings: readings},
		verifier: &digestVerifier{boundDigest: gateDigest}, locker: &heldLocker{}, now: time.Unix(1000, 0).UTC(),
	}
	h.r = &Reconciler{
		Client:    c,
		Gate:      &PlanApprovalGate{Verifier: h.verifier, Locker: h.locker, Quarantine: noQuarantine{}},
		Applier:   h.applier,
		Observer:  h.observer,
		Baselines: memoryBaselines{},
		Resolve: func(context.Context, *v1alpha1.RemediationPlan) (string, PlanBinding, error) {
			return "receipt", gateBinding(), nil
		},
		Clock: func() time.Time { return h.now },
	}
	return h
}

var planKey = client.ObjectKey{Namespace: gateOperatorNS, Name: "plan"}

func (h *harness) plan(t *testing.T) *v1alpha1.RemediationPlan {
	t.Helper()
	p := &v1alpha1.RemediationPlan{}
	if err := h.c.Get(t.Context(), planKey, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// drive reconciles until the plan stops requeueing, advancing the clock over each wait.
func (h *harness) drive(t *testing.T) {
	t.Helper()
	for range 40 {
		res, err := h.r.Reconcile(t.Context(), reconcile.Request{NamespacedName: planKey})
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case res.RequeueAfter > 0:
			h.now = h.now.Add(res.RequeueAfter)
		default:
			return
		}
	}
	t.Fatal("plan did not settle")
}

func hasCondition(p *v1alpha1.RemediationPlan, condType string) bool {
	return findCondition(p, condType) != nil
}

func TestReconcileWithoutApprovalNeverCallsApplier(t *testing.T) {
	h := newHarness(t, "", reading(true, true, true))
	h.drive(t)
	h.drive(t)
	if h.applier.applies != 0 || h.applier.reverts != 0 || h.verifier.calls != 0 || h.observer.calls != 0 {
		t.Fatalf("side effect without approval: %+v verify %d observe %d", h.applier, h.verifier.calls, h.observer.calls)
	}
	if got := h.plan(t).Status.Phase; got != v1alpha1.PlanPhaseAwaitingApproval {
		t.Fatalf("phase %q, want AwaitingApproval", got)
	}
}

func TestReconcileIdempotentByOperationID(t *testing.T) {
	h := newHarness(t, "appr", reading(true, true, true), reading(false, true, true))
	for range 20 {
		if _, err := h.r.Reconcile(t.Context(), reconcile.Request{NamespacedName: planKey}); err != nil {
			t.Fatal(err)
		}
		if hasCondition(h.plan(t), ConditionChangeApplied) {
			break
		}
	}
	if h.applier.applies != 1 {
		t.Fatalf("apply calls %d before recorded repeat, want 1", h.applier.applies)
	}
	for range 3 {
		if _, err := h.r.Reconcile(t.Context(), reconcile.Request{NamespacedName: planKey}); err != nil {
			t.Fatal(err)
		}
	}
	h.drive(t)
	h.drive(t)
	p := h.plan(t)
	if h.applier.applies != 1 || h.applier.reverts != 0 {
		t.Fatalf("applies %d reverts %d, want 1 and 0", h.applier.applies, h.applier.reverts)
	}
	if p.Status.Phase != v1alpha1.PlanPhaseCompleted || p.Status.Outcome != v1alpha1.PlanOutcomeSucceeded {
		t.Fatalf("phase %q outcome %q, want Completed Succeeded", p.Status.Phase, p.Status.Outcome)
	}
	if h.locker.releases != 1 {
		t.Fatalf("lock releases %d, want 1", h.locker.releases)
	}
}

func TestReconcileRegressedVerdictReverts(t *testing.T) {
	h := newHarness(t, "appr", reading(true, true, true), reading(false, false, true), reading(true, true, true))
	h.drive(t)
	p := h.plan(t)
	if p.Status.RemediationResult != v1alpha1.RemediationRegressed {
		t.Fatalf("result %q, want REGRESSED", p.Status.RemediationResult)
	}
	if h.applier.reverts != 1 || p.Status.Phase != v1alpha1.PlanPhaseCompleted || p.Status.Outcome != v1alpha1.PlanOutcomeFailed {
		t.Fatalf("reverts %d phase %q outcome %q", h.applier.reverts, p.Status.Phase, p.Status.Outcome)
	}
}

func TestReconcileFailedApplyReverts(t *testing.T) {
	h := newHarness(t, "appr", reading(true, true, true))
	h.applier.applyErr = errors.New("patch rejected")
	h.drive(t)
	p := h.plan(t)
	if h.applier.applies != 1 || h.applier.reverts != 1 || p.Status.Phase != v1alpha1.PlanPhaseCompleted {
		t.Fatalf("applies %d reverts %d phase %q", h.applier.applies, h.applier.reverts, p.Status.Phase)
	}
	if cond := findCondition(p, ConditionChangeApplied); cond == nil || cond.Status != apicommon.ConditionFalse {
		t.Fatalf("failed apply not recorded: %+v", cond)
	}
}

func TestReconcileVerifiesPostRevertEquivalence(t *testing.T) {
	tests := []struct {
		name       string
		postRevert Observation
		wantPhase  v1alpha1.PlanPhase
		wantVerif  apicommon.ConditionStatus
	}{
		{"restored", reading(true, true, true), v1alpha1.PlanPhaseCompleted, apicommon.ConditionTrue},
		{"diverged", reading(true, true, false), v1alpha1.PlanPhaseManualRecoveryRequired, apicommon.ConditionFalse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Finding still present after the change gives INEFFECTIVE, so the plan reverts.
			h := newHarness(t, "appr", reading(true, true, true), reading(true, true, true), tt.postRevert)
			h.drive(t)
			p := h.plan(t)
			if p.Status.RemediationResult != v1alpha1.RemediationIneffective || h.applier.reverts != 1 {
				t.Fatalf("result %q reverts %d", p.Status.RemediationResult, h.applier.reverts)
			}
			if p.Status.Phase != tt.wantPhase {
				t.Fatalf("phase %q, want %q", p.Status.Phase, tt.wantPhase)
			}
			if cond := findCondition(p, ConditionRevertVerified); cond == nil || cond.Status != tt.wantVerif {
				t.Fatalf("revert verification %+v, want %q", cond, tt.wantVerif)
			}
			if h.locker.releases != 1 || !hasCondition(p, ConditionLockReleased) {
				t.Fatalf("lock releases %d", h.locker.releases)
			}
		})
	}
}
