package planreconcile

import (
	"context"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	v1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
)

// Condition types that record each durable step. Status is the only memory of the reconciler.
const (
	ConditionBaselineRecorded = "BaselineRecorded"
	ConditionChangeApplied    = "ChangeApplied"
	ConditionChangeReverted   = "ChangeReverted"
	ConditionRevertVerified   = "RevertVerified"
	ConditionLockReleased     = "LockReleased"
)

const defaultRecheck = 30 * time.Second

// Applier changes and restores the target. Both calls are idempotent by operation ID and report
// whether they changed anything.
type Applier interface {
	Apply(ctx context.Context, plan *v1alpha1.RemediationPlan, operationID string) (bool, error)
	Revert(ctx context.Context, plan *v1alpha1.RemediationPlan, operationID string) (bool, error)
}

// Observer reads the current state of the plan target.
type Observer interface {
	Observe(ctx context.Context, plan *v1alpha1.RemediationPlan) (Observation, error)
}

// BaselineStore keeps the before-baseline across reconciles, keyed by operation ID.
type BaselineStore interface {
	Save(ctx context.Context, operationID string, baseline Observation) error
	Load(ctx context.Context, operationID string) (Observation, bool, error)
}

// Reconciler drives a RemediationPlan from its status alone. Resolve returns the approval
// receipt and the independently established binding for a plan. Lab is optional.
type Reconciler struct {
	Client    client.Client
	Gate      *PlanApprovalGate
	Applier   Applier
	Observer  Observer
	Baselines BaselineStore
	Resolve   func(ctx context.Context, plan *v1alpha1.RemediationPlan) (string, PlanBinding, error)
	Lab       func(plan *v1alpha1.RemediationPlan) (bool, RetainedChange)
	Clock     func() time.Time
	// Recheck is the requeue delay while a verdict is inconclusive or a target lock is held.
	Recheck time.Duration
}

// requeue re-enters at once; Result.Requeue is deprecated.
var requeue = reconcile.Result{RequeueAfter: time.Nanosecond}

// Reconcile performs at most one durable step and requeues until the plan is terminal.
func (r *Reconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	plan := &v1alpha1.RemediationPlan{}
	if err := r.Client.Get(ctx, req.NamespacedName, plan); err != nil {
		if apierrors.IsNotFound(err) {
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, fmt.Errorf("get remediation plan: %w", err)
	}
	if !plan.DeletionTimestamp.IsZero() || plan.Spec.Suspend {
		return reconcile.Result{}, nil
	}
	switch plan.Status.Phase {
	case "", v1alpha1.PlanPhaseAccepted:
		return r.advance(ctx, plan, EvaluatePlanTransition(PlanFacts{Phase: plan.Status.Phase}))
	case v1alpha1.PlanPhaseAwaitingApproval:
		return r.awaitApproval(ctx, plan)
	case v1alpha1.PlanPhaseExecuting:
		return r.execute(ctx, plan)
	case v1alpha1.PlanPhaseVerifying:
		return r.verify(ctx, plan)
	default:
		return reconcile.Result{}, r.releaseOnce(ctx, plan)
	}
}

func (r *Reconciler) awaitApproval(ctx context.Context, plan *v1alpha1.RemediationPlan) (reconcile.Result, error) {
	facts := PlanFacts{Phase: plan.Status.Phase, HasApprovalRef: plan.Spec.ApprovalRef != ""}
	if !facts.HasApprovalRef {
		return reconcile.Result{}, nil
	}
	receipt, binding, err := r.Resolve(ctx, plan)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("resolve plan approval: %w", err)
	}
	if _, err := r.Gate.Authorize(ctx, plan, receipt, binding); err != nil {
		if errors.Is(err, ErrTargetLocked) || errors.Is(err, ErrTargetQuarantined) {
			return reconcile.Result{RequeueAfter: r.recheck()}, nil
		}
		return reconcile.Result{}, fmt.Errorf("authorize plan: %w", err)
	}
	facts.ApprovalVerified = true
	return r.advance(ctx, plan, EvaluatePlanTransition(facts))
}

func (r *Reconciler) execute(ctx context.Context, plan *v1alpha1.RemediationPlan) (reconcile.Result, error) {
	opID := string(plan.UID)
	if findCondition(plan, ConditionBaselineRecorded) == nil {
		before, err := r.Observer.Observe(ctx, plan)
		if err != nil {
			return reconcile.Result{}, fmt.Errorf("observe before baseline: %w", err)
		}
		if err := r.Baselines.Save(ctx, opID, before); err != nil {
			return reconcile.Result{}, fmt.Errorf("save before baseline: %w", err)
		}
		return r.record(ctx, plan, ConditionBaselineRecorded, apicommon.ConditionTrue, "Recorded", opID)
	}
	applied := findCondition(plan, ConditionChangeApplied)
	if applied == nil {
		// A crash between Apply and the write repeats Apply; the Applier is idempotent by ID.
		if _, err := r.Applier.Apply(ctx, plan, opID); err != nil {
			return r.record(ctx, plan, ConditionChangeApplied, apicommon.ConditionFalse, "ApplyFailed", err.Error())
		}
		return r.record(ctx, plan, ConditionChangeApplied, apicommon.ConditionTrue, "Applied", opID)
	}
	facts := PlanFacts{
		Phase:              v1alpha1.PlanPhaseExecuting,
		DirectChangeFailed: applied.Status != apicommon.ConditionTrue,
		ExecutionFinished:  true,
	}
	if !facts.DirectChangeFailed {
		appliedAt, err := time.Parse(time.RFC3339, string(applied.LastTransitionTime))
		if err != nil {
			return reconcile.Result{}, fmt.Errorf("parse change applied time: %w", err)
		}
		due := appliedAt.Add(time.Duration(plan.Spec.StabilizationSeconds) * time.Second)
		if wait := due.Sub(r.now()); wait > 0 {
			return reconcile.Result{RequeueAfter: wait}, nil
		}
	}
	return r.advance(ctx, plan, EvaluatePlanTransition(facts))
}

func (r *Reconciler) verify(ctx context.Context, plan *v1alpha1.RemediationPlan) (reconcile.Result, error) {
	opID := string(plan.UID)
	facts := r.verifyFacts(plan)
	if findCondition(plan, ConditionChangeReverted) == nil && !facts.DirectChangeFailed && !decided(plan.Status.RemediationResult) {
		return r.judge(ctx, plan, opID)
	}
	step := EvaluatePlanTransition(facts)
	if step.Phase != v1alpha1.PlanPhaseVerifying {
		return r.advance(ctx, plan, step)
	}
	if !step.Revert {
		return reconcile.Result{RequeueAfter: r.recheck()}, nil
	}
	reverted := findCondition(plan, ConditionChangeReverted)
	if reverted == nil {
		if _, err := r.Applier.Revert(ctx, plan, opID); err != nil {
			return r.record(ctx, plan, ConditionChangeReverted, apicommon.ConditionFalse, "RevertFailed", err.Error())
		}
		return r.record(ctx, plan, ConditionChangeReverted, apicommon.ConditionTrue, "Reverted", opID)
	}
	if reverted.Status == apicommon.ConditionTrue && findCondition(plan, ConditionRevertVerified) == nil {
		return r.checkEquivalence(ctx, plan, opID)
	}
	return reconcile.Result{RequeueAfter: r.recheck()}, nil
}

// judge observes after the change and records the verdict.
func (r *Reconciler) judge(ctx context.Context, plan *v1alpha1.RemediationPlan, opID string) (reconcile.Result, error) {
	before, ok, err := r.Baselines.Load(ctx, opID)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("load before baseline: %w", err)
	}
	if !ok {
		return reconcile.Result{}, fmt.Errorf("load before baseline: operation %s has none", opID)
	}
	after, err := r.Observer.Observe(ctx, plan)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("observe after change: %w", err)
	}
	result, _ := Verdict(before, after, plan.Spec.HealthGuard.RequiredBaselines)
	if result == plan.Status.RemediationResult {
		return reconcile.Result{RequeueAfter: r.recheck()}, nil
	}
	plan.Status.RemediationResult = result
	if err := r.writeStatus(ctx, plan); err != nil {
		return reconcile.Result{}, err
	}
	if decided(result) {
		return requeue, nil
	}
	return reconcile.Result{RequeueAfter: r.recheck()}, nil
}

// checkEquivalence compares a fresh observation with the before-baseline.
func (r *Reconciler) checkEquivalence(ctx context.Context, plan *v1alpha1.RemediationPlan, opID string) (reconcile.Result, error) {
	before, ok, err := r.Baselines.Load(ctx, opID)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("load before baseline: %w", err)
	}
	if !ok {
		return reconcile.Result{}, fmt.Errorf("load before baseline: operation %s has none", opID)
	}
	now, err := r.Observer.Observe(ctx, plan)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("observe after revert: %w", err)
	}
	if equivalent(before, now, plan.Spec.HealthGuard.RequiredBaselines) {
		return r.record(ctx, plan, ConditionRevertVerified, apicommon.ConditionTrue, "Equivalent", opID)
	}
	return r.record(ctx, plan, ConditionRevertVerified, apicommon.ConditionFalse, "Diverged", opID)
}

func (r *Reconciler) verifyFacts(plan *v1alpha1.RemediationPlan) PlanFacts {
	applied := findCondition(plan, ConditionChangeApplied)
	reverted := findCondition(plan, ConditionChangeReverted)
	verified := findCondition(plan, ConditionRevertVerified)
	facts := PlanFacts{
		Phase:              v1alpha1.PlanPhaseVerifying,
		DirectChangeFailed: applied != nil && applied.Status != apicommon.ConditionTrue,
		Result:             plan.Status.RemediationResult,
		RevertDone:         verified != nil && verified.Status == apicommon.ConditionTrue,
		RevertFailed: (reverted != nil && reverted.Status != apicommon.ConditionTrue) ||
			(verified != nil && verified.Status != apicommon.ConditionTrue),
	}
	if r.Lab != nil {
		facts.Lab, facts.Retained = r.Lab(plan)
	}
	return facts
}

// advance writes the phase of step, with the outcome when the step is terminal.
func (r *Reconciler) advance(ctx context.Context, plan *v1alpha1.RemediationPlan, step PlanStep) (reconcile.Result, error) {
	if step.Phase == plan.Status.Phase {
		return reconcile.Result{}, nil
	}
	plan.Status.Phase = step.Phase
	if step.Phase == v1alpha1.PlanPhaseCompleted {
		plan.Status.Outcome = v1alpha1.PlanOutcomeFailed
		if plan.Status.RemediationResult == v1alpha1.RemediationVerified {
			plan.Status.Outcome = v1alpha1.PlanOutcomeSucceeded
		}
	}
	if err := r.writeStatus(ctx, plan); err != nil {
		return reconcile.Result{}, err
	}
	if step.Phase == v1alpha1.PlanPhaseCompleted || step.Phase == v1alpha1.PlanPhaseManualRecoveryRequired {
		return reconcile.Result{}, r.releaseOnce(ctx, plan)
	}
	return requeue, nil
}

// releaseOnce frees the target lock when work ends and records that it did.
func (r *Reconciler) releaseOnce(ctx context.Context, plan *v1alpha1.RemediationPlan) error {
	if findCondition(plan, ConditionLockReleased) != nil {
		return nil
	}
	_, binding, err := r.Resolve(ctx, plan)
	if err != nil {
		return fmt.Errorf("resolve plan binding: %w", err)
	}
	locks, err := runcontrol.TargetLockSet(binding.Target, binding.Managed)
	if err != nil {
		return fmt.Errorf("compute plan target locks: %w", err)
	}
	if err := r.Gate.Locker.Release(ctx, locks, string(plan.UID)); err != nil {
		return fmt.Errorf("release plan target locks: %w", err)
	}
	_, err = r.record(ctx, plan, ConditionLockReleased, apicommon.ConditionTrue, "Released", string(plan.UID))
	return err
}

func (r *Reconciler) record(ctx context.Context, plan *v1alpha1.RemediationPlan, condType string, status apicommon.ConditionStatus, reason, message string) (reconcile.Result, error) {
	cond := apicommon.Condition{
		Type: condType, Status: status, Reason: reason, Message: truncate(message, 2048),
		ObservedGeneration: plan.Generation,
		LastTransitionTime: apicommon.Timestamp(r.now().UTC().Format(time.RFC3339)),
	}
	conditions := plan.Status.Conditions[:0:0]
	for _, existing := range plan.Status.Conditions {
		if existing.Type != condType {
			conditions = append(conditions, existing)
		}
	}
	plan.Status.Conditions = append(conditions, cond)
	if err := r.writeStatus(ctx, plan); err != nil {
		return reconcile.Result{}, err
	}
	return requeue, nil
}

func (r *Reconciler) writeStatus(ctx context.Context, plan *v1alpha1.RemediationPlan) error {
	plan.Status.ObservedGeneration = plan.Generation
	if err := r.Client.Status().Update(ctx, plan); err != nil {
		return fmt.Errorf("update remediation plan status: %w", err)
	}
	return nil
}

func (r *Reconciler) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

func (r *Reconciler) recheck() time.Duration {
	if r.Recheck > 0 {
		return r.Recheck
	}
	return defaultRecheck
}

func findCondition(plan *v1alpha1.RemediationPlan, condType string) *apicommon.Condition {
	for i := range plan.Status.Conditions {
		if plan.Status.Conditions[i].Type == condType {
			return &plan.Status.Conditions[i]
		}
	}
	return nil
}

// decided reports a verdict that ends verification: the plan is verified or must revert.
func decided(result v1alpha1.RemediationResult) bool {
	switch result {
	case v1alpha1.RemediationVerified, v1alpha1.RemediationIneffective, v1alpha1.RemediationRegressed:
		return true
	default:
		return false
	}
}

// equivalent reports whether every required baseline is observed in both readings with the
// same health.
func equivalent(before, now Observation, required []string) bool {
	for _, name := range required {
		b := v1alpha1.BaselineName(name)
		beforeHealthy, beforeSeen := read(before, b)
		nowHealthy, nowSeen := read(now, b)
		if !beforeSeen || !nowSeen || beforeHealthy != nowHealthy {
			return false
		}
	}
	return true
}

func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit]
}
