package planreconcile

import (
	"context"
	"errors"
	"fmt"

	remediationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
)

var (
	// ErrApprovalMissing marks a plan presented without a receipt.
	ErrApprovalMissing = errors.New("plan approval receipt missing")
	// ErrApprovalInvalid wraps any verifier denial of the receipt.
	ErrApprovalInvalid = errors.New("plan approval receipt invalid")
	// ErrTargetLocked marks a target lock held by another holder.
	ErrTargetLocked = errors.New("plan target lock held")
	// ErrTargetQuarantined marks an active quarantine on the plan target.
	ErrTargetQuarantined = errors.New("plan target quarantined")
)

// ReceiptVerifier is the receipt check the gate calls before any side effect.
type ReceiptVerifier interface {
	Verify(ctx context.Context, receipt string, run approval.RunFacts) (*approval.Grant, error)
}

// TargetLocker acquires and releases the target lock set for one holder.
type TargetLocker interface {
	Acquire(ctx context.Context, set []runcontrol.TargetLock, holder string) (runcontrol.LockAcquisition, error)
	Release(ctx context.Context, set []runcontrol.TargetLock, holder string) error
}

// QuarantineChecker reports whether an active quarantine overlaps the target.
type QuarantineChecker interface {
	Blocks(ctx context.Context, target validationv1alpha1.RunTarget, managed []operatorconfig.NamespaceIdentity) (bool, error)
}

// PlanBinding holds the facts the reconciler established independently of the plan.
type PlanBinding struct {
	ClusterUID   string
	Target       validationv1alpha1.RunTarget
	Managed      []operatorconfig.NamespaceIdentity
	RecipeDigest string
	RecipeRisk   string
	Ceilings     approval.Ceilings
}

// Authorization is the result of a granted gate. The caller releases Locks when work ends.
type Authorization struct {
	Grant  *approval.Grant
	Locks  []runcontrol.TargetLock
	Holder string
}

// PlanApprovalGate authorizes a plan before its first side effect.
type PlanApprovalGate struct {
	Verifier   ReceiptVerifier
	Locker     TargetLocker
	Quarantine QuarantineChecker
}

// FactsForPlan maps a plan to the run facts a receipt must bind. PlanDigest comes from
// spec.proposalDigest.
func FactsForPlan(plan *remediationv1alpha1.RemediationPlan, binding PlanBinding) (approval.RunFacts, error) {
	byName := make(map[string]string, len(binding.Managed))
	for _, namespace := range binding.Managed {
		byName[namespace.Name] = namespace.UID
	}
	namespaceUIDs := []string{}
	targetUIDs := []string{}
	for _, namespace := range binding.Target.Namespaces {
		uid, ok := byName[namespace.Name]
		if !ok {
			return approval.RunFacts{}, fmt.Errorf("map plan facts: namespace %q lacks managed identity", namespace.Name)
		}
		namespaceUIDs = append(namespaceUIDs, uid)
		for _, workload := range namespace.Workloads {
			targetUIDs = append(targetUIDs, workload.UID)
		}
	}
	return approval.RunFacts{
		ClusterUID:    binding.ClusterUID,
		NamespaceUIDs: namespaceUIDs,
		TargetUIDs:    targetUIDs,
		RecipeDigest:  binding.RecipeDigest,
		PlanDigest:    plan.Spec.ProposalDigest,
		RecipeRisk:    binding.RecipeRisk,
		Ceilings:      binding.Ceilings,
	}, nil
}

// Authorize verifies the receipt, checks quarantine, then takes the target lock. It refuses
// with a typed error and no lock held on any failure.
func (g *PlanApprovalGate) Authorize(ctx context.Context, plan *remediationv1alpha1.RemediationPlan, receipt string, binding PlanBinding) (*Authorization, error) {
	if receipt == "" {
		return nil, ErrApprovalMissing
	}
	facts, err := FactsForPlan(plan, binding)
	if err != nil {
		return nil, err
	}
	grant, err := g.Verifier.Verify(ctx, receipt, facts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrApprovalInvalid, err)
	}
	blocked, err := g.Quarantine.Blocks(ctx, binding.Target, binding.Managed)
	if err != nil {
		return nil, fmt.Errorf("check plan target quarantine: %w", err)
	}
	if blocked {
		return nil, ErrTargetQuarantined
	}
	locks, err := runcontrol.TargetLockSet(binding.Target, binding.Managed)
	if err != nil {
		return nil, fmt.Errorf("compute plan target locks: %w", err)
	}
	holder := string(plan.UID)
	acquisition, err := g.Locker.Acquire(ctx, locks, holder)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("acquire plan target locks: %w", err), g.Locker.Release(ctx, locks, holder))
	}
	if !acquisition.Held {
		return nil, fmt.Errorf("%w: %s", ErrTargetLocked, acquisition.Reason)
	}
	return &Authorization{Grant: grant, Locks: locks, Holder: holder}, nil
}
