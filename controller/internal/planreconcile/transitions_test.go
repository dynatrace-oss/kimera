package planreconcile

import (
	"testing"
	"time"

	v1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
)

func validRetained() RetainedChange {
	return RetainedChange{
		Owner:             "lab-owner",
		ExpiresAt:         time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		RecoveryProcedure: "re-apply change set",
	}
}

func TestTransitionDefaultsToProposeOnly(t *testing.T) {
	tests := []struct {
		name  string
		facts PlanFacts
		want  v1alpha1.PlanPhase
	}{
		{
			name:  "accepted plan awaits approval",
			facts: PlanFacts{Phase: v1alpha1.PlanPhaseAccepted},
			want:  v1alpha1.PlanPhaseAwaitingApproval,
		},
		{
			name:  "no approvalRef stays awaiting approval",
			facts: PlanFacts{Phase: v1alpha1.PlanPhaseAwaitingApproval, ApprovalVerified: true},
			want:  v1alpha1.PlanPhaseAwaitingApproval,
		},
		{
			name:  "unverified approval stays awaiting approval",
			facts: PlanFacts{Phase: v1alpha1.PlanPhaseAwaitingApproval, HasApprovalRef: true},
			want:  v1alpha1.PlanPhaseAwaitingApproval,
		},
		{
			name:  "verified approval executes",
			facts: PlanFacts{Phase: v1alpha1.PlanPhaseAwaitingApproval, HasApprovalRef: true, ApprovalVerified: true},
			want:  v1alpha1.PlanPhaseExecuting,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EvaluatePlanTransition(tt.facts); got.Phase != tt.want || got.Revert {
				t.Fatalf("got %+v, want phase %s without revert", got, tt.want)
			}
		})
	}
}

func TestTransitionRevertsIneffectiveAndRegressed(t *testing.T) {
	tests := []struct {
		name  string
		facts PlanFacts
	}{
		{
			name:  "failed direct change in executing",
			facts: PlanFacts{Phase: v1alpha1.PlanPhaseExecuting, DirectChangeFailed: true},
		},
		{
			name:  "ineffective result",
			facts: PlanFacts{Phase: v1alpha1.PlanPhaseVerifying, Result: v1alpha1.RemediationIneffective},
		},
		{
			name:  "regressed result",
			facts: PlanFacts{Phase: v1alpha1.PlanPhaseVerifying, Result: v1alpha1.RemediationRegressed},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EvaluatePlanTransition(tt.facts)
			if got.Phase != v1alpha1.PlanPhaseVerifying || !got.Revert {
				t.Fatalf("got %+v, want revert in verifying", got)
			}
		})
	}
}

func TestTransitionLabRevertsAfterVerified(t *testing.T) {
	tests := []struct {
		name       string
		facts      PlanFacts
		wantPhase  v1alpha1.PlanPhase
		wantRevert bool
	}{
		{
			name:       "lab verified without retained change reverts",
			facts:      PlanFacts{Phase: v1alpha1.PlanPhaseVerifying, Lab: true, Result: v1alpha1.RemediationVerified},
			wantPhase:  v1alpha1.PlanPhaseVerifying,
			wantRevert: true,
		},
		{
			name: "lab verified after revert completes",
			facts: PlanFacts{
				Phase: v1alpha1.PlanPhaseVerifying, Lab: true, Result: v1alpha1.RemediationVerified, RevertDone: true,
			},
			wantPhase: v1alpha1.PlanPhaseCompleted,
		},
		{
			name: "lab verified with retained change completes",
			facts: PlanFacts{
				Phase: v1alpha1.PlanPhaseVerifying, Lab: true, Result: v1alpha1.RemediationVerified,
				Retained: validRetained(),
			},
			wantPhase: v1alpha1.PlanPhaseCompleted,
		},
		{
			name:      "non-lab verified completes without revert",
			facts:     PlanFacts{Phase: v1alpha1.PlanPhaseVerifying, Result: v1alpha1.RemediationVerified},
			wantPhase: v1alpha1.PlanPhaseCompleted,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EvaluatePlanTransition(tt.facts)
			if got.Phase != tt.wantPhase || got.Revert != tt.wantRevert {
				t.Fatalf("got %+v, want phase %s revert %t", got, tt.wantPhase, tt.wantRevert)
			}
		})
	}
}

func TestTransitionRetainedChangeNeedsOwnerExpiryRecovery(t *testing.T) {
	missingOwner := validRetained()
	missingOwner.Owner = ""
	missingExpiry := validRetained()
	missingExpiry.ExpiresAt = time.Time{}
	missingRecovery := validRetained()
	missingRecovery.RecoveryProcedure = ""

	tests := []struct {
		name       string
		retained   RetainedChange
		wantRevert bool
	}{
		{name: "complete record keeps change", retained: validRetained(), wantRevert: false},
		{name: "missing owner reverts", retained: missingOwner, wantRevert: true},
		{name: "missing expiry reverts", retained: missingExpiry, wantRevert: true},
		{name: "missing recovery reverts", retained: missingRecovery, wantRevert: true},
		{name: "empty record reverts", retained: RetainedChange{}, wantRevert: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EvaluatePlanTransition(PlanFacts{
				Phase: v1alpha1.PlanPhaseVerifying, Lab: true,
				Result: v1alpha1.RemediationVerified, Retained: tt.retained,
			})
			if got.Revert != tt.wantRevert {
				t.Fatalf("got %+v, want revert %t", got, tt.wantRevert)
			}
		})
	}
}

func TestTransitionRevertFailureIsManualRecovery(t *testing.T) {
	tests := []struct {
		name  string
		facts PlanFacts
	}{
		{
			name:  "revert failure after ineffective result",
			facts: PlanFacts{Phase: v1alpha1.PlanPhaseVerifying, Result: v1alpha1.RemediationIneffective, RevertFailed: true},
		},
		{
			name:  "revert failure after failed direct change",
			facts: PlanFacts{Phase: v1alpha1.PlanPhaseExecuting, DirectChangeFailed: true, RevertFailed: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EvaluatePlanTransition(tt.facts); got.Phase != v1alpha1.PlanPhaseManualRecoveryRequired {
				t.Fatalf("got %+v, want manual recovery", got)
			}
		})
	}
}
