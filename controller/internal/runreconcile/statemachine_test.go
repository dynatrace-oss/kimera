package runreconcile

import (
	"testing"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

func TestTransitionTable(t *testing.T) {
	tests := []struct {
		name  string
		facts TransitionFacts
		want  validationv1alpha1.RunPhase
	}{
		{
			name:  "T0 first reconcile initializes accepted",
			facts: TransitionFacts{HasStatus: false},
			want:  validationv1alpha1.PhaseAccepted,
		},
		{
			name:  "T1 valid accepted run awaits approval",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseAccepted, StaticValid: true},
			want:  validationv1alpha1.PhaseAwaitingApproval,
		},
		{
			name:  "T2 invalid accepted run cleans",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseAccepted},
			want:  validationv1alpha1.PhaseCleaning,
		},
		{
			name:  "T3 approval pending remains awaiting",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseAwaitingApproval},
			want:  validationv1alpha1.PhaseAwaitingApproval,
		},
		{
			name:  "T4 verified consumed approval prepares",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseAwaitingApproval, ApprovalSatisfied: true},
			want:  validationv1alpha1.PhasePreparing,
		},
		{
			name:  "T5 denied approval cleans",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseAwaitingApproval, ApprovalDenied: true},
			want:  validationv1alpha1.PhaseCleaning,
		},
		{
			name:  "T5 expired approval wait cleans",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseAwaitingApproval, ApprovalWaitExpired: true},
			want:  validationv1alpha1.PhaseCleaning,
		},
		{
			name:  "T6 complete preflight executes",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhasePreparing, PreparationReady: true},
			want:  validationv1alpha1.PhaseExecuting,
		},
		{
			name:  "T7 failed preflight cleans",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhasePreparing, PreparationFailed: true},
			want:  validationv1alpha1.PhaseCleaning,
		},
		{
			name:  "T8 unfinished execution remains executing",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseExecuting},
			want:  validationv1alpha1.PhaseExecuting,
		},
		{
			name:  "T9 completed execution observes",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseExecuting, ExecutionFinished: true},
			want:  validationv1alpha1.PhaseObserving,
		},
		{
			name:  "T10 failed execution cleans",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseExecuting, ExecutionFailed: true},
			want:  validationv1alpha1.PhaseCleaning,
		},
		{
			name:  "T11 finished observation cleans",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseObserving, ObservationFinished: true},
			want:  validationv1alpha1.PhaseCleaning,
		},
		{
			name:  "T12 incomplete cleanup remains cleaning",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCleaning},
			want:  validationv1alpha1.PhaseCleaning,
		},
		{
			name:  "T13 complete cleanup verifies",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCleaning, CleanupComplete: true},
			want:  validationv1alpha1.PhaseCleanupVerified,
		},
		{
			name:  "T14 structural cleanup failure requires manual recovery",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCleaning, CleanupStructuralFailure: true},
			want:  validationv1alpha1.PhaseManualRecoveryRequired,
		},
		{
			name:  "T15 verified post-cleanup state completes",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCleanupVerified, PostCleanupVerified: true},
			want:  validationv1alpha1.PhaseCompleted,
		},
		{
			name:  "T16 post-cleanup residue requires manual recovery",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCleanupVerified, PostCleanupStructuralFailure: true},
			want:  validationv1alpha1.PhaseManualRecoveryRequired,
		},
		{
			name:  "T16 deletion does not suppress the post-cleanup structural funnel",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCleanupVerified, PostCleanupStructuralFailure: true, DeletionRequested: true},
			want:  validationv1alpha1.PhaseManualRecoveryRequired,
		},
		{
			name:  "T16 cancellation does not suppress the post-cleanup structural funnel",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCleanupVerified, PostCleanupStructuralFailure: true, CancelRequested: true},
			want:  validationv1alpha1.PhaseManualRecoveryRequired,
		},
		{
			name:  "T17 manual recovery is halting",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseManualRecoveryRequired},
			want:  validationv1alpha1.PhaseManualRecoveryRequired,
		},
		{
			name:  "T19 requested recovery resumes cleaning",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseManualRecoveryRequired, RecoveryResumeRequested: true},
			want:  validationv1alpha1.PhaseCleaning,
		},
		{
			name:  "T19 deletion does not suppress recovery resume",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseManualRecoveryRequired, RecoveryResumeRequested: true, DeletionRequested: true},
			want:  validationv1alpha1.PhaseCleaning,
		},
		{
			name:  "T18 completed replay is halting",
			facts: TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCompleted},
			want:  validationv1alpha1.PhaseCompleted,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EvaluateTransition(tt.facts).Phase; got != tt.want {
				t.Fatalf("got phase %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTerminalFailureRoutesForwardPhasesToCleaning(t *testing.T) {
	for _, phase := range []validationv1alpha1.RunPhase{
		validationv1alpha1.PhaseAccepted,
		validationv1alpha1.PhaseAwaitingApproval,
		validationv1alpha1.PhasePreparing,
		validationv1alpha1.PhaseExecuting,
		validationv1alpha1.PhaseObserving,
	} {
		t.Run("terminal failure routes "+string(phase), func(t *testing.T) {
			got := EvaluateTransition(TransitionFacts{HasStatus: true, Phase: phase, TerminalFailure: true, StaticValid: true, ApprovalSatisfied: true, PreparationReady: true, ExecutionFinished: true, ObservationFinished: true})
			if got.Phase != validationv1alpha1.PhaseCleaning {
				t.Fatalf("got %q, want Cleaning", got.Phase)
			}
		})
	}
	for _, phase := range []validationv1alpha1.RunPhase{
		validationv1alpha1.PhaseCleaning,
		validationv1alpha1.PhaseCleanupVerified,
	} {
		t.Run("terminal failure does not reroute "+string(phase), func(t *testing.T) {
			got := EvaluateTransition(TransitionFacts{HasStatus: true, Phase: phase, TerminalFailure: true})
			if got.Phase != phase {
				t.Fatalf("got %q, want %q", got.Phase, phase)
			}
		})
	}
}

func TestCrossPhaseCancelDeadlineAndSuspend(t *testing.T) {
	for _, phase := range []validationv1alpha1.RunPhase{
		validationv1alpha1.PhaseAccepted,
		validationv1alpha1.PhaseAwaitingApproval,
		validationv1alpha1.PhasePreparing,
		validationv1alpha1.PhaseExecuting,
		validationv1alpha1.PhaseObserving,
		validationv1alpha1.PhaseCleanupVerified,
	} {
		t.Run("cancel routes "+string(phase)+" to cleaning", func(t *testing.T) {
			got := EvaluateTransition(TransitionFacts{HasStatus: true, Phase: phase, CancelRequested: true, StaticValid: true, ApprovalSatisfied: true, PreparationReady: true, ExecutionFinished: true, ObservationFinished: true, PostCleanupVerified: true})
			if got.Phase != validationv1alpha1.PhaseCleaning {
				t.Fatalf("got %q, want Cleaning", got.Phase)
			}
		})
		t.Run("deadline routes "+string(phase)+" to cleaning", func(t *testing.T) {
			got := EvaluateTransition(TransitionFacts{HasStatus: true, Phase: phase, DeadlinePassed: true, StaticValid: true, ApprovalSatisfied: true, PreparationReady: true, ExecutionFinished: true, ObservationFinished: true, PostCleanupVerified: true})
			if got.Phase != validationv1alpha1.PhaseCleaning {
				t.Fatalf("got %q, want Cleaning", got.Phase)
			}
		})
	}

	suspended := TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhasePreparing, PreparationReady: true, Suspended: true}
	if got := EvaluateTransition(suspended).Phase; got != validationv1alpha1.PhasePreparing {
		t.Fatalf("suspend allowed forward progression to %q", got)
	}
	suspended.DeadlinePassed = true
	if got := EvaluateTransition(suspended).Phase; got != validationv1alpha1.PhaseCleaning {
		t.Fatalf("suspend froze deadline progression: got %q", got)
	}
}

func TestDeletionTransitionRules(t *testing.T) {
	for _, phase := range []validationv1alpha1.RunPhase{
		validationv1alpha1.PhaseAccepted,
		validationv1alpha1.PhaseAwaitingApproval,
		validationv1alpha1.PhasePreparing,
		validationv1alpha1.PhaseExecuting,
		validationv1alpha1.PhaseObserving,
	} {
		t.Run("deletion routes "+string(phase)+" to cleaning", func(t *testing.T) {
			got := EvaluateTransition(TransitionFacts{HasStatus: true, Phase: phase, DeletionRequested: true, StaticValid: true, ApprovalSatisfied: true, PreparationReady: true, ExecutionFinished: true, ObservationFinished: true})
			if got.Phase != validationv1alpha1.PhaseCleaning {
				t.Fatalf("got %q, want Cleaning", got.Phase)
			}
		})
	}

	proven := TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCleanupVerified, DeletionRequested: true, CleanupComplete: true, FixedCompletionOutcome: validationv1alpha1.OutcomeSucceeded, PostCleanupVerified: true}
	if got := EvaluateTransition(proven); got.Phase != validationv1alpha1.PhaseCleanupVerified || got.Outcome != "" {
		t.Fatalf("deletion completion suppression produced %+v", got)
	}
	proven.CleanupComplete = false
	if got := EvaluateTransition(proven); got.Phase != validationv1alpha1.PhaseCleaning {
		t.Fatalf("unproven deleting cleanup went to %q, want Cleaning", got.Phase)
	}
	for _, phase := range []validationv1alpha1.RunPhase{validationv1alpha1.PhaseCompleted, validationv1alpha1.PhaseManualRecoveryRequired} {
		if got := EvaluateTransition(TransitionFacts{HasStatus: true, Phase: phase, DeletionRequested: true}); got.Phase != phase {
			t.Fatalf("deletion rerouted terminal-held phase %s to %s", phase, got.Phase)
		}
	}
}

func TestCleanupVerifiedCancelDeadlinePointOfNoReturn(t *testing.T) {
	for _, tc := range []struct {
		name  string
		facts TransitionFacts
	}{
		{name: "cancel", facts: TransitionFacts{CancelRequested: true}},
		{name: "deadline", facts: TransitionFacts{DeadlinePassed: true}},
	} {
		t.Run(tc.name+" proven cleanup completes", func(t *testing.T) {
			facts := tc.facts
			facts.HasStatus = true
			facts.Phase = validationv1alpha1.PhaseCleanupVerified
			facts.CleanupComplete = true
			facts.FixedCompletionOutcome = validationv1alpha1.OutcomeSucceeded
			facts.PostCleanupVerified = true
			if got := EvaluateTransition(facts); got.Phase != validationv1alpha1.PhaseCompleted || got.Outcome != validationv1alpha1.OutcomeSucceeded {
				t.Fatalf("proven cleanup completed as %+v, want fixed outcome Succeeded", got)
			}
		})
		t.Run(tc.name+" unproven cleanup routes cleaning", func(t *testing.T) {
			facts := tc.facts
			facts.HasStatus = true
			facts.Phase = validationv1alpha1.PhaseCleanupVerified
			facts.PostCleanupVerified = true
			if got := EvaluateTransition(facts); got.Phase != validationv1alpha1.PhaseCleaning {
				t.Fatalf("unproven cleanup went to %q, want Cleaning", got.Phase)
			}
		})
	}
}

func TestCompletionOutcomeRules(t *testing.T) {
	tests := []struct {
		name  string
		facts TransitionFacts
		want  validationv1alpha1.RunOutcome
	}{
		{name: "success", facts: TransitionFacts{}, want: validationv1alpha1.OutcomeSucceeded},
		{name: "terminal failure", facts: TransitionFacts{TerminalFailure: true}, want: validationv1alpha1.OutcomeFailed},
		{name: "deadline", facts: TransitionFacts{DeadlinePassed: true}, want: validationv1alpha1.OutcomeTimedOut},
		{name: "cancel", facts: TransitionFacts{CancelRequested: true}, want: validationv1alpha1.OutcomeCancelled},
		{name: "approval wait expiry", facts: TransitionFacts{ApprovalExpiryObserved: true}, want: validationv1alpha1.OutcomeCancelled},
		{name: "failure outranks cancel", facts: TransitionFacts{TerminalFailure: true, CancelRequested: true}, want: validationv1alpha1.OutcomeFailed},
		{name: "deadline outranks cancel", facts: TransitionFacts{DeadlinePassed: true, CancelRequested: true}, want: validationv1alpha1.OutcomeTimedOut},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CompletionOutcome(tt.facts); got != tt.want {
				t.Fatalf("got outcome %q, want %q", got, tt.want)
			}
		})
	}
}

func TestOutcomeOnlyAtCompletedTransition(t *testing.T) {
	for _, phase := range []validationv1alpha1.RunPhase{
		validationv1alpha1.PhaseAccepted,
		validationv1alpha1.PhaseAwaitingApproval,
		validationv1alpha1.PhasePreparing,
		validationv1alpha1.PhaseExecuting,
		validationv1alpha1.PhaseObserving,
		validationv1alpha1.PhaseCleaning,
		validationv1alpha1.PhaseCleanupVerified,
		validationv1alpha1.PhaseManualRecoveryRequired,
	} {
		got := EvaluateTransition(TransitionFacts{HasStatus: true, Phase: phase})
		if got.Outcome != "" {
			t.Fatalf("phase %q transition carried outcome %q before Completed", phase, got.Outcome)
		}
	}
	completed := EvaluateTransition(TransitionFacts{HasStatus: true, Phase: validationv1alpha1.PhaseCleanupVerified, PostCleanupVerified: true})
	if completed.Phase != validationv1alpha1.PhaseCompleted || completed.Outcome == "" {
		t.Fatalf("completed transition missing single outcome write: %+v", completed)
	}
}
