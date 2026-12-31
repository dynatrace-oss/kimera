package runreconcile

import (
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

// TransitionFacts is the level-triggered view of the world used by the pure state machine.
// Facts are derived fresh on every reconcile from durable status, spec, deletion state and
// direct observation, never from the event that caused the reconcile. CleanupComplete means durable proof in a
// CleanupVerified run; FixedCompletionOutcome is the outcome frozen at that proof.
// TerminalFailure carries one meaning in each direction: as a transition input it asserts
// that a terminal failure is durably recorded this reconcile and routes forward phases to
// Cleaning; as a completion input it weights the outcome derivation. Fact assembly never
// derives the transition input from stale conditions — handlers pass it when they establish
// the failure.
type TransitionFacts struct {
	HasStatus                    bool
	Phase                        validationv1alpha1.RunPhase
	StaticValid                  bool
	ApprovalSatisfied            bool
	ApprovalDenied               bool
	ApprovalWaitExpired          bool
	ApprovalExpiryObserved       bool
	PreparationReady             bool
	PreparationFailed            bool
	ExecutionFinished            bool
	ExecutionFailed              bool
	ObservationFinished          bool
	CleanupComplete              bool
	FixedCompletionOutcome       validationv1alpha1.RunOutcome
	CleanupStructuralFailure     bool
	PostCleanupVerified          bool
	PostCleanupStructuralFailure bool
	RecoveryResumeRequested      bool
	CancelRequested              bool
	DeadlinePassed               bool
	DeletionRequested            bool
	Suspended                    bool
	TerminalFailure              bool
	// CleanupFailureReason carries the exact structural reason when CleanupStructuralFailure or
	// PostCleanupStructuralFailure is asserted. An empty value on a new ManualRecoveryRequired
	// transition falls back to unknown-phase, never to a silent missing fact.
	CleanupFailureReason validationv1alpha1.CleanupFailureReason
}

// Transition is one pure evaluation result. Outcome is populated only for the single
// transition into Completed; every other transition carries the empty outcome.
type Transition struct {
	Phase   validationv1alpha1.RunPhase
	Outcome validationv1alpha1.RunOutcome
}

// EvaluateTransition implements the section-2.3 transition table. It is intentionally free
// of I/O, clocks and client dependencies so every pinned edge is exhaustively testable.
func EvaluateTransition(facts TransitionFacts) Transition {
	if !facts.HasStatus {
		return Transition{Phase: validationv1alpha1.PhaseAccepted}
	}
	phase := facts.Phase
	if phase == "" {
		phase = validationv1alpha1.PhaseAccepted
	}
	if phase == validationv1alpha1.PhaseCompleted {
		return Transition{Phase: phase}
	}
	if phase == validationv1alpha1.PhaseManualRecoveryRequired {
		if facts.RecoveryResumeRequested {
			return Transition{Phase: validationv1alpha1.PhaseCleaning}
		}
		return Transition{Phase: phase}
	}

	// The post-cleanup structural funnel outranks the operational reroute: foreign residue,
	// proof regression and pinned-target drift are durable terminal evidence whose held state
	// must never regress into the cleaning loop, including on a deletion-pending run.
	if phase == validationv1alpha1.PhaseCleanupVerified && facts.PostCleanupStructuralFailure {
		return Transition{Phase: validationv1alpha1.PhaseManualRecoveryRequired}
	}
	if facts.DeletionRequested || facts.DeadlinePassed || facts.CancelRequested {
		cleanupProven := phase == validationv1alpha1.PhaseCleanupVerified && facts.CleanupComplete
		if phase != validationv1alpha1.PhaseCleaning && !cleanupProven {
			return Transition{Phase: validationv1alpha1.PhaseCleaning}
		}
	}
	if facts.TerminalFailure {
		switch phase {
		case validationv1alpha1.PhaseAccepted,
			validationv1alpha1.PhaseAwaitingApproval,
			validationv1alpha1.PhasePreparing,
			validationv1alpha1.PhaseExecuting,
			validationv1alpha1.PhaseObserving:
			return Transition{Phase: validationv1alpha1.PhaseCleaning}
		}
	}

	switch phase {
	case validationv1alpha1.PhaseAccepted:
		if !facts.StaticValid {
			return Transition{Phase: validationv1alpha1.PhaseCleaning}
		}
		if facts.Suspended {
			return Transition{Phase: phase}
		}
		return Transition{Phase: validationv1alpha1.PhaseAwaitingApproval}
	case validationv1alpha1.PhaseAwaitingApproval:
		if facts.ApprovalDenied || facts.ApprovalWaitExpired {
			return Transition{Phase: validationv1alpha1.PhaseCleaning}
		}
		if !facts.ApprovalSatisfied || facts.Suspended {
			return Transition{Phase: phase}
		}
		return Transition{Phase: validationv1alpha1.PhasePreparing}
	case validationv1alpha1.PhasePreparing:
		if facts.PreparationFailed {
			return Transition{Phase: validationv1alpha1.PhaseCleaning}
		}
		if !facts.PreparationReady || facts.Suspended {
			return Transition{Phase: phase}
		}
		return Transition{Phase: validationv1alpha1.PhaseExecuting}
	case validationv1alpha1.PhaseExecuting:
		if facts.ExecutionFailed {
			return Transition{Phase: validationv1alpha1.PhaseCleaning}
		}
		if !facts.ExecutionFinished || facts.Suspended {
			return Transition{Phase: phase}
		}
		return Transition{Phase: validationv1alpha1.PhaseObserving}
	case validationv1alpha1.PhaseObserving:
		if facts.ExecutionFailed {
			return Transition{Phase: validationv1alpha1.PhaseCleaning}
		}
		if facts.ObservationFinished {
			return Transition{Phase: validationv1alpha1.PhaseCleaning}
		}
		return Transition{Phase: phase}
	case validationv1alpha1.PhaseCleaning:
		if facts.CleanupStructuralFailure {
			return Transition{Phase: validationv1alpha1.PhaseManualRecoveryRequired}
		}
		if facts.CleanupComplete {
			return Transition{Phase: validationv1alpha1.PhaseCleanupVerified}
		}
		return Transition{Phase: phase}
	case validationv1alpha1.PhaseCleanupVerified:
		if facts.PostCleanupStructuralFailure {
			return Transition{Phase: validationv1alpha1.PhaseManualRecoveryRequired}
		}
		if facts.PostCleanupVerified && !facts.DeletionRequested {
			outcome := facts.FixedCompletionOutcome
			if outcome == "" {
				outcome = CompletionOutcome(facts)
			}
			return Transition{Phase: validationv1alpha1.PhaseCompleted, Outcome: outcome}
		}
		return Transition{Phase: phase}
	default:
		return Transition{Phase: validationv1alpha1.PhaseManualRecoveryRequired}
	}
}

// CompletionOutcome derives the terminal result from durable facts at the single write into
// Completed. Failure outranks operational expiry because denial/invalidity is the substantive
// terminal fact; deadline outranks cancellation because the hard run cap is monotone.
func CompletionOutcome(facts TransitionFacts) validationv1alpha1.RunOutcome {
	switch {
	case facts.TerminalFailure:
		return validationv1alpha1.OutcomeFailed
	case facts.DeadlinePassed:
		return validationv1alpha1.OutcomeTimedOut
	case facts.CancelRequested, facts.ApprovalExpiryObserved:
		return validationv1alpha1.OutcomeCancelled
	default:
		return validationv1alpha1.OutcomeSucceeded
	}
}
