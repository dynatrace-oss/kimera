package runreconcile

import (
	"testing"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

func TestFixedOutcomeDerivationPrecedence(t *testing.T) {
	tests := []struct {
		name                 string
		terminalCause        validationv1alpha1.TerminalCause
		deadlinePassed       bool
		cancelOrExpiry       bool
		evidenceInconclusive bool
		want                 validationv1alpha1.RunOutcome
	}{
		{name: "clean run succeeds", want: validationv1alpha1.OutcomeSucceeded},
		{name: "terminal cause fails", terminalCause: validationv1alpha1.TerminalCauseExecutionFailure, want: validationv1alpha1.OutcomeFailed},
		{name: "deadline times out", deadlinePassed: true, want: validationv1alpha1.OutcomeTimedOut},
		{name: "cancellation cancels", cancelOrExpiry: true, want: validationv1alpha1.OutcomeCancelled},
		{name: "failure outranks deadline", terminalCause: validationv1alpha1.TerminalCauseExecutionFailure, deadlinePassed: true, want: validationv1alpha1.OutcomeFailed},
		{name: "deadline outranks cancellation", deadlinePassed: true, cancelOrExpiry: true, want: validationv1alpha1.OutcomeTimedOut},
		{name: "inconclusive evidence never succeeds", evidenceInconclusive: true, want: validationv1alpha1.OutcomeFailed},
		{name: "inconclusive evidence outranks cancellation", evidenceInconclusive: true, cancelOrExpiry: true, want: validationv1alpha1.OutcomeFailed},
		{name: "inconclusive evidence outranks deadline", evidenceInconclusive: true, deadlinePassed: true, want: validationv1alpha1.OutcomeFailed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := fixedOutcomeDerivation(tc.terminalCause, tc.deadlinePassed, tc.cancelOrExpiry, tc.evidenceInconclusive); got != tc.want {
				t.Fatalf("fixedOutcomeDerivation = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestEvidenceOutcomeFailureWeight(t *testing.T) {
	withCondition := func(status apicommon.ConditionStatus, reason string) validationv1alpha1.ValidationRunStatus {
		return validationv1alpha1.ValidationRunStatus{
			Conditions: []apicommon.Condition{{
				Type:   ConditionEvidenceComplete,
				Status: status,
				Reason: reason,
			}},
		}
	}
	tests := []struct {
		name   string
		status validationv1alpha1.ValidationRunStatus
		want   bool
	}{
		{name: "absent evidence condition is operational", status: validationv1alpha1.ValidationRunStatus{}, want: false},
		{name: "complete evidence does not weight", status: withCondition(apicommon.ConditionTrue, "EvidenceComplete"), want: false},
		{name: "pending evidence does not weight", status: withCondition(apicommon.ConditionFalse, "EvidenceWindowOpen"), want: false},
		{name: "concluded inconclusive evidence weights failure", status: withCondition(apicommon.ConditionFalse, "EvidenceIncomplete"), want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := evidenceOutcomeFailureWeight(tc.status); got != tc.want {
				t.Fatalf("evidenceOutcomeFailureWeight = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCompletionFactsWeightInconclusiveEvidence(t *testing.T) {
	run := &validationv1alpha1.ValidationRun{
		Status: validationv1alpha1.ValidationRunStatus{
			Conditions: []apicommon.Condition{{
				Type:   ConditionEvidenceComplete,
				Status: apicommon.ConditionFalse,
				Reason: "EvidenceIncomplete",
			}},
		},
	}
	facts := completionFacts(run, false)
	if !facts.TerminalFailure {
		t.Fatal("completion facts dropped the inconclusive-evidence failure weight")
	}
	if run.Status.TerminalCause != "" {
		t.Fatalf("inconclusive evidence wrote terminal cause %q", run.Status.TerminalCause)
	}
	if got := CompletionOutcome(facts); got != validationv1alpha1.OutcomeFailed {
		t.Fatalf("CompletionOutcome = %s, want %s", got, validationv1alpha1.OutcomeFailed)
	}
}
