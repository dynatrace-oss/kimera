package runreconcile

import (
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

func TestSetConditionIsStableAndBounded(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	status := validationv1alpha1.ValidationRunStatus{}
	setCondition(&status, 7, ConditionApprovalVerified, apicommon.ConditionTrue, "Verified", "approval verified", now)
	if len(status.Conditions) != 1 {
		t.Fatalf("got %d conditions, want 1", len(status.Conditions))
	}
	first := status.Conditions[0]
	if first.ObservedGeneration != 7 || first.Reason != "Verified" || first.LastTransitionTime == "" {
		t.Fatalf("malformed condition: %+v", first)
	}
	setCondition(&status, 8, ConditionApprovalVerified, apicommon.ConditionTrue, "Verified", "approval verified", now.Add(time.Hour))
	if got := status.Conditions[0].LastTransitionTime; got != first.LastTransitionTime {
		t.Fatalf("unchanged condition moved transition time from %q to %q", first.LastTransitionTime, got)
	}
	if got := status.Conditions[0].ObservedGeneration; got != 8 {
		t.Fatalf("observed generation not refreshed: %d", got)
	}
	setCondition(&status, 8, ConditionApprovalVerified, apicommon.ConditionFalse, "Denied", "approval denied", now.Add(2*time.Hour))
	if got := status.Conditions[0].LastTransitionTime; got == first.LastTransitionTime {
		t.Fatal("changed condition did not move transition time")
	}
	for _, condType := range []string{
		ConditionBudgetReserved,
		ConditionTargetsVerified,
		ConditionPermissionsVerified,
		ConditionExecutionComplete,
		ConditionEvidenceComplete,
		ConditionCleanupVerified,
		ConditionTargetLocked,
		"ExtraCondition",
	} {
		setCondition(&status, 8, condType, apicommon.ConditionUnknown, "Unknown", "unknown", now)
	}
	if len(status.Conditions) != 8 {
		t.Fatalf("got %d conditions, want bounded maximum 8", len(status.Conditions))
	}
}

func TestConditionVocabularyIsExactlyOwnedFacts(t *testing.T) {
	want := []string{
		ConditionApprovalVerified,
		ConditionBudgetReserved,
		ConditionTargetLocked,
		ConditionTargetsVerified,
		ConditionPermissionsVerified,
		ConditionExecutionComplete,
		ConditionEvidenceComplete,
		ConditionCleanupVerified,
	}
	got := OwnedConditionTypes()
	if len(got) != len(want) {
		t.Fatalf("got %d condition types, want %d", len(got), len(want))
	}
	seen := map[string]bool{}
	for _, condType := range got {
		if seen[condType] {
			t.Fatalf("duplicate condition type %q", condType)
		}
		seen[condType] = true
	}
	for _, condType := range want {
		if !seen[condType] {
			t.Fatalf("missing owned condition type %q", condType)
		}
	}
}
