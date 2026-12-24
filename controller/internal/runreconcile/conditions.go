package runreconcile

import (
	"slices"
	"time"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

const (
	ConditionApprovalVerified    = "ApprovalVerified"
	ConditionBudgetReserved      = "BudgetReserved"
	ConditionTargetLocked        = "TargetLocked"
	ConditionTargetsVerified     = "TargetsVerified"
	ConditionPermissionsVerified = "PermissionsVerified"
	ConditionExecutionComplete   = "ExecutionComplete"
	ConditionEvidenceComplete    = "EvidenceComplete"
	ConditionCleanupVerified     = "CleanupVerified"
)

const maxConditions = 8

// OwnedConditionTypes is the exact R7 condition vocabulary. TargetLocked is reserved for
// TICKET and is never written by this reconciler.
func OwnedConditionTypes() []string {
	return []string{
		ConditionApprovalVerified,
		ConditionBudgetReserved,
		ConditionTargetLocked,
		ConditionTargetsVerified,
		ConditionPermissionsVerified,
		ConditionExecutionComplete,
		ConditionEvidenceComplete,
		ConditionCleanupVerified,
	}
}

func conditionTimestamp(instant time.Time) string {
	return instant.UTC().Format(time.RFC3339)
}

// setCondition records one independent fact. Transition time moves when the visible fact
// changes; observedGeneration refreshes on every evaluation. Unknown types are ignored because
// the status has a hard eight-entry structural bound and the vocabulary is closed.
func setCondition(status *validationv1alpha1.ValidationRunStatus, generation int64, condType string, conditionStatus apicommon.ConditionStatus, reason, message string, now time.Time) {
	if !slices.Contains(OwnedConditionTypes(), condType) {
		return
	}
	for i := range status.Conditions {
		condition := &status.Conditions[i]
		if condition.Type != condType {
			continue
		}
		if condition.Status != conditionStatus || condition.Reason != reason || condition.Message != message {
			condition.LastTransitionTime = apicommon.Timestamp(conditionTimestamp(now))
		}
		condition.Status = conditionStatus
		condition.ObservedGeneration = generation
		condition.Reason = reason
		condition.Message = message
		sortConditions(status.Conditions)
		return
	}
	if len(status.Conditions) >= maxConditions {
		return
	}
	status.Conditions = append(status.Conditions, apicommon.Condition{
		Type:               condType,
		Status:             conditionStatus,
		ObservedGeneration: generation,
		LastTransitionTime: apicommon.Timestamp(conditionTimestamp(now)),
		Reason:             reason,
		Message:            message,
	})
	sortConditions(status.Conditions)
}

func getCondition(status *validationv1alpha1.ValidationRunStatus, condType string) (apicommon.Condition, bool) {
	for _, condition := range status.Conditions {
		if condition.Type == condType {
			return condition, true
		}
	}
	return apicommon.Condition{}, false
}

func sortConditions(conditions []apicommon.Condition) {
	slices.SortFunc(conditions, func(a, b apicommon.Condition) int {
		switch {
		case a.Type < b.Type:
			return -1
		case a.Type > b.Type:
			return 1
		default:
			return 0
		}
	})
}
