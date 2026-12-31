package operations

import "errors"

// ErrUnknownOperation marks a closed-registry lookup miss. Recipe-visible admission maps it
// to the static OperationTypeUnregistered denial.
var ErrUnknownOperation = errors.New("unknown operation")

const (
	RegistryVersion  = "operation-registry/v1"
	RegistryRevision = 1

	OperationClassExperiment = "experiment"
	OperationClassRecovery   = "recovery"
	OperationClassGuard      = "guard-infrastructure"

	TargetNamespace = "namespace"
	TargetWorkload  = "workload"
	TargetCluster   = "cluster"
	TargetNone      = "none"

	ExecutionControllerDirect = "controller_direct"
	ExecutionRunnerJob        = "runner_job"

	CleanupNone           = "none"
	CleanupDeleteOwned    = "delete_owned"
	CleanupRollback       = "rollback"
	CleanupManualRecovery = "manual_recovery"

	SideEffectNonpersistingAPIReview = "nonpersisting_api_review"
	SideEffectAdmissionDryRunRequest = "admission_dry_run_request"
	SideEffectRunOwnedObjectCreate   = "run_owned_object_create"
	SideEffectRunOwnedObjectDelete   = "run_owned_object_delete"
	SideEffectPreexistingObjectPatch = "preexisting_object_patch"
	SideEffectNetworkTraffic         = "network_traffic"
	SideEffectProbeProcessExecution  = "probe_process_execution"
)

var operationClasses = setOf(OperationClassExperiment, OperationClassRecovery, OperationClassGuard)
var targetKinds = setOf(TargetNamespace, TargetWorkload, TargetCluster, TargetNone)
var executionModes = setOf(ExecutionControllerDirect, ExecutionRunnerJob)
var cleanupStrategies = setOf(CleanupNone, CleanupDeleteOwned, CleanupRollback, CleanupManualRecovery)
var cleanupImplementations = setOf("none", "same_handler", "recovery_operation", "manual_procedure")
var cleanupVerifiers = setOf("not_required", "owned_objects_absent", "preexisting_state_restored", "manual_evidence")
var adoptionModes = setOf("none", "exact_labels_and_uid", "preconditioned_target")
var ambiguousAttempts = setOf("no_effect", "observe_then_retry", "never_retry")
var networkEgressModes = setOf("none", "fixed_destination", "parameter_declared_destination")
var sideEffectTokens = setOf(
	SideEffectNonpersistingAPIReview,
	SideEffectAdmissionDryRunRequest,
	SideEffectRunOwnedObjectCreate,
	SideEffectRunOwnedObjectDelete,
	SideEffectPreexistingObjectPatch,
	SideEffectNetworkTraffic,
	SideEffectProbeProcessExecution,
)

func setOf(values ...string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		out[value] = struct{}{}
	}
	return out
}

func member(set map[string]struct{}, value string) bool {
	_, ok := set[value]
	return ok
}
