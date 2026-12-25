package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

// ValidationRunSpec is one mutation run bound to a recipe and plan by digest. Identity and
// digest fields are immutable; approvalRef is set-once; cancel is monotone; suspend and
// deadline are operational controls. No object specifications, secret values or secret-derived
// hashes are representable. The transition rules attach at spec rather than the object root so
// rejections carry structured field attribution.
//
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.approvalRef) || (has(self.approvalRef) && self.approvalRef == oldSelf.approvalRef)",message="approvalRef is immutable once set"
// +kubebuilder:validation:XValidation:rule="!(has(oldSelf.cancel) && oldSelf.cancel) || (has(self.cancel) && self.cancel)",message="cancel cannot be revoked"
type ValidationRunSpec struct {
	// recipeRef names the cluster-scoped ValidationRecipe in DNS subdomain format.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="recipeRef is immutable"
	RecipeRef string `json:"recipeRef"`

	// recipeDigest is the SHA-256 of the canonical reconstructed recipe document.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="recipeDigest is immutable"
	RecipeDigest string `json:"recipeDigest"`

	// planDigest is the SHA-256 of the canonical plan document.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="planDigest is immutable"
	PlanDigest string `json:"planDigest"`

	// approvalRef names the ValidationApproval in the operator namespace. Optional at creation;
	// immutable once attached.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	ApprovalRef string `json:"approvalRef,omitempty"`

	// target selects the mutation scope.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="target is immutable"
	Target RunTarget `json:"target"`

	// budget overrides the recipe ceilings downward only. The comparison against the recipe
	// object is impossible in CEL and is the reconciler's fail-closed duty.
	// +optional
	Budget *RunBudget `json:"budget,omitempty"`

	// deadline bounds the run lifetime as an RFC 3339 timestamp.
	Deadline apicommon.Timestamp `json:"deadline"`

	// suspend halts progression while true. Absent means false.
	// +optional
	Suspend bool `json:"suspend,omitempty"`

	// cancel requests termination. Monotone: once true it never returns to false or absent.
	// +optional
	Cancel bool `json:"cancel,omitempty"`
}

// RunTarget selects the mutation scope. Targets are spec fields, never the residence namespace.
// The signed target set is exact: label-selector late binding contradicts approval-time target
// binding, so workloads are pinned object UIDs (amendment A2.2). Amendment A4 nests workloads
// inside their namespace entry: the containing entry is the namespace binding, so a workload
// outside a declared target namespace is unrepresentable and no membership validation is
// required at any minor.
type RunTarget struct {
	// namespaces lists 1 to 8 distinct target namespace entries keyed by name.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	Namespaces []NamespaceTarget `json:"namespaces"`
}

// NamespaceTarget is one target namespace plus the exact workloads pinned inside it.
type NamespaceTarget struct {
	// name is the namespace in DNS-label format.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	Name string `json:"name"`

	// workloads pins exact target objects keyed by UID, at most 8 per namespace. Total
	// explicit workload capacity is exactly 64 by construction (8 namespaces times 8),
	// matching the Go verifier's target_uids cap. Absent means namespace-scope targeting;
	// the reconciler validates recipe scope against workload presence fail-closed.
	// +optional
	// +listType=map
	// +listMapKey=uid
	// +kubebuilder:validation:MaxItems=8
	Workloads []WorkloadRef `json:"workloads,omitempty"`
}

// WorkloadRef is one exact workload target pinned by object UID. The namespace is the
// containing namespace entry, never a workload member.
type WorkloadRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Kind string `json:"kind"`
	// name is the workload object name in DNS subdomain format.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
	// uid is the workload object UID.
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	UID string `json:"uid"`
}

// RunBudget carries optional per-field budget overrides. At least one field must be present;
// every present value may only lower the recipe ceiling, enforced by the reconciler.
// +kubebuilder:validation:MinProperties=1
type RunBudget struct {
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=128
	Operations *int32 `json:"operations,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=128
	Mutations *int32 `json:"mutations,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=86400
	WallClockSeconds *int32 `json:"wallClockSeconds,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=16
	Concurrency *int32 `json:"concurrency,omitempty"`
}

// RunPhase is the ValidationRun lifecycle position.
type RunPhase string

// ValidationRun phases per the journal-migration contract.
const (
	PhaseAccepted               RunPhase = "Accepted"
	PhaseAwaitingApproval       RunPhase = "AwaitingApproval"
	PhasePreparing              RunPhase = "Preparing"
	PhaseExecuting              RunPhase = "Executing"
	PhaseObserving              RunPhase = "Observing"
	PhaseCleaning               RunPhase = "Cleaning"
	PhaseCleanupVerified        RunPhase = "CleanupVerified"
	PhaseCompleted              RunPhase = "Completed"
	PhaseManualRecoveryRequired RunPhase = "ManualRecoveryRequired"
)

// RunCleanupFinalizer is the controller-owned finalizer that delays deletion until cleanup is proven.
const RunCleanupFinalizer = "validation.kimera.dev/run-cleanup"

// RunOutcome is the terminal result, absent until the run completes.
type RunOutcome string

// ValidationRun terminal outcomes.
const (
	OutcomeSucceeded     RunOutcome = "Succeeded"
	OutcomeFailed        RunOutcome = "Failed"
	OutcomeCancelled     RunOutcome = "Cancelled"
	OutcomeTimedOut      RunOutcome = "TimedOut"
	OutcomeCleanupFailed RunOutcome = "CleanupFailed"
)

// ReceiptState is the journal-migration receipt state vocabulary, pinned by the contract.
type ReceiptState string

// Receipt states per the journal-migration contract.
const (
	ReceiptStateIntentRecorded  ReceiptState = "intent-recorded"
	ReceiptStateApplied         ReceiptState = "applied"
	ReceiptStateFailed          ReceiptState = "failed"
	ReceiptStateCleanupVerified ReceiptState = "cleanup-verified"
)

// OperationReceipt is one bounded correlation record. The keys are pinned verbatim by the
// journal-migration receipt contract in snake_case: no object specifications, no secret
// values, no secret-derived hashes. Overflow beyond the receipts array bound spills to an
// EvidenceBundle reference; a correlation reference is never truncated.
type OperationReceipt struct {
	// operation_id is the journal operation identifier.
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	OperationID string `json:"operation_id"`
	// run_id is the journal run identifier.
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	RunID string `json:"run_id"`
	// state is the pinned receipt state.
	// +kubebuilder:validation:Enum=intent-recorded;applied;failed;cleanup-verified
	State ReceiptState `json:"state"`
	// target_uid is the typed target object UID.
	// +optional
	// +kubebuilder:validation:MaxLength=255
	TargetUID string `json:"target_uid,omitempty"`
	// digest is the positional plan-step digest binding the operation ordinal, typed
	// invocation and pinned target identity. Repeated byte-identical operations remain
	// distinct plan steps; this is neither the approval planDigest nor the invocation digest.
	// +optional
	// +kubebuilder:validation:MaxLength=128
	Digest string `json:"digest,omitempty"`
	// result is the bounded result handle.
	// +optional
	// +kubebuilder:validation:MaxLength=255
	Result string `json:"result,omitempty"`
	// bundle_ref is the external evidence bundle reference.
	// +optional
	// +kubebuilder:validation:MaxLength=512
	BundleRef string `json:"bundle_ref,omitempty"`
}

// TerminalCause is the machine-owned terminal failure taxonomy. Approval wait expiry,
// cancellation and deadline expiry are operational facts and never carry a terminal cause.
type TerminalCause string

// Terminal-cause tokens.
const (
	TerminalCauseValidationFailure  TerminalCause = "validation-failure"
	TerminalCauseApprovalDenial     TerminalCause = "approval-denial"
	TerminalCausePreparationFailure TerminalCause = "preparation-failure"
	TerminalCauseBudgetFailure      TerminalCause = "budget-failure"
	TerminalCauseExecutionFailure   TerminalCause = "execution-failure"
)

// CleanupFailureReason is the closed structural cleanup-failure taxonomy.
type CleanupFailureReason string

// Cleanup-failure reasons.
const (
	CleanupFailureForeignObjectResidual            CleanupFailureReason = "foreign-object-residual"
	CleanupFailureResidualEvidenceIncomplete       CleanupFailureReason = "residual-evidence-incomplete"
	CleanupFailureExecutorContractViolation        CleanupFailureReason = "cleanup-executor-contract-violation"
	CleanupFailurePreparePolicyDenied              CleanupFailureReason = "cleanup-prepare-policy-denied"
	CleanupFailurePrepareDefinite                  CleanupFailureReason = "cleanup-prepare-definite"
	CleanupFailureProofRetryExhausted              CleanupFailureReason = "cleanup-proof-retry-exhausted"
	CleanupFailureDanglingIntentObservationUnknown CleanupFailureReason = "dangling-intent-observation-undetermined"
	CleanupFailureOperationOutputUnjournaled       CleanupFailureReason = "operation-output-unjournaled"
	CleanupFailurePostCleanupReceiptRegression     CleanupFailureReason = "post-cleanup-receipt-regression"
	CleanupFailurePostCleanupPinnedTargetDrift     CleanupFailureReason = "post-cleanup-pinned-target-drift"
	CleanupFailurePostCleanupResidue               CleanupFailureReason = "post-cleanup-residue"
	CleanupFailurePostCleanupProofUnproven         CleanupFailureReason = "post-cleanup-proof-unproven"
	CleanupFailureUnknownPhase                     CleanupFailureReason = "unknown-phase"
	CleanupFailureLegacyEvidenceUnmapped           CleanupFailureReason = "legacy-evidence-unmapped"
)

// CleanupFailureFact is the machine-owned structural cleanup fact. Class and reason are both
// required and must be consistent under the fixed class mapping.
//
// +kubebuilder:validation:XValidation:rule="(self.class != 'foreign-replacement' || self.reason == 'foreign-object-residual') && (self.class != 'precondition-mismatch' || self.reason == 'post-cleanup-pinned-target-drift') && (self.class != 'observation-undetermined' || self.reason in ['cleanup-proof-retry-exhausted', 'dangling-intent-observation-undetermined', 'operation-output-unjournaled', 'post-cleanup-proof-unproven']) && (self.class != 'verification-incomplete' || self.reason in ['residual-evidence-incomplete', 'cleanup-executor-contract-violation', 'cleanup-prepare-policy-denied', 'cleanup-prepare-definite', 'post-cleanup-receipt-regression', 'post-cleanup-residue', 'unknown-phase', 'legacy-evidence-unmapped'])",message="cleanupFailure class is inconsistent with reason"
type CleanupFailureFact struct {
	// class uses the closed TargetQuarantine failure-class vocabulary.
	// +kubebuilder:validation:Enum=precondition-mismatch;foreign-replacement;observation-undetermined;verification-incomplete
	// +kubebuilder:validation:MaxLength=32
	Class QuarantineFailureClass `json:"class"`
	// reason is the closed structural cleanup-failure token.
	// +kubebuilder:validation:Enum=foreign-object-residual;residual-evidence-incomplete;cleanup-executor-contract-violation;cleanup-prepare-policy-denied;cleanup-prepare-definite;cleanup-proof-retry-exhausted;dangling-intent-observation-undetermined;operation-output-unjournaled;post-cleanup-receipt-regression;post-cleanup-pinned-target-drift;post-cleanup-residue;post-cleanup-proof-unproven;unknown-phase;legacy-evidence-unmapped
	// +kubebuilder:validation:MaxLength=64
	Reason CleanupFailureReason `json:"reason"`
}

// ValidationRunStatus conforms to the journal-migration contract. outcome is absent until
// terminal; terminal is phase Completed — ManualRecoveryRequired is a halting state, not a
// resolution.
//
// +kubebuilder:validation:XValidation:rule="!has(self.outcome) || self.phase == 'Completed'",message="outcome is present only when phase is Completed"
type ValidationRunStatus struct {
	// phase is the lifecycle position.
	// +kubebuilder:validation:Enum=Accepted;AwaitingApproval;Preparing;Executing;Observing;Cleaning;CleanupVerified;Completed;ManualRecoveryRequired
	Phase RunPhase `json:"phase"`
	// outcome is the terminal result, absent until terminal.
	// +optional
	// +kubebuilder:validation:Enum=Succeeded;Failed;Cancelled;TimedOut;CleanupFailed
	Outcome RunOutcome `json:"outcome,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []apicommon.Condition `json:"conditions,omitempty"`
	// terminalCause is the machine-owned terminal failure taxonomy, written at most once in
	// the same status patch that first records the corresponding terminal evidence.
	// +optional
	// +kubebuilder:validation:Enum=validation-failure;approval-denial;preparation-failure;budget-failure;execution-failure
	// +kubebuilder:validation:MaxLength=32
	TerminalCause TerminalCause `json:"terminalCause,omitempty"`
	// fixedCompletionOutcome is the frozen terminal outcome, append-once with the single
	// ManualRecoveryRequired replacement exception.
	// +optional
	// +kubebuilder:validation:Enum=Succeeded;Failed;Cancelled;TimedOut;CleanupFailed
	// +kubebuilder:validation:MaxLength=13
	FixedCompletionOutcome RunOutcome `json:"fixedCompletionOutcome,omitempty"`
	// cleanupFailure is the machine-owned structural cleanup fact, written only on first
	// ManualRecoveryRequired passage or by the bounded upgrade migration.
	// +optional
	CleanupFailure *CleanupFailureFact `json:"cleanupFailure,omitempty"`
	// receipts carries at most 64 bounded correlation records keyed by operation_id.
	// +optional
	// +listType=map
	// +listMapKey=operation_id
	// +kubebuilder:validation:MaxItems=64
	Receipts []OperationReceipt `json:"receipts,omitempty"`
}

// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.terminalCause) || (has(self.status) && has(self.status.terminalCause) && self.status.terminalCause == oldSelf.status.terminalCause)",message="terminalCause is write-once"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.fixedCompletionOutcome) || (has(self.status) && has(self.status.fixedCompletionOutcome) && (oldSelf.status.fixedCompletionOutcome == self.status.fixedCompletionOutcome || (has(self.status.phase) && has(oldSelf.status.phase) && self.status.fixedCompletionOutcome == 'CleanupFailed' && self.status.phase == 'ManualRecoveryRequired' && oldSelf.status.phase != 'ManualRecoveryRequired' && oldSelf.status.phase != 'Completed')))",message="fixedCompletionOutcome is append-once with only the ManualRecoveryRequired CleanupFailed exception"
// +kubebuilder:validation:XValidation:rule="!has(self.status) || !has(self.status.phase) || !(self.status.phase in ['CleanupVerified', 'ManualRecoveryRequired', 'Completed']) || has(self.status.fixedCompletionOutcome) || (has(oldSelf.status) && has(oldSelf.status.phase) && self.status.phase == oldSelf.status.phase && !has(oldSelf.status.fixedCompletionOutcome))",message="CleanupVerified, ManualRecoveryRequired and Completed transitions require fixedCompletionOutcome"
// +kubebuilder:validation:XValidation:rule="!has(self.status) || !has(self.status.phase) || self.status.phase != 'ManualRecoveryRequired' || has(self.status.terminalCause) || (has(oldSelf.status) && has(oldSelf.status.phase) && self.status.phase == oldSelf.status.phase && !has(oldSelf.status.terminalCause))",message="ManualRecoveryRequired transitions require terminalCause"
// +kubebuilder:validation:XValidation:rule="!has(self.status) || !has(self.status.phase) || self.status.phase != 'ManualRecoveryRequired' || has(self.status.cleanupFailure) || (has(oldSelf.status) && has(oldSelf.status.phase) && self.status.phase == oldSelf.status.phase && !has(oldSelf.status.cleanupFailure))",message="ManualRecoveryRequired transitions require cleanupFailure"
// +kubebuilder:validation:XValidation:rule="!has(self.status) || !has(self.status.phase) || self.status.phase != 'Completed' || (has(oldSelf.status) && has(oldSelf.status.phase) && self.status.phase == oldSelf.status.phase && !has(oldSelf.status.fixedCompletionOutcome)) || (has(self.status.outcome) && has(self.status.fixedCompletionOutcome) && self.status.outcome == self.status.fixedCompletionOutcome)",message="Completed requires outcome equal to fixedCompletionOutcome"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.status) || !has(oldSelf.status.cleanupFailure) || (has(self.status) && has(self.status.cleanupFailure) && self.status.cleanupFailure.class == oldSelf.status.cleanupFailure.class && self.status.cleanupFailure.reason == oldSelf.status.cleanupFailure.reason)",message="cleanupFailure is write-once"
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=vrun

// ValidationRun is one mutation run. Run objects reside in the operator namespace and carry
// labels kimera.dev/target-namespace for audit indexing; both are deployment disciplines the
// schema does not enforce.
type ValidationRun struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ValidationRunSpec   `json:"spec"`
	Status            ValidationRunStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ValidationRunList is the list form of ValidationRun.
type ValidationRunList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ValidationRun `json:"items"`
}
