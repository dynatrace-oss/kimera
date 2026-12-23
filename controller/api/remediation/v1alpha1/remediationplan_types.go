package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

// PlanTargetRef identifies the workload object the plan remediates.
type PlanTargetRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	APIVersion string `json:"apiVersion"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Kind string `json:"kind"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	Namespace string `json:"namespace,omitempty"`
}

// ChangeKind is the closed change-set vocabulary of v1alpha1, mirroring the toolkit's proven
// write primitives. TICKET/H own its revision.
type ChangeKind string

// Change-set kinds.
const (
	ChangePatchDeployment      ChangeKind = "PatchDeployment"
	ChangeCreateOwnedObject    ChangeKind = "CreateOwnedObject"
	ChangeDeleteOwnedObject    ChangeKind = "DeleteOwnedObject"
	ChangePatchNamespaceLabels ChangeKind = "PatchNamespaceLabels"
)

// ChangeSetEntry is one typed change. parameters is the flat bounded name/value list of
// amendment A2.4, present but possibly empty; the TICKET registry owns typed decoding
// fail-closed.
type ChangeSetEntry struct {
	// +kubebuilder:validation:Enum=PatchDeployment;CreateOwnedObject;DeleteOwnedObject;PatchNamespaceLabels
	Kind ChangeKind `json:"kind"`
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=32
	Parameters []apicommon.Parameter `json:"parameters"`
}

// GitopsReference is the GitOps artifact reference for plans whose change material lives in
// version control rather than inline.
type GitopsReference struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Ref string `json:"ref"`
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	Digest string `json:"digest"`
}

// RollbackMaterial carries exactly one of changeSet or gitopsRef: the rollback material for
// automatic revert of failed, ineffective or regressive direct changes.
//
// +kubebuilder:validation:XValidation:rule="has(self.changeSet) != has(self.gitopsRef)",message="exactly one of changeSet or gitopsRef is required"
type RollbackMaterial struct {
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	ChangeSet []ChangeSetEntry `json:"changeSet,omitempty"`
	// +optional
	GitopsRef *GitopsReference `json:"gitopsRef,omitempty"`
}

// OwnershipEntry is one ownership/managedFields analysis record captured at proposal time.
type OwnershipEntry struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Path string `json:"path"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Manager string `json:"manager"`
	// +kubebuilder:validation:Enum=exclusive;shared;conflict
	Resolution string `json:"resolution"`
}

// BaselineName is the closed health-baseline vocabulary, mirroring the TICKET capture list.
type BaselineName string

// Health baselines.
const (
	BaselineServiceHealth      BaselineName = "service-health"
	BaselineTopology           BaselineName = "topology"
	BaselineReachability       BaselineName = "reachability"
	BaselineTelemetryCoverage  BaselineName = "telemetry-coverage"
	BaselineKubernetesBaseline BaselineName = "kubernetes-baseline"
)

// HealthGuard declares the baselines that must hold before and after the change.
type HealthGuard struct {
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=5
	// +kubebuilder:validation:items:Enum=service-health;topology;reachability;telemetry-coverage;kubernetes-baseline
	RequiredBaselines []string `json:"requiredBaselines"`
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	BaselineRef string `json:"baselineRef,omitempty"`
}

// VerificationWindow bounds when the remediation's effect is verified. expiresAt is strictly
// after notBefore when both are present.
//
// +kubebuilder:validation:XValidation:rule="!has(self.notBefore) || self.expiresAt > self.notBefore",message="expiresAt must be strictly after notBefore"
type VerificationWindow struct {
	// +optional
	NotBefore *apicommon.Timestamp `json:"notBefore,omitempty"`
	ExpiresAt apicommon.Timestamp  `json:"expiresAt"`
}

// VerificationCriteria declares what verification reruns and inside which window.
type VerificationCriteria struct {
	// findingRef is the original finding/validation to rerun.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	FindingRef string `json:"findingRef"`
	// window bounds the verification rerun, in the verificationWindow shape.
	Window VerificationWindow `json:"window"`
}

// RemediationPlanSpec carries every mandatory task list surface as bounded inline structure
// (amendment A2.3). Exactly one of changeSet or gitopsRef is the change material; change
// material is immutable and can neither be added nor removed after creation.
//
// +kubebuilder:validation:XValidation:rule="has(self.changeSet) != has(self.gitopsRef)",message="exactly one of changeSet or gitopsRef is required"
// +kubebuilder:validation:XValidation:rule="has(self.changeSet) == has(oldSelf.changeSet) && (!has(self.changeSet) || self.changeSet == oldSelf.changeSet)",message="changeSet is immutable and cannot be added or removed"
// +kubebuilder:validation:XValidation:rule="has(self.gitopsRef) == has(oldSelf.gitopsRef) && (!has(self.gitopsRef) || self.gitopsRef == oldSelf.gitopsRef)",message="gitopsRef is immutable and cannot be added or removed"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.approvalRef) || (has(self.approvalRef) && self.approvalRef == oldSelf.approvalRef)",message="approvalRef is immutable once set"
// +kubebuilder:validation:XValidation:rule="!(has(oldSelf.cancel) && oldSelf.cancel) || (has(self.cancel) && self.cancel)",message="cancel cannot be revoked"
type RemediationPlanSpec struct {
	// targetRef identifies the workload object the plan remediates.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="targetRef is immutable"
	TargetRef PlanTargetRef `json:"targetRef"`

	// proposalDigest is the immutable SHA-256 of the proposal/evidence document. The proposal
	// document carries the evidence references; the plan does not duplicate evidence content.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="proposalDigest is immutable"
	ProposalDigest string `json:"proposalDigest"`

	// changeSet is the ordered typed change list: one of the two change-material forms.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	ChangeSet []ChangeSetEntry `json:"changeSet,omitempty"`

	// gitopsRef is the GitOps artifact reference: the other change-material form.
	// +optional
	GitopsRef *GitopsReference `json:"gitopsRef,omitempty"`

	// ownershipAnalysis is the ownership/managedFields analysis captured at proposal time.
	// +optional
	// +listType=map
	// +listMapKey=path
	// +kubebuilder:validation:MaxItems=32
	OwnershipAnalysis []OwnershipEntry `json:"ownershipAnalysis,omitempty"`

	// healthGuard declares the baselines that must hold before and after the change.
	HealthGuard HealthGuard `json:"healthGuard"`

	// stabilizationSeconds is the declared stabilization window observed before verification.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=86400
	StabilizationSeconds int32 `json:"stabilizationSeconds"`

	// approvalRef names the ValidationApproval in the operator namespace. Optional at creation;
	// immutable once attached.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	ApprovalRef string `json:"approvalRef,omitempty"`

	// rollback is the rollback material for automatic revert of failed, ineffective or
	// regressive direct changes.
	Rollback RollbackMaterial `json:"rollback"`

	// verificationCriteria declares what verification reruns and inside which window.
	VerificationCriteria VerificationCriteria `json:"verificationCriteria"`

	// verificationWindow bounds when the remediation's effect is verified.
	VerificationWindow VerificationWindow `json:"verificationWindow"`

	// deadline bounds the plan lifetime.
	Deadline apicommon.Timestamp `json:"deadline"`

	// suspend halts progression while true. Absent means false.
	// +optional
	Suspend bool `json:"suspend,omitempty"`

	// cancel requests termination. Monotone: once true it never returns to false or absent.
	// +optional
	Cancel bool `json:"cancel,omitempty"`
}

// PlanPhase is the RemediationPlan lifecycle position.
type PlanPhase string

// RemediationPlan phases, mirroring the ValidationRun terminal discipline.
const (
	PlanPhaseAccepted               PlanPhase = "Accepted"
	PlanPhaseAwaitingApproval       PlanPhase = "AwaitingApproval"
	PlanPhaseExecuting              PlanPhase = "Executing"
	PlanPhaseVerifying              PlanPhase = "Verifying"
	PlanPhaseCompleted              PlanPhase = "Completed"
	PlanPhaseManualRecoveryRequired PlanPhase = "ManualRecoveryRequired"
)

// PlanOutcome is the terminal result, absent until the plan completes.
type PlanOutcome string

// RemediationPlan terminal outcomes.
const (
	PlanOutcomeSucceeded     PlanOutcome = "Succeeded"
	PlanOutcomeFailed        PlanOutcome = "Failed"
	PlanOutcomeCancelled     PlanOutcome = "Cancelled"
	PlanOutcomeTimedOut      PlanOutcome = "TimedOut"
	PlanOutcomeCleanupFailed PlanOutcome = "CleanupFailed"
)

// RemediationResult is the verification verdict vocabulary of task list line 276, separate
// from the lifecycle outcome enum. Absent-or-NEEDS_REVIEW until verification.
type RemediationResult string

// Remediation verification verdicts.
const (
	RemediationNeedsReview  RemediationResult = "NEEDS_REVIEW"
	RemediationVerified     RemediationResult = "VERIFIED"
	RemediationIneffective  RemediationResult = "INEFFECTIVE"
	RemediationRegressed    RemediationResult = "REGRESSED"
	RemediationInconclusive RemediationResult = "INCONCLUSIVE"
)

// RemediationPlanStatus mirrors the ValidationRun status discipline: outcome absent until
// terminal, terminal being phase Completed. remediationResult is the verification verdict,
// separate from outcome.
//
// +kubebuilder:validation:XValidation:rule="!has(self.outcome) || self.phase == 'Completed'",message="outcome is present only when phase is Completed"
type RemediationPlanStatus struct {
	// +kubebuilder:validation:Enum=Accepted;AwaitingApproval;Executing;Verifying;Completed;ManualRecoveryRequired
	Phase PlanPhase `json:"phase"`
	// +optional
	// +kubebuilder:validation:Enum=Succeeded;Failed;Cancelled;TimedOut;CleanupFailed
	Outcome PlanOutcome `json:"outcome,omitempty"`
	// +optional
	// +kubebuilder:validation:Enum=NEEDS_REVIEW;VERIFIED;INEFFECTIVE;REGRESSED;INCONCLUSIVE
	RemediationResult RemediationResult `json:"remediationResult,omitempty"`
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	VerificationEvidenceRefs []string `json:"verificationEvidenceRefs,omitempty"`
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []apicommon.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=rplan

// RemediationPlan is a namespaced remediation lifecycle object in the operator namespace.
// Remediation is a separate authorization domain from validation.
type RemediationPlan struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              RemediationPlanSpec   `json:"spec"`
	Status            RemediationPlanStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// RemediationPlanList is the list form of RemediationPlan.
type RemediationPlanList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []RemediationPlan `json:"items"`
}
