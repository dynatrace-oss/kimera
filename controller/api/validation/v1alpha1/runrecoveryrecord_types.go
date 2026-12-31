package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

// RecoveryRecordState is the controller-owned break-glass processing state.
type RecoveryRecordState string

// RunRecoveryRecord states.
const (
	RecoveryRecordPending          RecoveryRecordState = "Pending"
	RecoveryRecordRefused          RecoveryRecordState = "Refused"
	RecoveryRecordRecorded         RecoveryRecordState = "Recorded"
	RecoveryRecordFinalizerRemoved RecoveryRecordState = "FinalizerRemoved"
	RecoveryRecordSuperseded       RecoveryRecordState = "Superseded"
)

// RecoverySupersedeReason is the closed Superseded taxonomy.
type RecoverySupersedeReason string

// RunRecoveryRecord supersede reasons.
const (
	SupersedeRunLeftManualRecovery  RecoverySupersedeReason = "run-left-manual-recovery"
	SupersedeRunNotDeletionPending  RecoverySupersedeReason = "run-not-deletion-pending"
	SupersedeRunAbsentBeforeRemoval RecoverySupersedeReason = "run-absent-before-removal"
	SupersedeLegacyEvidenceUnmapped RecoverySupersedeReason = "legacy-evidence-unmapped"
)

// RecoveryReconstruction is the closed per-receipt reconstruction taxonomy.
type RecoveryReconstruction string

// RunRecoveryRecord operation-evidence reconstruction values.
const (
	ReconstructionReconstructed  RecoveryReconstruction = "object-identity-reconstructed"
	ReconstructionNilObject      RecoveryReconstruction = "not-applicable-nil-object"
	ReconstructionPlanStep       RecoveryReconstruction = "unreconstructable-plan-step"
	ReconstructionOperationType  RecoveryReconstruction = "unreconstructable-operation-type"
	ReconstructionParameters     RecoveryReconstruction = "unreconstructable-parameters"
	ReconstructionPrepare        RecoveryReconstruction = "unreconstructable-prepare"
	ReconstructionUnboundReceipt RecoveryReconstruction = "unreconstructable-unbound-receipt"
	ReconstructionRecipe         RecoveryReconstruction = "unreconstructable-recipe"
)

// RecoveryOperationEvidence is one copied operation-evidence row. It carries typed receipt
// facts verbatim and never fabricates object shape: a nil-object operation or a missing
// output object yields an object-free row with its reconstruction classification.
type RecoveryOperationEvidence struct {
	// +kubebuilder:validation:MinLength=36
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	OperationID string `json:"operationId"`
	// +kubebuilder:validation:Enum=intent-recorded;applied;failed;cleanup-verified
	ReceiptState string `json:"receiptState"`
	// +optional
	// +kubebuilder:validation:MaxLength=128
	ReceiptDigest string `json:"receiptDigest,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9_]*$`
	OperationType string `json:"operationType,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=255
	TargetUID string `json:"targetUid,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=255
	Result string `json:"result,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=106
	OutputObjectKey string `json:"outputObjectKey,omitempty"`
	// +kubebuilder:validation:Enum=object-identity-reconstructed;not-applicable-nil-object;unreconstructable-plan-step;unreconstructable-operation-type;unreconstructable-parameters;unreconstructable-prepare;unreconstructable-unbound-receipt;unreconstructable-recipe
	Reconstruction RecoveryReconstruction `json:"reconstruction"`
}

// RecoveryRunRef identifies the deletion-pending ValidationRun exactly.
type RecoveryRunRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	UID string `json:"uid"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[0-9a-z]([-a-z0-9]{0,61}[a-z0-9])?$`
	Namespace string `json:"namespace"`
}

// RunRecoveryRecordSpec is the immutable operator attestation. Admission binds actor to the
// authenticated creator; spec immutability makes recreation the only correction path.
//
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
type RunRecoveryRecordSpec struct {
	RunRef RecoveryRunRef `json:"runRef"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Actor string `json:"actor"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Reason string `json:"reason"`
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	RecoverySteps []string `json:"recoverySteps"`
}

// RecoveryResidual is one controller-copied residual evidence entry. Namespace and UID are
// optional because unresolved evidence can describe a cluster-scoped or never-created object.
type RecoveryResidual struct {
	// objectKey is the stable deduplication key chosen by the controller.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	ObjectKey string `json:"objectKey"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	APIVersion string `json:"apiVersion"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Kind string `json:"kind"`
	// +optional
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	Namespace string `json:"namespace,omitempty"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +optional
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	UID string `json:"uid,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=256
	Note string `json:"note,omitempty"`
}

// RunRecoveryRecordStatus is controller-written completion evidence. Empty residuals are
// representable: the written field distinguishes evidence-of-absence from absence-of-evidence.
//
// +kubebuilder:validation:XValidation:rule="self.state != 'Refused' || has(self.refusalReason)",message="Refused requires refusalReason"
// +kubebuilder:validation:XValidation:rule="!has(self.refusalReason) || self.state == 'Refused'",message="refusalReason is present only when state is Refused"
// +kubebuilder:validation:XValidation:rule="self.state != 'Superseded' || has(self.supersedeReason)",message="Superseded requires supersedeReason"
// +kubebuilder:validation:XValidation:rule="!has(self.supersedeReason) || self.state == 'Superseded'",message="supersedeReason is present only when state is Superseded"
// +kubebuilder:validation:XValidation:rule="!has(self.persistedAt) || (self.state in ['Recorded', 'FinalizerRemoved', 'Superseded'])",message="persistedAt is present only after residual persistence"
// +kubebuilder:validation:XValidation:rule="(self.state != 'Recorded' && self.state != 'FinalizerRemoved') || has(self.persistedAt)",message="Recorded and FinalizerRemoved require persistedAt"
// +kubebuilder:validation:XValidation:rule="self.state != 'Superseded' || has(self.persistedAt) || (has(self.supersedeReason) && self.supersedeReason == 'legacy-evidence-unmapped')",message="Superseded requires persistedAt except for pre-cutover legacy evidence"
// +kubebuilder:validation:XValidation:rule="!has(self.finalizerRemovalStartedAt) || (self.state in ['Recorded', 'FinalizerRemoved', 'Superseded'])",message="finalizerRemovalStartedAt is present only after evidence persistence"
// +kubebuilder:validation:XValidation:rule="!has(self.finalizerRemovalStartedAt) || has(self.persistedAt)",message="finalizerRemovalStartedAt requires persistedAt"
// +kubebuilder:validation:XValidation:rule="!has(self.finalizerRemovedAt) || self.state == 'FinalizerRemoved'",message="finalizerRemovedAt is present only when state is FinalizerRemoved"
// +kubebuilder:validation:XValidation:rule="self.state != 'FinalizerRemoved' || has(self.finalizerRemovedAt)",message="FinalizerRemoved requires finalizerRemovedAt"
type RunRecoveryRecordStatus struct {
	// +kubebuilder:validation:Enum=Pending;Refused;Recorded;FinalizerRemoved;Superseded
	State RecoveryRecordState `json:"state"`
	// +listType=map
	// +listMapKey=objectKey
	// +kubebuilder:validation:MaxItems=64
	Residuals []RecoveryResidual `json:"residuals"`
	// +optional
	PersistedAt *apicommon.Timestamp `json:"persistedAt,omitempty"`
	// +optional
	FinalizerRemovedAt *apicommon.Timestamp `json:"finalizerRemovedAt,omitempty"`
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	RefusalReason string `json:"refusalReason,omitempty"`
	// +optional
	// +kubebuilder:validation:Enum=run-left-manual-recovery;run-not-deletion-pending;run-absent-before-removal;legacy-evidence-unmapped
	SupersedeReason RecoverySupersedeReason `json:"supersedeReason,omitempty"`
	// +optional
	FinalizerRemovalStartedAt *apicommon.Timestamp `json:"finalizerRemovalStartedAt,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=operationId
	// +kubebuilder:validation:MaxItems=64
	OperationEvidence []RecoveryOperationEvidence `json:"operationEvidence,omitempty"`
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=72
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	QuarantineRefs []string `json:"quarantineRefs,omitempty"`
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
// +kubebuilder:resource:scope=Cluster,shortName=rrr

// RunRecoveryRecord is the durable external attestation and completion record for guarded
// break-glass finalizer removal. It is cluster-scoped so evidence survives namespace removal.
type RunRecoveryRecord struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              RunRecoveryRecordSpec   `json:"spec"`
	Status            RunRecoveryRecordStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// RunRecoveryRecordList is the list form of RunRecoveryRecord.
type RunRecoveryRecordList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []RunRecoveryRecord `json:"items"`
}
