package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

// QuarantineFailureClass is the machine-owned cleanup-failure dimension.
type QuarantineFailureClass string

// Cleanup-failure dimensions.
const (
	QuarantineFailurePreconditionMismatch    QuarantineFailureClass = "precondition-mismatch"
	QuarantineFailureForeignReplacement      QuarantineFailureClass = "foreign-replacement"
	QuarantineFailureObservationUndetermined QuarantineFailureClass = "observation-undetermined"
	QuarantineFailureVerificationIncomplete  QuarantineFailureClass = "verification-incomplete"
)

// QuarantineWorkloadTarget is one exact workload target pinned by object UID.
type QuarantineWorkloadTarget struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Kind string `json:"kind"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	UID string `json:"uid"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	Namespace string `json:"namespace"`
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	NamespaceUID string `json:"namespaceUid"`
}

// QuarantineNamespaceTarget is one exact namespace target pinned by object UID.
type QuarantineNamespaceTarget struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	UID string `json:"uid"`
}

// QuarantineTarget selects the blocked target. Exactly one form is representable.
//
// +kubebuilder:validation:XValidation:rule="(has(self.workload) && !has(self.__namespace__)) || (!has(self.workload) && has(self.__namespace__))",message="exactly one target form is required"
type QuarantineTarget struct {
	// +optional
	Workload *QuarantineWorkloadTarget `json:"workload,omitempty"`
	// +optional
	Namespace *QuarantineNamespaceTarget `json:"namespace,omitempty"`
}

// QuarantineRunRef names the run whose cleanup failure created the block.
type QuarantineRunRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	UID string `json:"uid"`
}

// TargetQuarantineSpec is immutable evidence of one cleanup-failure block. Lifting is
// deletion, never amendment.
//
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
type TargetQuarantineSpec struct {
	Target QuarantineTarget `json:"target"`
	RunRef QuarantineRunRef `json:"runRef"`
	// +kubebuilder:validation:Enum=precondition-mismatch;foreign-replacement;observation-undetermined;verification-incomplete
	FailureClass QuarantineFailureClass `json:"failureClass"`
	// reason is bounded static dimension text, never object content.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Reason string `json:"reason"`
}

// TargetQuarantineStatus carries the uniform minimal lifecycle status.
type TargetQuarantineStatus struct {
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
// +kubebuilder:resource:scope=Cluster,shortName=tqn

// TargetQuarantine is the durable target-scoped mutation block created when cleanup cannot
// prove a run footprint absent. It has no expiry.
type TargetQuarantine struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              TargetQuarantineSpec   `json:"spec"`
	Status            TargetQuarantineStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// TargetQuarantineList is the list form of TargetQuarantine.
type TargetQuarantineList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TargetQuarantine `json:"items"`
}
