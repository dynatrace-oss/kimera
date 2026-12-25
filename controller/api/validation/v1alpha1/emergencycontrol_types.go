package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

// EmergencyControlSpec is the mutable cluster-wide control surface. globalSuspend is
// deliberately mutable: operators toggle it during incident response. Absent means false.
type EmergencyControlSpec struct {
	// globalSuspend halts forward mutation progression while true. Cleanup, cancellation,
	// deletion, recovery controls and read-only runs never halt.
	// +optional
	GlobalSuspend bool `json:"globalSuspend,omitempty"`
}

// EmergencyControlStatus carries the uniform minimal lifecycle status.
type EmergencyControlStatus struct {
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
// +kubebuilder:resource:scope=Cluster,shortName=ectl

// EmergencyControl is the operator-selected cluster-wide emergency control object. The
// operator configuration names the singleton instance; other instances are ignored.
type EmergencyControl struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              EmergencyControlSpec   `json:"spec"`
	Status            EmergencyControlStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// EmergencyControlList is the list form of EmergencyControl.
type EmergencyControlList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EmergencyControl `json:"items"`
}
