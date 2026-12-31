package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

// ValidationApprovalSpec carries exactly one substantive field. No claims are duplicated into
// spec: the verifier library is the single parsing authority. The object name SHOULD be
// appr-<lowercase hex sha256 of the nonce, truncated to 40 characters> for idempotent
// submission; that naming is not a replay control and is not enforced here. ApprovalNonce is
// the only authoritative replay/revocation store.
type ValidationApprovalSpec struct {
	// receipt is one RFC 7515 compact JWS: three non-empty base64url segments, at most 4 KiB.
	// Only the envelope shape is validated here; claims are never parsed by this schema.
	// +kubebuilder:validation:MaxLength=4096
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="receipt is immutable"
	Receipt string `json:"receipt"`
}

// VerificationState is the outcome of artifact verification.
type VerificationState string

// Verification outcomes.
const (
	VerificationVerified VerificationState = "Verified"
	VerificationDenied   VerificationState = "Denied"
)

// ValidationApprovalStatus records the verification outcome and consumption evidence. consumedBy
// and consumedAt are present or absent together, are present only when verification is Verified,
// and once consumedBy is present it never changes. The denial dimension travels in condition
// reasons, never as echoed artifact content.
//
// +kubebuilder:validation:XValidation:rule="(has(self.consumedBy) && has(self.consumedAt)) || (!has(self.consumedBy) && !has(self.consumedAt))",message="consumedBy and consumedAt are present or absent together"
// +kubebuilder:validation:XValidation:rule="!has(self.consumedBy) || self.verification == 'Verified'",message="consumption evidence requires verification Verified"
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.consumedBy) || (has(self.consumedBy) && self.consumedBy == oldSelf.consumedBy)",message="consumedBy is immutable once set"
type ValidationApprovalStatus struct {
	// verification is the verification outcome.
	// +kubebuilder:validation:Enum=Verified;Denied
	Verification VerificationState `json:"verification"`
	// consumedBy is the run UID that consumed this approval.
	// +optional
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	ConsumedBy string `json:"consumedBy,omitempty"`
	// +optional
	ConsumedAt *apicommon.Timestamp `json:"consumedAt,omitempty"`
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
// +kubebuilder:resource:scope=Namespaced,shortName=appr

// ValidationApproval is a namespaced signed approval artifact projection in the operator
// namespace. Deletion is never the revocation mechanism: the object can be re-created from the
// same artifact, so revocation lives in the cluster-scoped ApprovalNonce store.
type ValidationApproval struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ValidationApprovalSpec   `json:"spec"`
	Status            ValidationApprovalStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ValidationApprovalList is the list form of ValidationApproval.
type ValidationApprovalList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ValidationApproval `json:"items"`
}
