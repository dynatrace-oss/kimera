package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// OperationOutputSpec is the controller-authored execution evidence manifest. Exactly four
// required fields are representable: no object specifications, no secret values, no raw logs.
// The spec-wide immutability rule makes recreation the only correction path, and the writer
// protocol never performs an update.
//
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
type OperationOutputSpec struct {
	// runUid is the UID of the owning ValidationRun object: exactly 36 lowercase UUID
	// characters with hyphens.
	// +kubebuilder:validation:MinLength=36
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
	RunUID string `json:"runUid"`

	// operationId is the TICKET operation-instance identity the receipt wire format carries
	// as operation_id: exactly 36 lowercase UUID characters with hyphens, never the type token.
	// +kubebuilder:validation:MinLength=36
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
	OperationID string `json:"operationId"`

	// outputDigest is exactly 64 lowercase hexadecimal characters: the SHA-256 of the canonical
	// output bytes.
	// +kubebuilder:validation:MinLength=64
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	OutputDigest string `json:"outputDigest"`

	// output is the canonical operation-output/v1 document as a nonempty string of at most
	// 16,384 characters, preserving the exact canonical bytes covered by outputDigest.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=16384
	Output string `json:"output"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Namespaced,shortName=opout

// OperationOutput is the bounded execution-output channel: at most one immutable object per
// operation instance in the operator namespace. It is persistent evidence infrastructure, not
// target mutation, not a primary experiment object and not target-side residue. It carries no
// status subresource because nothing ever updates it after creation.
type OperationOutput struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              OperationOutputSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// OperationOutputList is the list form of OperationOutput.
type OperationOutputList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OperationOutput `json:"items"`
}
