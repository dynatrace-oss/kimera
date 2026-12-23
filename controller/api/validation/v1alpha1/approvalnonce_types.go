package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

// NonceState is the ApprovalNonce lifecycle state.
type NonceState string

// ApprovalNonce states.
const (
	NonceStateConsumed NonceState = "Consumed"
	NonceStateRevoked  NonceState = "Revoked"
)

// ApprovalNonceSpec is immutable and minimal by design (amended seed D7). It stores no receipt
// bytes, no raw nonce, no key material and no subject claim. The object name is the
// deterministic nonce-<full lowercase hex sha256 of the nonce>; the full hash is used so that
// object-name collision is the replay/revocation collision mechanism, enforced by the API
// server. The raw nonce is never stored because the hash name is sufficient for equality.
// Correct derivation is creator discipline: the schema cannot verify the hash without the raw
// nonce, and uniqueness is the only property the control needs. A consumed record cannot
// transition to revoked; the cross-field rules make that structural. Retention cleanup may
// delete a record only after expiresAt plus the operator-configured retention interval.
//
// +kubebuilder:validation:XValidation:rule="(has(self.consumedBy) && has(self.consumedAt)) || (!has(self.consumedBy) && !has(self.consumedAt))",message="consumedBy and consumedAt are present or absent together"
// +kubebuilder:validation:XValidation:rule="!has(self.revocationReason) || has(self.revokedAt)",message="revocationReason requires revokedAt"
// +kubebuilder:validation:XValidation:rule="self.state != 'Consumed' || (!has(self.revokedAt) && !has(self.revocationReason))",message="a Consumed record carries no revocation evidence"
// +kubebuilder:validation:XValidation:rule="self.state != 'Revoked' || (!has(self.consumedBy) && !has(self.consumedAt))",message="a Revoked record carries no consumption evidence"
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
type ApprovalNonceSpec struct {
	// state is Consumed for a one-use consumption record, Revoked for a pre-consumption
	// revocation record.
	// +kubebuilder:validation:Enum=Consumed;Revoked
	State NonceState `json:"state"`

	// receiptDigest is the SHA-256 of the compact JWS receipt.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	ReceiptDigest string `json:"receiptDigest"`

	// keyId is the lowercase hex SHA-256 of the verifying raw 32-byte public key.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	KeyID string `json:"keyId"`

	// issuer is the trust-bundle issuer identity string.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Issuer string `json:"issuer"`

	// expiresAt is the receipt expiry; the receipt is intrinsically unusable after it.
	ExpiresAt apicommon.Timestamp `json:"expiresAt"`

	// consumedBy is the run UID that consumed the nonce.
	// +optional
	// +kubebuilder:validation:MaxLength=36
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	ConsumedBy string `json:"consumedBy,omitempty"`

	// +optional
	ConsumedAt *apicommon.Timestamp `json:"consumedAt,omitempty"`

	// +optional
	RevokedAt *apicommon.Timestamp `json:"revokedAt,omitempty"`

	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	RevocationReason string `json:"revocationReason,omitempty"`
}

// ApprovalNonceStatus carries the uniform minimal lifecycle status.
type ApprovalNonceStatus struct {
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
// +kubebuilder:resource:scope=Cluster,shortName=apnc

// ApprovalNonce is the durable cluster-scoped replay/revocation record. It deliberately has no
// ownerReference to any namespaced ValidationApproval and survives deletion of that object.
type ApprovalNonce struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ApprovalNonceSpec   `json:"spec"`
	Status            ApprovalNonceStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ApprovalNonceList is the list form of ApprovalNonce.
type ApprovalNonceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ApprovalNonce `json:"items"`
}
