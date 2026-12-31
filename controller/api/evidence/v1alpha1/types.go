package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

// ManifestReference identifies a signed manifest stored outside Kubernetes.
type ManifestReference struct {
	// ref is an opaque external reference to the manifest.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Ref string `json:"ref"`
	// digest is the SHA-256 of the referenced manifest, exactly 64 lowercase hexadecimal characters.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	Digest string `json:"digest"`
}

// ProjectionStatus reports the newest externally verified observation. Condition member bounds
// are structural through the owned bounded condition type, reproducing the hand-authored
// evidence strictness exactly.
type ProjectionStatus struct {
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	ObservedDigest string `json:"observedDigest,omitempty"`
	// +optional
	ObservedAt *apicommon.Timestamp `json:"observedAt,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []apicommon.Condition `json:"conditions,omitempty"`
}

// ProviderBindingSpec projects one external provider binding.
type ProviderBindingSpec struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="owner is immutable"
	Owner string `json:"owner"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="provider is immutable"
	Provider string `json:"provider"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="source is immutable"
	Source   string            `json:"source"`
	Manifest ManifestReference `json:"manifest"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=prb

// ProviderBinding projects one external provider binding. It stores references and digests,
// never manifest content; it verifies nothing and reconciles nothing.
type ProviderBinding struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ProviderBindingSpec `json:"spec"`
	Status            ProjectionStatus    `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ProviderBindingList is the list form of ProviderBinding.
type ProviderBindingList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ProviderBinding `json:"items"`
}

// EvidenceHash is one evidence-object content hash (amendment A2.1).
type EvidenceHash struct {
	// ref is the opaque evidence-object reference.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Ref string `json:"ref"`
	// sha256 is the content digest, exactly 64 lowercase hexadecimal characters.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	SHA256 string `json:"sha256"`
}

// SchemaVersion is one document/version pair describing the evidence payload schemas.
type SchemaVersion struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Document string `json:"document"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	Version string `json:"version"`
}

// ProviderRef mirrors the Python domain ProviderRef shape in src/kimera/domain/evidence_graph.py.
type ProviderRef struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Source string `json:"source"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Environment string `json:"environment"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Kind string `json:"kind"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	NativeID string `json:"nativeId"`
}

// Retention is the bundle retention declaration. Large evidence payloads live in the
// configured external store; only references and metadata live in etcd.
type Retention struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=3650
	Days int32 `json:"days"`
	// +optional
	ExpiresAt *apicommon.Timestamp `json:"expiresAt,omitempty"`
}

// RedactionState is the redaction lifecycle vocabulary.
type RedactionState string

// Redaction states.
const (
	RedactionUnredacted        RedactionState = "unredacted"
	RedactionPartiallyRedacted RedactionState = "partially-redacted"
	RedactionRedacted          RedactionState = "redacted"
)

// Redaction is the bundle redaction status. State is mutable by design: redaction is a
// lifecycle that begins after creation.
type Redaction struct {
	// +kubebuilder:validation:Enum=unredacted;partially-redacted;redacted
	State RedactionState `json:"state"`
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	PolicyRef string `json:"policyRef,omitempty"`
}

// EvidenceBundleSpec projects one evidence bundle associated with a provider binding. Large
// payloads stay in the external store; every inline field is bounded metadata. The immutable
// identity discipline on owner, bindingRef and source is unchanged; the inline metadata is
// projection content the evidence pipeline may update.
type EvidenceBundleSpec struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="owner is immutable"
	Owner string `json:"owner"`
	// bindingRef names the provider binding in DNS subdomain format.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="bindingRef is immutable"
	BindingRef string `json:"bindingRef"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="source is immutable"
	Source   string            `json:"source"`
	Manifest ManifestReference `json:"manifest"`
	// hashes carries the evidence-object content hashes keyed by ref.
	// +listType=map
	// +listMapKey=ref
	// +kubebuilder:validation:MaxItems=64
	Hashes []EvidenceHash `json:"hashes"`
	// schemaVersions carries the document schema versions keyed by document.
	// +listType=map
	// +listMapKey=document
	// +kubebuilder:validation:MaxItems=16
	SchemaVersions []SchemaVersion `json:"schemaVersions"`
	// providerRefs carries the provider references keyed by source and nativeId.
	// +listType=map
	// +listMapKey=source
	// +listMapKey=nativeId
	// +kubebuilder:validation:MaxItems=16
	ProviderRefs []ProviderRef `json:"providerRefs"`
	Retention    Retention     `json:"retention"`
	Redaction    Redaction     `json:"redaction"`
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	EvidenceRefs []string `json:"evidenceRefs,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=evb

// EvidenceBundle projects one evidence bundle associated with a provider binding.
type EvidenceBundle struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              EvidenceBundleSpec `json:"spec"`
	Status            ProjectionStatus   `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// EvidenceBundleList is the list form of EvidenceBundle.
type EvidenceBundleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EvidenceBundle `json:"items"`
}
