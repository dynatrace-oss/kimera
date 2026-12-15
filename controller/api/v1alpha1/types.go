package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	Group   = "evidence.kimera.dev"
	Version = "v1alpha1"
)

var GroupVersion = schema.GroupVersion{Group: Group, Version: Version}

// ManifestReference identifies a signed manifest stored outside Kubernetes.
type ManifestReference struct {
	Ref    string `json:"ref"`
	Digest string `json:"digest"`
}

// ProjectionStatus reports the newest externally verified observation.
type ProjectionStatus struct {
	ObservedGeneration int64              `json:"observedGeneration,omitempty"`
	ObservedDigest     string             `json:"observedDigest,omitempty"`
	ObservedAt         *metav1.Time       `json:"observedAt,omitempty"`
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
}

type ProviderBindingSpec struct {
	Owner    string            `json:"owner"`
	Provider string            `json:"provider"`
	Source   string            `json:"source"`
	Manifest ManifestReference `json:"manifest"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type ProviderBinding struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              ProviderBindingSpec `json:"spec"`
	Status            ProjectionStatus    `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type ProviderBindingList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ProviderBinding `json:"items"`
}

type EvidenceBundleSpec struct {
	Owner        string            `json:"owner"`
	BindingRef   string            `json:"bindingRef"`
	Source       string            `json:"source"`
	Manifest     ManifestReference `json:"manifest"`
	EvidenceRefs []string          `json:"evidenceRefs,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
type EvidenceBundle struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              EvidenceBundleSpec `json:"spec"`
	Status            ProjectionStatus   `json:"status,omitempty"`
}

// +kubebuilder:object:root=true
type EvidenceBundleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EvidenceBundle `json:"items"`
}

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion,
		&ProviderBinding{}, &ProviderBindingList{},
		&EvidenceBundle{}, &EvidenceBundleList{},
	)
	metav1.AddToGroupVersion(scheme, GroupVersion)
	return nil
}

var SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

func AddToScheme(scheme *runtime.Scheme) error {
	return SchemeBuilder.AddToScheme(scheme)
}
