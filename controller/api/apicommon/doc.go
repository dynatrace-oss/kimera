// Package apicommon holds the bounded wire primitives shared across Kimera API groups:
// timestamp, condition and parameter shapes whose bounds are structural because markers cannot
// be applied to the upstream metav1 types (measured: controller-gen rejects MaxLength on
// metav1.Time as a non-textual type). No root types live here; nothing registers in a scheme.
// +kubebuilder:object:generate=true
package apicommon
