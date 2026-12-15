package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func (in *ProjectionStatus) DeepCopyInto(out *ProjectionStatus) {
	*out = *in
	if in.ObservedAt != nil {
		t := *in.ObservedAt
		out.ObservedAt = &t
	}
	if in.Conditions != nil {
		out.Conditions = make([]metav1.Condition, len(in.Conditions))
		for i := range in.Conditions {
			in.Conditions[i].DeepCopyInto(&out.Conditions[i])
		}
	}
}

func (in *ProviderBindingSpec) DeepCopyInto(out *ProviderBindingSpec) {
	*out = *in
}

func (in *ProviderBinding) DeepCopyInto(out *ProviderBinding) {
	*out = *in
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}

func (in *ProviderBinding) DeepCopy() *ProviderBinding {
	if in == nil {
		return nil
	}
	out := new(ProviderBinding)
	in.DeepCopyInto(out)
	return out
}

func (in *ProviderBinding) DeepCopyObject() runtime.Object {
	return in.DeepCopy()
}

func (in *ProviderBindingList) DeepCopyInto(out *ProviderBindingList) {
	*out = *in
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]ProviderBinding, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}

func (in *ProviderBindingList) DeepCopy() *ProviderBindingList {
	if in == nil {
		return nil
	}
	out := new(ProviderBindingList)
	in.DeepCopyInto(out)
	return out
}

func (in *ProviderBindingList) DeepCopyObject() runtime.Object {
	return in.DeepCopy()
}

func (in *EvidenceBundleSpec) DeepCopyInto(out *EvidenceBundleSpec) {
	*out = *in
	if in.EvidenceRefs != nil {
		out.EvidenceRefs = append([]string(nil), in.EvidenceRefs...)
	}
}

func (in *EvidenceBundle) DeepCopyInto(out *EvidenceBundle) {
	*out = *in
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}

func (in *EvidenceBundle) DeepCopy() *EvidenceBundle {
	if in == nil {
		return nil
	}
	out := new(EvidenceBundle)
	in.DeepCopyInto(out)
	return out
}

func (in *EvidenceBundle) DeepCopyObject() runtime.Object {
	return in.DeepCopy()
}

func (in *EvidenceBundleList) DeepCopyInto(out *EvidenceBundleList) {
	*out = *in
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]EvidenceBundle, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}

func (in *EvidenceBundleList) DeepCopy() *EvidenceBundleList {
	if in == nil {
		return nil
	}
	out := new(EvidenceBundleList)
	in.DeepCopyInto(out)
	return out
}

func (in *EvidenceBundleList) DeepCopyObject() runtime.Object {
	return in.DeepCopy()
}
