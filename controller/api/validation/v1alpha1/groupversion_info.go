package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	// Group is the API group for mutation-lifecycle validation types.
	Group = "validation.kimera.dev"
	// Version is the API version of this package.
	Version = "v1alpha1"
)

// GroupVersion is the group/version for validation lifecycle types.
var GroupVersion = schema.GroupVersion{Group: Group, Version: Version}

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion,
		&ValidationRecipe{}, &ValidationRecipeList{},
		&ValidationRun{}, &ValidationRunList{},
		&ValidationApproval{}, &ValidationApprovalList{},
		&ApprovalNonce{}, &ApprovalNonceList{},
		&EmergencyControl{}, &EmergencyControlList{},
		&TargetQuarantine{}, &TargetQuarantineList{},
		&RunRecoveryRecord{}, &RunRecoveryRecordList{},
		&OperationOutput{}, &OperationOutputList{},
	)
	metav1.AddToGroupVersion(scheme, GroupVersion)
	return nil
}

// SchemeBuilder collects the validation type registration.
var SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

// AddToScheme registers the validation types into scheme.
func AddToScheme(scheme *runtime.Scheme) error {
	return SchemeBuilder.AddToScheme(scheme)
}
