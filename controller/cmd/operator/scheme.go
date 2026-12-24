package main

import (
	"fmt"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	evidencev1alpha1 "github.com/dynatrace-oss/kimera/controller/api/evidence/v1alpha1"
	remediationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

func buildScheme() (*runtime.Scheme, error) {
	scheme := runtime.NewScheme()
	for name, add := range map[string]func(*runtime.Scheme) error{
		"kubernetes":  clientgoscheme.AddToScheme,
		"validation":  validationv1alpha1.AddToScheme,
		"evidence":    evidencev1alpha1.AddToScheme,
		"remediation": remediationv1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			return nil, fmt.Errorf("register %s API scheme: %w", name, err)
		}
	}
	return scheme, nil
}
