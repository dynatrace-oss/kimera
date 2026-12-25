package runreconcile

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

type operationPlan struct {
	Index      int
	Type       string
	Parameters []apicommon.Parameter
	Digest     string
}

type operationDigestDocument struct {
	Type       string                `json:"type"`
	Parameters []apicommon.Parameter `json:"parameters"`
	Target     operationDigestTarget `json:"target"`
}

type operationDigestTarget struct {
	Namespaces []operationDigestNamespace `json:"namespaces"`
}

type operationDigestNamespace struct {
	Name      string                     `json:"name"`
	Workloads []operationDigestTargetRef `json:"workloads,omitempty"`
}

type operationDigestTargetRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid"`
}

func operationPlans(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe) ([]operationPlan, error) {
	plans := []operationPlan{}
	if recipe.Spec.Version == "validation-recipe/v1" {
		if recipe.Spec.TrustedOperation != "" {
			plans = append(plans, operationPlan{Index: 0, Type: recipe.Spec.TrustedOperation})
		}
	} else {
		for index, operation := range recipe.Spec.Operations {
			parameters := make([]apicommon.Parameter, len(operation.Parameters))
			copy(parameters, operation.Parameters)
			plans = append(plans, operationPlan{Index: index, Type: operation.Type, Parameters: parameters})
		}
	}
	seen := map[string]bool{}
	for i := range plans {
		plans[i].Digest = operationContentDigest(plans[i].Type, plans[i].Parameters, run.Spec.Target)
		if seen[plans[i].Digest] {
			return nil, invalidValidation("OperationDigestDuplicate", "Two planned operations have indistinguishable execution content.")
		}
		seen[plans[i].Digest] = true
	}
	return plans, nil
}

// OperationContentDigest exposes the canonical operation digest to recovery evidence reconstruction.
func OperationContentDigest(operationType string, parameters []apicommon.Parameter, target validationv1alpha1.RunTarget) string {
	return operationContentDigest(operationType, parameters, target)
}

func operationContentDigest(operationType string, parameters []apicommon.Parameter, target validationv1alpha1.RunTarget) string {
	orderedParameters := make([]apicommon.Parameter, len(parameters))
	copy(orderedParameters, parameters)
	slices.SortFunc(orderedParameters, func(a, b apicommon.Parameter) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		default:
			return 0
		}
	})
	document := operationDigestDocument{Type: operationType, Parameters: orderedParameters}
	for _, namespace := range target.Namespaces {
		entry := operationDigestNamespace{Name: namespace.Name}
		for _, workload := range namespace.Workloads {
			entry.Workloads = append(entry.Workloads, operationDigestTargetRef{Kind: workload.Kind, Name: workload.Name, UID: workload.UID})
		}
		slices.SortFunc(entry.Workloads, func(a, b operationDigestTargetRef) int {
			switch {
			case a.UID < b.UID:
				return -1
			case a.UID > b.UID:
				return 1
			default:
				return 0
			}
		})
		document.Target.Namespaces = append(document.Target.Namespaces, entry)
	}
	slices.SortFunc(document.Target.Namespaces, func(a, b operationDigestNamespace) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		default:
			return 0
		}
	})
	encoded, err := json.Marshal(document)
	if err != nil {
		return ""
	}
	canonical := jsontext.Value(encoded)
	if err := canonical.Canonicalize(); err != nil {
		return ""
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

func randomUUIDv4() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate operation identifier: %w", err)
	}
	value[6] = (value[6] & 0x0f) | 0x40
	value[8] = (value[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}
