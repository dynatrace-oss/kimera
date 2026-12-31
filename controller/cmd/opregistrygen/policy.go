package main

import (
	"fmt"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

// RegistryPolicyName is the generated operation-registry admission policy. It matches
// ValidationRecipe create and update, is ordered first by name, carries no webhook and
// fails closed.
const RegistryPolicyName = "kimera-operation-registry.validation.kimera.dev"

type obj = map[string]any

// recipeVisibleOperationIDs is the sorted ascending ID list of the recipe-visible
// experiment entries. Non-recipe-visible entries never appear in the generated artifact.
func recipeVisibleOperationIDs(doc *operations.Document) []string {
	ids := []string{}
	for _, entry := range doc.Entries {
		if !entry.RecipeVisible {
			continue
		}
		if entry.OperationClass != "experiment" {
			continue
		}
		ids = append(ids, entry.OperationType)
	}
	sort.Strings(ids)
	return ids
}

func celStringList(ids []string) string {
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		quoted = append(quoted, "'"+id+"'")
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// renderPolicyArtifacts renders the policy and its binding. The v2 operations list and
// the v1 trustedOperation both validate against the closed sorted ID list.
func renderPolicyArtifacts(doc *operations.Document) ([]byte, []byte, error) {
	ids := recipeVisibleOperationIDs(doc)
	list := celStringList(ids)
	validations := []obj{
		{
			"expression": "!has(object.spec.operations) || object.spec.operations.all(op, op.type in " + list + ")",
			"message":    "spec.operations entries must name operation IDs of the embedded executable registry",
		},
		{
			"expression": "!has(object.spec.trustedOperation) || object.spec.trustedOperation in " + list,
			"message":    "spec.trustedOperation must name an operation ID of the embedded executable registry",
		},
	}
	policy := obj{
		"apiVersion": "admissionregistration.k8s.io/v1",
		"kind":       "ValidatingAdmissionPolicy",
		"metadata":   obj{"name": RegistryPolicyName},
		"spec": obj{
			"failurePolicy": "Fail",
			"matchConstraints": obj{
				"matchPolicy":       "Equivalent",
				"namespaceSelector": obj{},
				"objectSelector":    obj{},
				"resourceRules": []obj{
					{
						"operations":  []string{"CREATE", "UPDATE"},
						"apiGroups":   []string{"validation.kimera.dev"},
						"apiVersions": []string{"v1alpha1"},
						"resources":   []string{"validationrecipes"},
						"scope":       "*",
					},
				},
			},
			"validations": validations,
		},
	}
	binding := obj{
		"apiVersion": "admissionregistration.k8s.io/v1",
		"kind":       "ValidatingAdmissionPolicyBinding",
		"metadata":   obj{"name": RegistryPolicyName},
		"spec": obj{
			"policyName":        RegistryPolicyName,
			"validationActions": []string{"Deny"},
		},
	}
	policyRaw, err := yaml.Marshal(policy)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal operation-registry policy: %w", err)
	}
	bindingRaw, err := yaml.Marshal(binding)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal operation-registry binding: %w", err)
	}
	return policyRaw, bindingRaw, nil
}
