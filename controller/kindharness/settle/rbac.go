package settle

import (
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// ControllerGrants reads the checked-in controller ClusterRoles.
func ControllerGrants(rbacDir string) (func(group, resource, verb string) bool, error) {
	objects, err := harnesskit.ReadManifests(rbacDir, "permission-matrix.yaml")
	if err != nil {
		return nil, err
	}
	rules := []map[string]any{}
	for _, object := range objects {
		if object.GetKind() != "ClusterRole" || !strings.HasPrefix(object.GetName(), "kimera-controller-") {
			continue
		}
		list, _, err := unstructured.NestedSlice(object.Object, "rules")
		if err != nil {
			return nil, fmt.Errorf("role %s: %w", object.GetName(), err)
		}
		for _, rule := range list {
			if typed, ok := rule.(map[string]any); ok {
				rules = append(rules, typed)
			}
		}
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("%s: no controller ClusterRole rules", rbacDir)
	}
	return func(group, resource, verb string) bool {
		has := func(rule map[string]any, key, want string) bool {
			values, _, _ := unstructured.NestedStringSlice(rule, key)
			return slices.Contains(values, want) || slices.Contains(values, "*")
		}
		return slices.ContainsFunc(rules, func(rule map[string]any) bool {
			return has(rule, "apiGroups", group) && has(rule, "resources", resource) && has(rule, "verbs", verb)
		})
	}, nil
}
