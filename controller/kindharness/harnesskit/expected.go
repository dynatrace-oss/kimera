package harnesskit

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// ExpectedInventory derives the install surface from the exact config directories.
func ExpectedInventory(configDir string) ([]string, error) {
	out := []string{"Deployment/kimera-system/kimera-operator", "ReplicaSet/kimera-system/kimera-operator-*", "Pod/kimera-system/kimera-operator-*", "ConfigMap/kimera-system/kimera-trust-bundle"}
	for _, namespace := range []string{"kimera-system", "unguard"} {
		out = append(out, "ServiceAccount/"+namespace+"/default", "ConfigMap/"+namespace+"/kube-root-ca.crt")
	}
	for _, dir := range [][]string{{"crd", "bases"}, {"admission"}, {"rbac"}} {
		objects, err := ReadManifests(filepath.Join(append([]string{configDir}, dir...)...), "permission-matrix.yaml")
		if err != nil {
			return nil, fmt.Errorf("derive inventory: %w", err)
		}
		for _, object := range objects {
			out = append(out, object.GetKind()+"/"+object.GetNamespace()+"/"+object.GetName())
		}
	}
	slices.Sort(out)
	return out, nil
}

// NormalizeInventory applies the generated-name prefix rule to the operator children.
func NormalizeInventory(kind, namespace, name string) string {
	if (kind == "ReplicaSet" || kind == "Pod") && namespace == "kimera-system" && strings.HasPrefix(name, "kimera-operator-") {
		name = "kimera-operator-*"
	}
	return kind + "/" + namespace + "/" + name
}
