package schemascan

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// TestNoUnboundedSpecOrStatus walks every generated CRD in config/crd/bases and proves the
// boundedness invariant of amendment A2.4: inside spec and status, every string is bounded by
// maxLength or a closed enum, every array carries maxItems, and no free-form object
// (additionalProperties or preserve-unknown-fields) exists anywhere. This is the mechanized
// form of review finding R1; it fails on any regression, not on sampled fields.
func TestNoUnboundedSpecOrStatus(t *testing.T) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate fixture")
	}
	bases := filepath.Clean(filepath.Join(filepath.Dir(source), "..", "config", "crd", "bases"))
	entries, err := os.ReadDir(bases)
	if err != nil {
		t.Fatalf("read CRD bases: %v", err)
	}
	crds := 0
	violations := []string{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		crds++
		raw, err := os.ReadFile(filepath.Join(bases, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		var document map[string]any
		if err := yaml.Unmarshal(raw, &document); err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		kind, _, _ := strings.Cut(entry.Name(), "_")
		_ = kind
		spec, _ := document["spec"].(map[string]any)
		names, _ := spec["names"].(map[string]any)
		kindName, _ := names["kind"].(string)
		versions, _ := spec["versions"].([]any)
		for _, v := range versions {
			version, _ := v.(map[string]any)
			vname, _ := version["name"].(string)
			schema, _ := version["schema"].(map[string]any)
			openapi, _ := schema["openAPIV3Schema"].(map[string]any)
			props, _ := openapi["properties"].(map[string]any)
			for _, section := range []string{"spec", "status"} {
				node, _ := props[section].(map[string]any)
				if node == nil {
					continue
				}
				violations = append(violations, walk(kindName+"/"+vname, section, node)...)
			}
		}
	}
	if crds != 11 {
		t.Errorf("expected 11 generated CRDs, found %d", crds)
	}
	sort.Strings(violations)
	if len(violations) > 0 {
		t.Errorf("unbounded spec/status surfaces (%d):\n%s", len(violations), strings.Join(violations, "\n"))
	}
}

// walk reports every boundedness violation under node, which is the schema of the section at
// path. Objects are recursed; scalars are checked.
func walk(owner, path string, node map[string]any) []string {
	out := []string{}
	if flag, _ := node["x-kubernetes-preserve-unknown-fields"].(bool); flag {
		out = append(out, fmt.Sprintf("%s %s: x-kubernetes-preserve-unknown-fields", owner, path))
	}
	if _, ok := node["additionalProperties"]; ok {
		out = append(out, fmt.Sprintf("%s %s: additionalProperties free-form object", owner, path))
	}
	switch node["type"] {
	case "string":
		_, bounded := node["maxLength"]
		_, enum := node["enum"]
		if !bounded && !enum {
			out = append(out, fmt.Sprintf("%s %s: string without maxLength or enum", owner, path))
		}
	case "array":
		if _, ok := node["maxItems"]; !ok {
			out = append(out, fmt.Sprintf("%s %s: array without maxItems", owner, path))
		}
		if items, ok := node["items"].(map[string]any); ok {
			out = append(out, walk(owner, path+"[]", items)...)
		}
	case "object":
		props, _ := node["properties"].(map[string]any)
		for name, child := range props {
			childNode, _ := child.(map[string]any)
			out = append(out, walk(owner, path+"."+name, childNode)...)
		}
	}
	return out
}
