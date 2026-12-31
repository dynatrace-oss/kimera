package harnesskit

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

const explicitPolicy = `
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: p}
spec:
  failurePolicy: Fail
  matchConstraints:
    matchPolicy: Equivalent
    namespaceSelector: {}
    objectSelector: {}
    resourceRules:
    - {apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods], scope: '*'}
  validations: [{expression: "true", message: m}]
`

func TestMeasurementAdmissionContract(t *testing.T) {
	load := func() *unstructured.Unstructured {
		object := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(explicitPolicy), &object.Object); err != nil {
			t.Fatal(err)
		}
		return object
	}
	if err := CheckMeasurementAdmission(load()); err != nil {
		t.Fatal(err)
	}
	exempt := load()
	exempt.SetName(probeExemptionPolicy)
	if err := unstructured.SetNestedSlice(exempt.Object, []any{map[string]any{"name": probeExemptionName, "expression": probeExemptionExpression}}, "spec", "matchConditions"); err != nil {
		t.Fatal(err)
	}
	if err := CheckMeasurementAdmission(exempt); err != nil {
		t.Fatal(err)
	}
	conditions, _, _ := unstructured.NestedSlice(exempt.Object, "spec", "matchConditions")
	conditions[0].(map[string]any)["expression"] = probeExemptionExpression + " "
	_ = unstructured.SetNestedSlice(exempt.Object, conditions, "spec", "matchConditions")
	if err := CheckMeasurementAdmission(exempt); err == nil {
		t.Fatal("changed dry-run exemption accepted")
	}
	for name, mutate := range map[string]func(*unstructured.Unstructured){
		"paramKind": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedMap(o.Object, map[string]any{}, "spec", "paramKind")
		},
		"variables": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedSlice(o.Object, nil, "spec", "variables")
		},
		"excludeResourceRules": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedSlice(o.Object, nil, "spec", "matchConstraints", "excludeResourceRules")
		},
		"resourceNames": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedSlice(o.Object, []any{map[string]any{"resourceNames": []any{}}}, "spec", "matchConstraints", "resourceRules")
		},
		"validation dryRun": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedSlice(o.Object, []any{map[string]any{"expression": "request.dryRun == true"}}, "spec", "validations")
		},
		"empty matchConditions": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedSlice(o.Object, nil, "spec", "matchConditions")
		},
	} {
		object := load()
		mutate(object)
		if err := CheckMeasurementAdmission(object); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	binding := &unstructured.Unstructured{Object: map[string]any{"kind": "ValidatingAdmissionPolicyBinding", "metadata": map[string]any{"name": "b"}, "spec": map[string]any{}}}
	if err := CheckMeasurementAdmission(binding); err != nil {
		t.Fatal(err)
	}
	for _, path := range [][]string{{"spec", "paramRef"}, {"spec", "matchResources"}} {
		copy := binding.DeepCopy()
		_ = unstructured.SetNestedMap(copy.Object, map[string]any{}, path...)
		if err := CheckMeasurementAdmission(copy); err == nil {
			t.Errorf("binding %s accepted", path[len(path)-1])
		}
	}
}

func TestExplicitDefaultContract(t *testing.T) {
	load := func() *unstructured.Unstructured {
		object := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(explicitPolicy), &object.Object); err != nil {
			t.Fatal(err)
		}
		return object
	}
	if err := CheckExplicitDefaults(load()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*unstructured.Unstructured){
		"matchPolicy": func(o *unstructured.Unstructured) {
			unstructured.RemoveNestedField(o.Object, "spec", "matchConstraints", "matchPolicy")
		},
		"selector": func(o *unstructured.Unstructured) {
			unstructured.RemoveNestedField(o.Object, "spec", "matchConstraints", "objectSelector")
		},
		"nonempty": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, "x", "spec", "matchConstraints", "namespaceSelector", "k")
		},
		"scope": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedSlice(o.Object, []any{map[string]any{}}, "spec", "matchConstraints", "resourceRules")
		},
		"failurePolicy": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, "Ignore", "spec", "failurePolicy")
		},
	} {
		object := load()
		mutate(object)
		if err := CheckExplicitDefaults(object); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
