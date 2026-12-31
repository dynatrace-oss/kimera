package harnesskit

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

func TestLiveAdmissionEquality(t *testing.T) {
	load := func(doc string) *unstructured.Unstructured {
		object := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(doc), &object.Object); err != nil {
			t.Fatal(err)
		}
		return object
	}
	file := `{kind: ValidatingAdmissionPolicy, metadata: {name: p}, spec: {failurePolicy: Fail, matchConstraints: {matchPolicy: Equivalent, namespaceSelector: {}, objectSelector: {}, resourceRules: [{resources: [pods], scope: '*'}]}, validations: [{expression: "true"}]}}`
	live := `{kind: ValidatingAdmissionPolicy, metadata: {name: p, uid: u}, spec: {failurePolicy: Fail, matchConstraints: {matchPolicy: Equivalent, namespaceSelector: {}, objectSelector: {}, resourceRules: [{resources: [pods], scope: '*'}]}, validations: [{expression: "true"}]}}`
	if err := CompareLiveAdmission(load(file), load(live)); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*unstructured.Unstructured){
		"extra key": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, "x", "spec", "paramKind")
		},
		"changed": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, "Ignore", "spec", "failurePolicy")
		},
		"nonempty": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, "x", "spec", "matchConstraints", "objectSelector", "k")
		},
		"match policy": func(o *unstructured.Unstructured) {
			_ = unstructured.SetNestedField(o.Object, "Exact", "spec", "matchConstraints", "matchPolicy")
		},
		"missing": func(o *unstructured.Unstructured) { unstructured.RemoveNestedField(o.Object, "spec", "validations") },
	} {
		observed := load(live)
		mutate(observed)
		if err := CompareLiveAdmission(load(file), observed); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	omitted := `{kind: ValidatingAdmissionPolicy, metadata: {name: p}, spec: {failurePolicy: Fail, matchConstraints: {resourceRules: [{resources: [pods]}]}, validations: [{expression: "true"}]}}`
	if err := CompareLiveAdmission(load(omitted), load(live)); err == nil {
		t.Fatal("apiserver-filled default keys accepted as desired-file content")
	}
}
