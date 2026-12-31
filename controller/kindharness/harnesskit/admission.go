package harnesskit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// ReadManifests decodes every single-document YAML object of one directory, sorted by file
// name; files matching skip are generator inputs, not install artifacts.
func ReadManifests(dir string, skip ...string) ([]*unstructured.Unstructured, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("list manifests: %w", err)
	}
	out := []*unstructured.Unstructured{}
	for _, entry := range entries {
		if entry.IsDir() || slices.Contains(skip, entry.Name()) || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read manifest: %w", err)
		}
		object := &unstructured.Unstructured{}
		if err := yaml.UnmarshalStrict(raw, &object.Object); err != nil {
			return nil, fmt.Errorf("decode %s: %w", entry.Name(), err)
		}
		if object.GetKind() == "" || object.GetName() == "" {
			return nil, fmt.Errorf("%s is not one named object", entry.Name())
		}
		out = append(out, object)
	}
	return out, nil
}

// CheckExplicitDefaults enforces the explicit apiserver-default contract on one policy.
func CheckExplicitDefaults(policy *unstructured.Unstructured) error {
	var errs []error
	expect := func(want string, path ...string) {
		got, found, err := unstructured.NestedFieldNoCopy(policy.Object, path...)
		if err != nil || !found || fmt.Sprint(got) != want {
			errs = append(errs, fmt.Errorf("%s: %s must be explicit %s", policy.GetName(), strings.Join(path, "."), want))
		}
	}
	expect("Fail", "spec", "failurePolicy")
	expect("Equivalent", "spec", "matchConstraints", "matchPolicy")
	expect("map[]", "spec", "matchConstraints", "namespaceSelector")
	expect("map[]", "spec", "matchConstraints", "objectSelector")
	rules, _, err := unstructured.NestedSlice(policy.Object, "spec", "matchConstraints", "resourceRules")
	if err != nil || len(rules) == 0 {
		errs = append(errs, fmt.Errorf("%s: resourceRules missing", policy.GetName()))
	}
	for i, rule := range rules {
		if fields, ok := rule.(map[string]any); !ok || fields["scope"] != "*" {
			errs = append(errs, fmt.Errorf("%s: resourceRules[%d].scope must be explicit *", policy.GetName(), i))
		}
	}
	return errors.Join(errs...)
}

const (
	probeExemptionPolicy     = "kimera-runner-admission.validation.kimera.dev"
	probeExemptionName       = "admission-probe-dry-run-exemption"
	probeExemptionExpression = "!(request.userInfo.username == 'system:serviceaccount:kimera-system:kimera-controller' && request.operation == 'CREATE' && has(request.dryRun) && request.dryRun == true && object.kind == 'Pod' && has(object.metadata.labels) && 'kimera.dev/admission-probe' in object.metadata.labels && object.metadata.labels['kimera.dev/admission-probe'] == 'true')"
)

// ExemptionOutcome is the apiserver result one exemption request must return.
type ExemptionOutcome string

const (
	// ExemptionAllowed requires a 2xx apiserver result.
	ExemptionAllowed ExemptionOutcome = "allowed"
	// ExemptionDenied requires a 422 Invalid carrying the pair's cause prefix.
	ExemptionDenied ExemptionOutcome = "denied"
)

// ExemptionCheck is one exemption request. Window marks a controller denial that needs a
// vap-denial ledger entry.
type ExemptionCheck struct {
	Name     string
	Pair     string
	Identity string
	Labels   map[string]string
	DryRun   bool
	Outcome  ExemptionOutcome
	Window   bool
}

const (
	exemptionController = "system:serviceaccount:kimera-system:kimera-controller"
	exemptionRunID      = "00000000-0000-4000-8000-000000000001"
)

// ExemptionChecks returns the first four exemption checks in serialized execution order. The Job check is not covered yet.
func ExemptionChecks() []ExemptionCheck {
	const pair = "kimera-runner-admission"
	return []ExemptionCheck{
		{Name: "admission-exemption-labeled", Pair: pair, Identity: exemptionController,
			Labels: map[string]string{"kimera.dev/admission-probe": "true"}, DryRun: true, Outcome: ExemptionAllowed},
		{Name: "admission-exemption-unlabeled", Pair: pair, Identity: exemptionController,
			Labels: map[string]string{}, DryRun: true, Outcome: ExemptionDenied, Window: true},
		{Name: "admission-exemption-false-label", Pair: pair, Identity: exemptionController,
			Labels: map[string]string{"kimera.dev/admission-probe": "false"}, DryRun: true, Outcome: ExemptionDenied, Window: true},
		{Name: "admission-exemption-run-labeled", Pair: pair, Identity: "cluster-admin",
			Labels: map[string]string{"kimera.dev/admission-probe": "true", "kimera.dev/run-id": exemptionRunID}, DryRun: true, Outcome: ExemptionDenied},
	}
}

func keyPresent(object map[string]any, path ...string) bool {
	_, found, _ := unstructured.NestedFieldNoCopy(object, path...)
	return found
}

// CheckMeasurementAdmission rejects admission surface the static measurement plan cannot prove.
func CheckMeasurementAdmission(object *unstructured.Unstructured) error {
	var errs []error
	switch object.GetKind() {
	case "ValidatingAdmissionPolicy":
		if err := CheckExplicitDefaults(object); err != nil {
			errs = append(errs, err)
		}
		for _, path := range [][]string{{"spec", "paramKind"}, {"spec", "variables"}, {"spec", "matchConstraints", "excludeResourceRules"}} {
			if keyPresent(object.Object, path...) {
				errs = append(errs, fmt.Errorf("%s: %s unsupported", object.GetName(), strings.Join(path, ".")))
			}
		}
		rules, _, _ := unstructured.NestedSlice(object.Object, "spec", "matchConstraints", "resourceRules")
		for i, rule := range rules {
			if fields, ok := rule.(map[string]any); ok {
				if _, present := fields["resourceNames"]; present {
					errs = append(errs, fmt.Errorf("%s: resourceRules[%d].resourceNames unsupported", object.GetName(), i))
				}
			}
		}
		validations, _, _ := unstructured.NestedSlice(object.Object, "spec", "validations")
		for i, validation := range validations {
			if fields, ok := validation.(map[string]any); ok && strings.Contains(fmt.Sprint(fields["expression"]), "request.dryRun") {
				errs = append(errs, fmt.Errorf("%s: validations[%d] depends on request.dryRun", object.GetName(), i))
			}
		}
		conditions, found, err := unstructured.NestedSlice(object.Object, "spec", "matchConditions")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: matchConditions malformed", object.GetName()))
		} else if found {
			allowed := object.GetName() == probeExemptionPolicy && len(conditions) == 1
			if allowed {
				condition, ok := conditions[0].(map[string]any)
				allowed = ok && condition["name"] == probeExemptionName && condition["expression"] == probeExemptionExpression
			}
			if !allowed {
				errs = append(errs, fmt.Errorf("%s: matchConditions unsupported", object.GetName()))
			}
		}
	case "ValidatingAdmissionPolicyBinding":
		for _, path := range [][]string{{"spec", "paramRef"}, {"spec", "matchResources"}} {
			if keyPresent(object.Object, path...) {
				errs = append(errs, fmt.Errorf("%s: %s unsupported", object.GetName(), strings.Join(path, ".")))
			}
		}
	}
	return errors.Join(errs...)
}

// CompareLiveAdmission requires the live spec to equal the explicit file spec verbatim.
func CompareLiveAdmission(file, live *unstructured.Unstructured) error {
	if !equality.Semantic.DeepEqual(file.Object["spec"], live.Object["spec"]) {
		return fmt.Errorf("%s: live spec differs from the explicit file spec: %v", file.GetName(), live.Object["spec"])
	}
	return nil
}
