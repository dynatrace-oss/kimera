package harnesskit

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

// testActivationInstallationSeamContract uses synthetic object names; product names come from the operator registry.
func testActivationInstallationSeamContract(t *testing.T) {
	input := syntheticActivationInstallInput()
	if err := ValidateActivationInstallShape(input); err != nil {
		t.Errorf("synthetic complete inventory rejected: %v", err)
	} else if err := ValidateActivationInstallInput(input); !errors.Is(err, ErrActivationInputAbsent) {
		t.Errorf("synthetic input did not fail closed as absent product input: %v", err)
	}

	dropBoth := func(input *ActivationInstallInput, kinds ...string) {
		input.ExpectedObjects = dropActivationKinds(input.ExpectedObjects, kinds...)
		input.ObservedObjects = dropActivationKinds(input.ObservedObjects, kinds...)
	}
	cases := map[string]func(*ActivationInstallInput){
		"missing workload":        func(input *ActivationInstallInput) { dropBoth(input, "Deployment") },
		"missing service account": func(input *ActivationInstallInput) { dropBoth(input, "ServiceAccount") },
		"missing service":         func(input *ActivationInstallInput) { dropBoth(input, "Service") },
		"missing certificate":     func(input *ActivationInstallInput) { dropBoth(input, "Certificate") },
		"missing webhook":         func(input *ActivationInstallInput) { dropBoth(input, "ValidatingWebhookConfiguration") },
		"missing read rbac":       func(input *ActivationInstallInput) { dropBoth(input, "Role", "RoleBinding") },
		"observed service missing": func(input *ActivationInstallInput) {
			input.ObservedObjects = dropActivationKinds(input.ObservedObjects, "Service")
		},
		"unknown extra object": func(input *ActivationInstallInput) {
			input.ObservedObjects = append(input.ObservedObjects, "ConfigMap/synthetic/unexpected")
		},
		"webhook with UPDATE": func(input *ActivationInstallInput) {
			input.WebhookOperations = []string{"CREATE", "UPDATE"}
		},
		"webhook with wildcard": func(input *ActivationInstallInput) {
			input.WebhookOperations = []string{"*"}
		},
		"webhook without operations": func(input *ActivationInstallInput) {
			input.WebhookOperations = nil
		},
		"live preflight": func(input *ActivationInstallInput) {
			input.PreflightMode = "live"
		},
		"empty preflight": func(input *ActivationInstallInput) {
			input.PreflightMode = ""
		},
		"persisted dry-run object": func(input *ActivationInstallInput) {
			input.PersistedDryRunObjects = []string{"Deployment/synthetic/synthetic-activation"}
		},
	}
	for name, mutate := range cases {
		fixture := syntheticActivationInstallInput()
		mutate(&fixture)
		if err := ValidateActivationInstallShape(fixture); err == nil {
			t.Errorf("%s passed shape validation", name)
		}
		if err := ValidateActivationInstallInput(fixture); err == nil || errors.Is(err, ErrActivationInputAbsent) {
			t.Errorf("%s was not rejected before the product-input absence gate", name)
		}
	}

	empty := ActivationInstallInput{}
	if err := ValidateActivationInstallShape(empty); err == nil {
		t.Error("empty input passed shape validation")
	}
	if err := ValidateActivationInstallInput(empty); err == nil || errors.Is(err, ErrActivationInputAbsent) {
		t.Errorf("empty input was not rejected before the product-input absence gate: %v", err)
	}

	source, err := os.ReadFile("activationinstall.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"exec.Command", "kubectl", "kind load", "os.WriteFile", "os.Remove"} {
		if strings.Contains(string(source), forbidden) {
			t.Errorf("activation installation validation source contains mutation path %q", forbidden)
		}
	}
}

// syntheticActivationObjects returns kind/namespace/name keys; "_" marks cluster scope.
func syntheticActivationObjects() []string {
	return []string{
		"Deployment/synthetic/synthetic-activation",
		"ServiceAccount/synthetic/synthetic-activation",
		"Service/synthetic/synthetic-activation",
		"Certificate/synthetic/synthetic-activation-tls",
		"ValidatingWebhookConfiguration/_/synthetic-activation",
		"Role/synthetic/synthetic-activation-read",
		"RoleBinding/synthetic/synthetic-activation-read",
	}
}

func syntheticActivationInstallInput() ActivationInstallInput {
	return ActivationInstallInput{
		ExpectedObjects:   syntheticActivationObjects(),
		ObservedObjects:   syntheticActivationObjects(),
		WebhookOperations: []string{"CREATE"},
		PreflightMode:     "dry-run-only",
	}
}

func dropActivationKinds(objects []string, kinds ...string) []string {
	out := []string{}
	for _, object := range objects {
		kind, _, _ := strings.Cut(object, "/")
		if !slices.Contains(kinds, kind) {
			out = append(out, object)
		}
	}
	return out
}
