package harnesskit

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrActivationInputAbsent fails every activation gate until the reviewed product input exists.
var ErrActivationInputAbsent = errors.New("reviewed activation input absent")

// ActivationPreflightDryRunOnly is the only preflight mode accepted before installation.
const ActivationPreflightDryRunOnly = "dry-run-only"

// ActivationInstallInput holds object keys as "kind/namespace/name"; "_" marks cluster scope.
type ActivationInstallInput struct {
	ExpectedObjects        []string
	ObservedObjects        []string
	WebhookOperations      []string
	PreflightMode          string
	PersistedDryRunObjects []string
}

// ValidateActivationInstallShape validates shape only; it is not product-input acceptance.
func ValidateActivationInstallShape(input ActivationInstallInput) error {
	expected, err := activationObjectSet("expected", input.ExpectedObjects)
	if err != nil {
		return err
	}
	observed, err := activationObjectSet("observed", input.ObservedObjects)
	if err != nil {
		return err
	}
	if err := validateActivationRequiredKinds(expected); err != nil {
		return err
	}
	if !slices.Equal(expected, observed) {
		return fmt.Errorf("observed activation objects %v do not equal expected %v", observed, expected)
	}
	if len(input.WebhookOperations) == 0 {
		return errors.New("validating webhook declares no operations")
	}
	for _, op := range input.WebhookOperations {
		if op != "CREATE" {
			return fmt.Errorf("validating webhook operation %q is not CREATE", op)
		}
	}
	if input.PreflightMode != ActivationPreflightDryRunOnly {
		return fmt.Errorf("activation preflight mode %q is not %q", input.PreflightMode, ActivationPreflightDryRunOnly)
	}
	if len(input.PersistedDryRunObjects) > 0 {
		return fmt.Errorf("activation preflight found %d persisted dry-run objects", len(input.PersistedDryRunObjects))
	}
	return nil
}

// ValidateActivationInstallInput is the fail-closed activation gate.
func ValidateActivationInstallInput(input ActivationInstallInput) error {
	if err := ValidateActivationInstallShape(input); err != nil {
		return err
	}
	return fmt.Errorf("%w: no product input is accepted before mutation", ErrActivationInputAbsent)
}

func activationObjectSet(label string, objects []string) ([]string, error) {
	if len(objects) == 0 {
		return nil, fmt.Errorf("%s activation inventory is empty", label)
	}
	out := slices.Clone(objects)
	slices.Sort(out)
	for i, object := range out {
		parts := strings.Split(object, "/")
		if len(parts) != 3 || slices.Contains(parts, "") || strings.ContainsAny(object, " \t\n\r") {
			return nil, fmt.Errorf("%s activation object %q is not kind/namespace/name", label, object)
		}
		if i > 0 && out[i-1] == object {
			return nil, fmt.Errorf("%s activation object %q is duplicated", label, object)
		}
	}
	return out, nil
}

// validateActivationRequiredKinds requires the workload, ServiceAccount, Service, certificate
// contract, webhook, and read RBAC (a role plus its binding).
func validateActivationRequiredKinds(objects []string) error {
	kinds := map[string]bool{}
	for _, object := range objects {
		kind, _, _ := strings.Cut(object, "/")
		kinds[kind] = true
	}
	for _, kind := range []string{"Deployment", "ServiceAccount", "Service", "Certificate", "ValidatingWebhookConfiguration"} {
		if !kinds[kind] {
			return fmt.Errorf("activation inventory lacks required kind %s", kind)
		}
	}
	if !kinds["Role"] && !kinds["ClusterRole"] {
		return errors.New("activation inventory lacks read role")
	}
	if !kinds["RoleBinding"] && !kinds["ClusterRoleBinding"] {
		return errors.New("activation inventory lacks read role binding")
	}
	return nil
}
