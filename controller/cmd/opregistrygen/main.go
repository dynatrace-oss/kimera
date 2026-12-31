// opregistrygen generates the operation-registry admission artifacts from the immutable
// embedded executable registry and the permission matrix. Matrix parity is proven before
// any artifact is written: missing declared verbs, undeclared extra verbs on the
// operation surface, runner-class and posture mismatches and any operationoutputs grant
// outside the evidence channel all fail generation closed.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dynatrace-oss/kimera/controller/internal/rbacgen"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: opregistrygen <permission-matrix.yaml> <controller-dir>")
		os.Exit(2)
	}
	if err := generate(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "opregistrygen:", err)
		os.Exit(1)
	}
}

func generate(matrixPath, controllerDir string) error {
	doc, err := operations.LoadEmbedded()
	if err != nil {
		return fmt.Errorf("load embedded registry: %w", err)
	}
	matrix, err := rbacgen.ParseMatrix(matrixPath)
	if err != nil {
		return err
	}
	if errs := checkParity(doc, matrix); len(errs) > 0 {
		out := "matrix parity failed:"
		for _, err := range errs {
			out += "\n  " + err.Error()
		}
		return errors.New(out)
	}
	policyRaw, bindingRaw, err := renderPolicyArtifacts(doc)
	if err != nil {
		return err
	}
	admissionDir := filepath.Join(controllerDir, "config", "admission")
	if err := os.MkdirAll(admissionDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", admissionDir, err)
	}
	policyFile := "validatingadmissionpolicy-" + RegistryPolicyName + ".yaml"
	bindingFile := "validatingadmissionpolicybinding-" + RegistryPolicyName + ".yaml"
	for file, raw := range map[string][]byte{policyFile: policyRaw, bindingFile: bindingRaw} {
		if err := os.WriteFile(filepath.Join(admissionDir, file), raw, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", file, err)
		}
	}
	return nil
}
