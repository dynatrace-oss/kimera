package rbacgen

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Generate renders every artifact of the matrix into the controller tree. controllerDir is
// the controller module root; docPath the human document output. Stale generated files are
// removed first so a matrix row removal never leaves an orphan artifact behind. ClusterRole
// manifests are not written here: they are controller-gen output from the generated marker
// packages, emitted by the go-generate shell loop right after this generator runs.
func Generate(matrixPath, controllerDir, docPath string) error {
	matrix, err := ParseMatrix(matrixPath)
	if err != nil {
		return err
	}
	rbacDir := filepath.Join(controllerDir, "config", "rbac")
	admissionDir := filepath.Join(controllerDir, "config", "admission")
	markersDir := filepath.Join(controllerDir, "internal", "rbacmarkers")
	for _, dir := range []string{rbacDir, admissionDir, markersDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	if err := cleanGenerated(rbacDir, "permission-matrix.yaml"); err != nil {
		return err
	}
	if err := cleanGenerated(admissionDir, ""); err != nil {
		return err
	}
	if err := os.RemoveAll(markersDir); err != nil {
		return fmt.Errorf("clean %s: %w", markersDir, err)
	}
	if err := os.MkdirAll(markersDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", markersDir, err)
	}

	roles := markerRoles(matrix)
	for _, role := range roles {
		dir := filepath.Join(markersDir, role.Package)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "doc.go"), []byte(role.Source), 0o644); err != nil {
			return fmt.Errorf("write markers %s: %w", role.RoleName, err)
		}
	}
	if err := os.WriteFile(filepath.Join(rbacDir, "generated-roles.txt"), []byte(rolesManifest(roles)), 0o644); err != nil {
		return fmt.Errorf("write generated-roles.txt: %w", err)
	}

	artifacts, err := dedupeArtifacts(renderIdentityArtifacts(matrix))
	if err != nil {
		return err
	}
	for _, artifact := range artifacts {
		raw, err := marshalArtifact(artifact)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(rbacDir, artifact.File), raw, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", artifact.File, err)
		}
	}
	admission, err := dedupeArtifacts(renderAdmissionArtifacts(matrix))
	if err != nil {
		return err
	}
	for _, artifact := range admission {
		raw, err := marshalArtifact(artifact)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(admissionDir, artifact.File), raw, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", artifact.File, err)
		}
	}
	if err := os.WriteFile(docPath, []byte(RenderDoc(matrix)), 0o644); err != nil {
		return fmt.Errorf("write doc %s: %w", docPath, err)
	}
	return nil
}

// cleanGenerated removes every .yaml file in dir except the named keeper, so regeneration
// never accumulates stale artifacts. Non-YAML files (generated-roles.txt) are regenerated
// unconditionally by their writers.
func cleanGenerated(dir, keep string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read %s: %w", dir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") || entry.Name() == keep {
			continue
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
			return fmt.Errorf("remove stale %s/%s: %w", dir, entry.Name(), err)
		}
	}
	return nil
}
