package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/kindharness/config"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

func TestCopyInstallConfig(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "copy")
	write := func(rel, text string) {
		t.Helper()
		path := filepath.Join(src, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("rbac/permission-matrix.yaml", "apiVersion: v1\n")
	write("crd/bases/example.yaml", "kind: CustomResourceDefinition\n")
	if err := copyInstallConfig(src, dst); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"rbac/permission-matrix.yaml", "crd/bases/example.yaml"} {
		got, err := os.ReadFile(filepath.Join(dst, rel))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join(src, rel))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s differs", rel)
		}
	}
	if err := os.Symlink(filepath.Join(src, "rbac/permission-matrix.yaml"), filepath.Join(src, "linked.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := copyInstallConfig(src, filepath.Join(t.TempDir(), "reject")); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestImageLoadDrillKind(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "kind-real")
	if err := os.WriteFile(real, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" >> \""+dir+"/args\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, "kind-drill")
	if err := writeImageLoadDrillKind(wrapper, real); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(wrapper, "load", "docker-image", "ref", "--name", "c").CombinedOutput(); err == nil || !bytes.Contains(out, []byte("forced direct")) {
		t.Fatalf("direct drill = %v, %s", err, out)
	}
	archive := filepath.Join(dir, "image.tar")
	if err := os.WriteFile(archive, []byte("valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(wrapper, "load", "image-archive", archive, "--name", "c").CombinedOutput(); err != nil {
		t.Fatalf("archive delegate: %v, %s", err, out)
	}
	got, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "drill-corrupted-archive" {
		t.Fatalf("archive = %q", got)
	}
}

func TestCheckRuntimeRoot(t *testing.T) {
	if err := checkRuntimeRoot(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(t.TempDir(), "broken")
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), broken); err != nil {
		t.Fatal(err)
	}
	if err := checkRuntimeRoot(broken); err == nil {
		t.Fatal("broken runtime root accepted")
	}
	unwritable := t.TempDir()
	if err := os.Chmod(unwritable, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := checkRuntimeRoot(unwritable); err == nil {
		t.Fatal("unwritable runtime root accepted")
	}
	if err := os.Chmod(unwritable, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestRunDeletionPropagationSpec(t *testing.T) {
	spec := runDeletionPropagationSpec()
	attrs := spec.ResourceAttributes
	if spec.User != controllerUser || len(spec.Groups) != 1 || spec.Groups[0] != "system:masters" || attrs == nil || attrs.Verb != "delete" || attrs.Group != "batch" || attrs.Resource != "jobs" || attrs.Namespace != managedNamespace {
		t.Fatalf("run-deletion SAR = %+v", spec)
	}
}

func TestValidateAdmissionObjects(t *testing.T) {
	document := `kind: ValidatingAdmissionPolicy
metadata:
  name: p
spec:
  failurePolicy: Fail
  matchConstraints:
    matchPolicy: Equivalent
    namespaceSelector: {}
    objectSelector: {}
    resourceRules:
    - resources: [pods]
      scope: '*'
`
	object := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(document), &object.Object); err != nil {
		t.Fatal(err)
	}
	if err := validateAdmissionObjects([]*unstructured.Unstructured{object}); err != nil {
		t.Fatal(err)
	}
	unstructured.RemoveNestedField(object.Object, "spec", "matchConstraints", "matchPolicy")
	if err := validateAdmissionObjects([]*unstructured.Unstructured{object}); err == nil {
		t.Fatal("omission-shaped admission input accepted")
	}
}

func TestCreateValidatesCompletionBeforeMutation(t *testing.T) {
	root := t.TempDir()
	write := func(rel, text string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("controller/go.mod", "")
	// One wrong row: the active list is incomplete.
	write("controller/kindharness/config/completion-rows.yaml", `schemaVersion: kimera-kindharness/completion-rows/v1
activeRows:
  - token-usability-boundary
`)
	pins, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	// Fails fast if a mutation runs before validation.
	pins.KindBinary.ReleaseURL = "http://127.0.0.1:1/"
	a := &app{root: root, pins: pins, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	err = runCreate(context.Background(), a, []string{"-cluster-name", "kimera-it-00000000"})
	if err == nil || !strings.Contains(err.Error(), "validate completion manifest") {
		t.Fatalf("create error = %v, want completion validation failure", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, harnesskit.RuntimeBase)); statErr == nil {
		t.Fatal("runtime directory created before completion validation")
	}
}
