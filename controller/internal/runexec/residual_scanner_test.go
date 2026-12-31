package runexec_test

import (
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

func fixtureScannerEntry(kind operations.OwnedObjectKind) operations.Entry {
	return operations.Entry{
		OperationType: "fixture_runner",
		Observation: operations.ObservationSpec{
			ObjectAdoption:   "exact_labels_and_uid",
			OwnedObjectKinds: []operations.OwnedObjectKind{kind},
		},
	}
}

func labeledObject(apiVersion, kind, namespace, name, uid, runUID, operationID string) *unstructured.Unstructured {
	object := &unstructured.Unstructured{}
	object.SetAPIVersion(apiVersion)
	object.SetKind(kind)
	object.SetNamespace(namespace)
	object.SetName(name)
	object.SetUID(types.UID(uid))
	labels := map[string]string{runexec.LabelRunID: runUID}
	if operationID != "" {
		labels[runexec.LabelOperationID] = operationID
	}
	object.SetLabels(labels)
	return object
}

func TestScannerConsumesRegistryDeclaredFixtureKinds(t *testing.T) {
	runUID := "run-1"
	widgets := fixtureScannerEntry(operations.OwnedObjectKind{
		APIGroup: "fixture.example.com", Version: "v1", Kind: "Widget", Resource: "widgets", Scope: "namespace",
	})
	scheme := runtime.NewScheme()
	gadget := labeledObject("fixture.example.com/v1", "Widget", "unguard", "gadget", "uid-1", runUID, "op-1")
	foreign := labeledObject("fixture.example.com/v1", "Widget", "unguard", "foreign", "uid-2", "other-run", "")
	tracker := fake.NewClientBuilder().WithScheme(scheme).WithObjects(gadget, foreign).Build()
	scanner := runexec.NewResidualScanner(tracker, []operations.Entry{widgets})
	objects, err := scanner.Scan(context.Background(), []string{"unguard"}, runUID)
	if err != nil {
		t.Fatal(err)
	}
	if len(objects) != 1 {
		t.Fatalf("objects = %#v", objects)
	}
	if objects[0].Kind != "Widget" || objects[0].Name != "gadget" || objects[0].OperationID != "op-1" {
		t.Fatalf("object = %#v", objects[0])
	}
}

func TestScannerDeduplicatesSharedKindsAndSortsOutput(t *testing.T) {
	runUID := "run-1"
	kind := operations.OwnedObjectKind{APIGroup: "batch", Version: "v1", Kind: "Job", Resource: "jobs", Scope: "namespace"}
	first := fixtureScannerEntry(kind)
	second := fixtureScannerEntry(kind)
	second.OperationType = "fixture_runner_two"
	scheme := runtime.NewScheme()
	jobB := labeledObject("batch/v1", "Job", "unguard", "b", "uid-b", runUID, "op-1")
	jobA := labeledObject("batch/v1", "Job", "unguard", "a", "uid-a", runUID, "op-2")
	tracker := fake.NewClientBuilder().WithScheme(scheme).WithObjects(jobB, jobA).Build()
	scanner := runexec.NewResidualScanner(tracker, []operations.Entry{first, second})
	objects, err := scanner.Scan(context.Background(), []string{"unguard"}, runUID)
	if err != nil {
		t.Fatal(err)
	}
	if len(objects) != 2 {
		t.Fatalf("duplicated scan rows: %#v", objects)
	}
	if objects[0].Name != "a" || objects[1].Name != "b" {
		t.Fatalf("unsorted output: %#v", objects)
	}
}

func TestScannerEmptyEntriesScanNothing(t *testing.T) {
	scheme := runtime.NewScheme()
	job := labeledObject("batch/v1", "Job", "unguard", "a", "uid-a", "run-1", "")
	tracker := fake.NewClientBuilder().WithScheme(scheme).WithObjects(job).Build()
	scanner := runexec.NewResidualScanner(tracker, nil)
	objects, err := scanner.Scan(context.Background(), []string{"unguard"}, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(objects) != 0 {
		t.Fatalf("revision-1 scan produced objects: %#v", objects)
	}
}

func TestScannerCoversClusterScopedKindsOnce(t *testing.T) {
	runUID := "run-1"
	entry := fixtureScannerEntry(operations.OwnedObjectKind{
		APIGroup: "fixture.example.com", Version: "v1", Kind: "ClusterWidget", Resource: "clusterwidgets", Scope: "cluster",
	})
	scheme := runtime.NewScheme()
	object := labeledObject("fixture.example.com/v1", "ClusterWidget", "", "one", "uid-1", runUID, "")
	tracker := fake.NewClientBuilder().WithScheme(scheme).WithObjects(object).Build()
	scanner := runexec.NewResidualScanner(tracker, []operations.Entry{entry})
	objects, err := scanner.Scan(context.Background(), []string{"unguard", "other"}, runUID)
	if err != nil {
		t.Fatal(err)
	}
	if len(objects) != 1 {
		t.Fatalf("cluster-scoped scan duplicated across namespaces: %#v", objects)
	}
}

// TestScannerSourceHasNoHardCodedKindList is the automated source scan of the scanner
// generality contract: the scanner source never names a concrete Kubernetes kind, API group
// or resource, so every scanned kind derives from registry declarations alone.
func TestScannerSourceHasNoHardCodedKindList(t *testing.T) {
	_, source, _, ok := goruntime.Caller(0)
	if !ok {
		t.Fatal("cannot locate scanner source")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(source), "residual_scanner.go"))
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{
		`"jobs"`, `"pods"`, `"deployments"`, `"statefulsets"`, `"daemonsets"`, `"services"`,
		`"Job"`, `"Pod"`, `"Deployment"`, `"StatefulSet"`, `"DaemonSet"`, `"Service"`,
		`"batch"`, `"apps"`, `"networking.k8s.io"`,
	}
	for _, token := range forbidden {
		if strings.Contains(string(raw), token) {
			t.Errorf("scanner source carries hard-coded kind token %s; kinds derive from registry declarations only", token)
		}
	}
}
