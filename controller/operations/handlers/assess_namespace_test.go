package handlers

import (
	"context"
	"errors"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

const testInvocationDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func registryEntry(t *testing.T, operationType string) operations.Entry {
	t.Helper()
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range document.Entries {
		if entry.OperationType == operationType {
			return entry
		}
	}
	t.Fatalf("entry %q absent from the embedded registry", operationType)
	return operations.Entry{}
}

func namespaceInvocation(entry operations.Entry, namespace string) operations.Invocation {
	return operations.Invocation{
		Entry:            entry,
		Parameters:       map[string]any{},
		Target:           operations.CanonicalTarget{Kind: "namespace", Name: namespace, UID: "11111111-1111-4111-8111-111111111111"},
		InvocationDigest: testInvocationDigest,
		RunName:          "run-test",
		RunUID:           "22222222-2222-4222-8222-222222222222",
		OperationID:      "33333333-3333-4333-8333-333333333333",
		Namespaces:       []operations.NamespaceIdentity{{Name: namespace, UID: "11111111-1111-4111-8111-111111111111"}},
	}
}

func prepared(t *testing.T, handler operations.Handler, invocation operations.Invocation) operations.PreparedOperation {
	t.Helper()
	preparation, err := handler.Prepare(context.Background(), invocation)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if preparation.Object != nil {
		t.Fatal("nil-object operation returned a preparation object")
	}
	return operations.PreparedOperation{Invocation: invocation, Object: preparation.Object}
}

func factByKey(t *testing.T, facts []operations.FactInput, key string) operations.FactInput {
	t.Helper()
	for _, fact := range facts {
		if fact.Key == key {
			return fact
		}
	}
	t.Fatalf("fact %q absent", key)
	return operations.FactInput{}
}

func seedObjects(namespace string) []runtime.Object {
	return []runtime.Object{
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "dep-a", Namespace: namespace}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "dep-b", Namespace: namespace}},
		&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "sts-a", Namespace: namespace}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "ds-a", Namespace: namespace}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc-a", Namespace: namespace}},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "np-a", Namespace: namespace}},
	}
}

func TestAssessNamespaceAllSuccessCountsAndReferences(t *testing.T) {
	namespace := "unguard"
	clientset := fake.NewClientset(seedObjects(namespace)...)
	handler := NewAssessNamespaceHandler(clientset)
	invocation := namespaceInvocation(registryEntry(t, "assess_namespace"), namespace)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	workload := factByKey(t, execution.Facts, "workload_count")
	if workload.State != operationassert.FactObserved || workload.Value != int64(4) {
		t.Fatalf("workload_count %+v, want observed 4", workload)
	}
	wantWorkloadRefs := []string{
		"k8s:list/apps/v1/daemonsets/ns/unguard",
		"k8s:list/apps/v1/deployments/ns/unguard",
		"k8s:list/apps/v1/statefulsets/ns/unguard",
	}
	if !slices.Equal(workload.EvidenceRefs, wantWorkloadRefs) {
		t.Fatalf("workload_count refs %v, want %v", workload.EvidenceRefs, wantWorkloadRefs)
	}
	service := factByKey(t, execution.Facts, "service_count")
	if service.State != operationassert.FactObserved || service.Value != int64(1) {
		t.Fatalf("service_count %+v, want observed 1", service)
	}
	if !slices.Equal(service.EvidenceRefs, []string{"k8s:list/core/v1/services/ns/unguard"}) {
		t.Fatalf("service_count refs %v", service.EvidenceRefs)
	}
	networkPolicy := factByKey(t, execution.Facts, "network_policy_count")
	if networkPolicy.State != operationassert.FactObserved || networkPolicy.Value != int64(1) {
		t.Fatalf("network_policy_count %+v, want observed 1", networkPolicy)
	}
	if !slices.Equal(networkPolicy.EvidenceRefs, []string{"k8s:list/networking.k8s.io/v1/networkpolicies/ns/unguard"}) {
		t.Fatalf("network_policy_count refs %v", networkPolicy.EvidenceRefs)
	}
	inventory := factByKey(t, execution.Facts, "inventory_error_count")
	if inventory.State != operationassert.FactObserved || inventory.Value != int64(0) {
		t.Fatalf("inventory_error_count %+v, want observed 0", inventory)
	}
	wantInventoryRefs := []string{
		"fact:derived/" + testInvocationDigest,
		"k8s:list/apps/v1/daemonsets/ns/unguard",
		"k8s:list/apps/v1/deployments/ns/unguard",
		"k8s:list/apps/v1/statefulsets/ns/unguard",
		"k8s:list/core/v1/services/ns/unguard",
		"k8s:list/networking.k8s.io/v1/networkpolicies/ns/unguard",
	}
	if !slices.Equal(inventory.EvidenceRefs, wantInventoryRefs) {
		t.Fatalf("inventory_error_count refs %v, want %v", inventory.EvidenceRefs, wantInventoryRefs)
	}
	if inventory.Source != "derived" || workload.Source != "kubernetes_api" {
		t.Fatalf("provenance inventory=%q workload=%q", inventory.Source, workload.Source)
	}
}

func TestAssessNamespaceAssertionIntegration(t *testing.T) {
	namespace := "unguard"
	clientset := fake.NewClientset(seedObjects(namespace)...)
	handler := NewAssessNamespaceHandler(clientset)
	entry := registryEntry(t, "assess_namespace")
	invocation := namespaceInvocation(entry, namespace)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	output, err := operations.BuildOutput(entry, testInvocationDigest, execution.Facts)
	if err != nil {
		t.Fatalf("build output: %v", err)
	}
	assertions := map[string]string{}
	for _, assertion := range output.Document.Assertions {
		assertions[assertion.ID] = assertion.Result
	}
	if assertions["namespace_assessed"] != "PASS" || assertions["workload_observed"] != "PASS" {
		t.Fatalf("assertions %+v, want both PASS", assertions)
	}
}

func TestAssessNamespaceForbiddenListFactState(t *testing.T) {
	namespace := "unguard"
	clientset := fake.NewClientset(seedObjects(namespace)...)
	clientset.PrependReactor("list", "services", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, forbiddenError("services", namespace)
	})
	handler := NewAssessNamespaceHandler(clientset)
	invocation := namespaceInvocation(registryEntry(t, "assess_namespace"), namespace)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if service := factByKey(t, execution.Facts, "service_count"); service.State != operationassert.FactUnavailable {
		t.Fatalf("service_count state %q, want unavailable", service.State)
	}
	// Fact independence: the failing services call never contaminates any other fact.
	if workload := factByKey(t, execution.Facts, "workload_count"); workload.State != operationassert.FactObserved || workload.Value != int64(4) {
		t.Fatalf("workload_count %+v, want observed 4 independent of the services failure", workload)
	}
	if np := factByKey(t, execution.Facts, "network_policy_count"); np.State != operationassert.FactObserved || np.Value != int64(1) {
		t.Fatalf("network_policy_count %+v, want observed 1 independent of the services failure", np)
	}
	if inventory := factByKey(t, execution.Facts, "inventory_error_count"); inventory.State != operationassert.FactUnavailable {
		t.Fatalf("inventory_error_count state %q, want unavailable", inventory.State)
	}
}

func TestAssessNamespaceAPIErrorFactState(t *testing.T) {
	namespace := "unguard"
	clientset := fake.NewClientset(seedObjects(namespace)...)
	clientset.PrependReactor("list", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})
	handler := NewAssessNamespaceHandler(clientset)
	invocation := namespaceInvocation(registryEntry(t, "assess_namespace"), namespace)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if np := factByKey(t, execution.Facts, "network_policy_count"); np.State != operationassert.FactError {
		t.Fatalf("network_policy_count state %q, want error", np.State)
	}
	if inventory := factByKey(t, execution.Facts, "inventory_error_count"); inventory.State != operationassert.FactError {
		t.Fatalf("inventory_error_count state %q, want error", inventory.State)
	}
}

func TestAssessNamespaceMixedFailurePrecedence(t *testing.T) {
	namespace := "unguard"
	clientset := fake.NewClientset(seedObjects(namespace)...)
	clientset.PrependReactor("list", "services", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, forbiddenError("services", namespace)
	})
	clientset.PrependReactor("list", "networkpolicies", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})
	handler := NewAssessNamespaceHandler(clientset)
	invocation := namespaceInvocation(registryEntry(t, "assess_namespace"), namespace)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	// Non-403 error takes precedence over 403 unavailability in mixed dependencies.
	if inventory := factByKey(t, execution.Facts, "inventory_error_count"); inventory.State != operationassert.FactError {
		t.Fatalf("inventory_error_count state %q, want error under mixed failure precedence", inventory.State)
	}
}

func TestAssessNamespacePartialListNeverObserved(t *testing.T) {
	namespace := "unguard"
	clientset := fake.NewClientset(seedObjects(namespace)...)
	clientset.PrependReactor("list", "daemonsets", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("etcd timeout")
	})
	handler := NewAssessNamespaceHandler(clientset)
	invocation := namespaceInvocation(registryEntry(t, "assess_namespace"), namespace)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	// Deployments and statefulsets succeed, but the daemonset failure means the workload
	// count can never serialize a partial count as observed.
	if workload := factByKey(t, execution.Facts, "workload_count"); workload.State != operationassert.FactError {
		t.Fatalf("workload_count state %q, want error — partial counts are never observed", workload.State)
	}
}

func TestAssessNamespaceZeroWorkloadIsObservedFail(t *testing.T) {
	namespace := "unguard"
	clientset := fake.NewClientset()
	handler := NewAssessNamespaceHandler(clientset)
	entry := registryEntry(t, "assess_namespace")
	invocation := namespaceInvocation(entry, namespace)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	workload := factByKey(t, execution.Facts, "workload_count")
	if workload.State != operationassert.FactObserved || workload.Value != int64(0) {
		t.Fatalf("workload_count %+v, want observed 0 — zero is evidence, not unavailability", workload)
	}
	output, err := operations.BuildOutput(entry, testInvocationDigest, execution.Facts)
	if err != nil {
		t.Fatalf("build output: %v", err)
	}
	for _, assertion := range output.Document.Assertions {
		if assertion.ID == "workload_observed" && assertion.Result != "FAIL" {
			t.Fatalf("workload_observed %s, want FAIL for zero workloads", assertion.Result)
		}
		if assertion.ID == "namespace_assessed" && assertion.Result != "PASS" {
			t.Fatalf("namespace_assessed %s, want PASS — the inventory itself succeeded", assertion.Result)
		}
	}
}
