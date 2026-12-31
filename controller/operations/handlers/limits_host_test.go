package handlers

import (
	"context"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

func assessmentInvocation(namespace string) operations.Invocation {
	return namespaceInvocation(operations.Entry{}, namespace)
}

func limitsDeployment(name, namespace string, limits corev1.ResourceList) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{
			Spec: corev1.PodSpec{Containers: []corev1.Container{{
				Name:      name,
				Resources: corev1.ResourceRequirements{Limits: limits},
			}}},
		}},
	}
}

func workloadRefs(namespace string) []string {
	return []string{
		"k8s:list/apps/v1/daemonsets/ns/" + namespace,
		"k8s:list/apps/v1/deployments/ns/" + namespace,
		"k8s:list/apps/v1/statefulsets/ns/" + namespace,
	}
}

func TestLimitsAssessmentFlagsMissingLimits(t *testing.T) {
	namespace := "unguard"
	full := corev1.ResourceList{
		corev1.ResourceCPU:    resource.MustParse("100m"),
		corev1.ResourceMemory: resource.MustParse("128Mi"),
	}
	cpuOnly := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m")}
	clientset := fake.NewClientset(
		limitsDeployment("limited", namespace, full),
		limitsDeployment("bare", namespace, nil),
		limitsDeployment("cpu-only", namespace, cpuOnly),
	)
	handler := NewLimitsAssessmentHandler(clientset)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, assessmentInvocation(namespace)))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	total := factByKey(t, execution.Facts, "containers_total")
	if total.State != operationassert.FactObserved || total.Value != int64(3) {
		t.Fatalf("containers_total %+v, want observed 3", total)
	}
	missing := factByKey(t, execution.Facts, "containers_without_limits")
	if missing.State != operationassert.FactObserved || missing.Value != int64(2) {
		t.Fatalf("containers_without_limits %+v, want observed 2 (bare and cpu-only)", missing)
	}
	wantRefs := workloadRefs(namespace)
	if !slices.Equal(missing.EvidenceRefs, wantRefs) {
		t.Fatalf("containers_without_limits refs %v, want %v", missing.EvidenceRefs, wantRefs)
	}
	if missing.Source != "kubernetes_api" {
		t.Fatalf("containers_without_limits source %q, want kubernetes_api", missing.Source)
	}
}

func TestLimitsAssessmentForbiddenIsUnavailable(t *testing.T) {
	namespace := "unguard"
	clientset := fake.NewClientset(limitsDeployment("limited", namespace, nil))
	clientset.PrependReactor("list", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, forbiddenError("deployments", namespace)
	})
	handler := NewLimitsAssessmentHandler(clientset)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, assessmentInvocation(namespace)))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	for _, key := range []string{"containers_total", "containers_without_limits"} {
		fact := factByKey(t, execution.Facts, key)
		if fact.State != operationassert.FactUnavailable {
			t.Fatalf("%s state %q, want unavailable on 403", key, fact.State)
		}
		if fact.Value != nil {
			t.Fatalf("%s value %v, want nil when unavailable", key, fact.Value)
		}
	}
}

func TestHostNamespaceAssessmentFlagsHostPIDNetworkIPC(t *testing.T) {
	namespace := "unguard"
	hostPID := limitsDeployment("host-pid", namespace, nil)
	hostPID.Spec.Template.Spec.HostPID = true
	hostNetIPC := limitsDeployment("host-net-ipc", namespace, nil)
	hostNetIPC.Spec.Template.Spec.HostNetwork = true
	hostNetIPC.Spec.Template.Spec.HostIPC = true
	clean := limitsDeployment("clean", namespace, nil)
	clientset := fake.NewClientset(hostPID, hostNetIPC, clean)
	handler := NewHostNamespaceAssessmentHandler(clientset)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, assessmentInvocation(namespace)))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	wantCounts := map[string]int64{
		"host_pid_pod_count":     1,
		"host_network_pod_count": 1,
		"host_ipc_pod_count":     1,
	}
	for key, want := range wantCounts {
		fact := factByKey(t, execution.Facts, key)
		if fact.State != operationassert.FactObserved || fact.Value != want {
			t.Fatalf("%s %+v, want observed %d", key, fact, want)
		}
		if fact.Source != "kubernetes_api" {
			t.Fatalf("%s source %q, want kubernetes_api", key, fact.Source)
		}
	}
}
