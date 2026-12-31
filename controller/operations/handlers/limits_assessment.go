package handlers

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

// LimitsAssessmentHandler counts the workload template containers of one target namespace that
// lack a CPU or memory limit. It is nil-object controller-direct and writes no target object.
type LimitsAssessmentHandler struct {
	client kubernetes.Interface
}

func NewLimitsAssessmentHandler(client kubernetes.Interface) *LimitsAssessmentHandler {
	return &LimitsAssessmentHandler{client: client}
}

func (h *LimitsAssessmentHandler) Prepare(_ context.Context, _ operations.Invocation) (operations.Preparation, error) {
	return operations.Preparation{}, nil
}

func (h *LimitsAssessmentHandler) Observe(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.Observation, error) {
	return operations.Observation{Disposition: operations.ObservationAbsent}, nil
}

func (h *LimitsAssessmentHandler) Cleanup(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.CleanupResult, error) {
	return operations.CleanupResult{Absent: true}, nil
}

func (h *LimitsAssessmentHandler) Execute(ctx context.Context, operation operations.PreparedOperation) (operations.Execution, error) {
	namespace := operation.Invocation.Target.Name
	templates, refs, state := listPodTemplates(ctx, h.client, namespace)
	var total, withoutLimits int64
	for _, template := range templates {
		for _, container := range template.Spec.Containers {
			total++
			if missingLimit(container) {
				withoutLimits++
			}
		}
	}
	return operations.Execution{Facts: []operations.FactInput{
		countFact("containers_total", state, total, refs),
		countFact("containers_without_limits", state, withoutLimits, refs),
	}}, nil
}

// listPodTemplates returns the pod templates of the deployments, statefulsets and daemonsets in
// the namespace, the sorted list references and the merged call state. A failed leg degrades
// the state and no partial list is returned as observed.
func listPodTemplates(ctx context.Context, client kubernetes.Interface, namespace string) ([]corev1.PodTemplateSpec, []string, operationassert.FactState) {
	var templates []corev1.PodTemplateSpec
	var refs []string
	state := operationassert.FactObserved
	measure := func(resource string, list func() error) {
		call := listCall{reference: "k8s:list/apps/v1/" + resource + "/ns/" + namespace}
		err := list()
		switch {
		case err == nil:
		case apierrors.IsForbidden(err):
			call.forbidden = true
		default:
			call.failed = true
		}
		refs = append(refs, call.reference)
		state = mergeFailureState(state, call.state())
	}
	measure("deployments", func() error {
		list, err := client.AppsV1().Deployments(namespace).List(ctx, listOptions())
		if err == nil {
			for _, item := range list.Items {
				templates = append(templates, item.Spec.Template)
			}
		}
		return err
	})
	measure("statefulsets", func() error {
		list, err := client.AppsV1().StatefulSets(namespace).List(ctx, listOptions())
		if err == nil {
			for _, item := range list.Items {
				templates = append(templates, item.Spec.Template)
			}
		}
		return err
	})
	measure("daemonsets", func() error {
		list, err := client.AppsV1().DaemonSets(namespace).List(ctx, listOptions())
		if err == nil {
			for _, item := range list.Items {
				templates = append(templates, item.Spec.Template)
			}
		}
		return err
	})
	if state != operationassert.FactObserved {
		templates = nil
	}
	return templates, sortedRefs(refs), state
}

// missingLimit reports a container that does not declare both a CPU and a memory limit.
func missingLimit(container corev1.Container) bool {
	_, hasCPU := container.Resources.Limits[corev1.ResourceCPU]
	_, hasMemory := container.Resources.Limits[corev1.ResourceMemory]
	return !hasCPU || !hasMemory
}
