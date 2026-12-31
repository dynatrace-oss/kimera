package handlers

import (
	"context"

	"k8s.io/client-go/kubernetes"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

// HostNamespaceAssessmentHandler counts the workloads of one target namespace whose pod template
// shares the host PID, network or IPC namespace. It is nil-object controller-direct and writes no target object.
type HostNamespaceAssessmentHandler struct {
	client kubernetes.Interface
}

func NewHostNamespaceAssessmentHandler(client kubernetes.Interface) *HostNamespaceAssessmentHandler {
	return &HostNamespaceAssessmentHandler{client: client}
}

func (h *HostNamespaceAssessmentHandler) Prepare(_ context.Context, _ operations.Invocation) (operations.Preparation, error) {
	return operations.Preparation{}, nil
}

func (h *HostNamespaceAssessmentHandler) Observe(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.Observation, error) {
	return operations.Observation{Disposition: operations.ObservationAbsent}, nil
}

func (h *HostNamespaceAssessmentHandler) Cleanup(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.CleanupResult, error) {
	return operations.CleanupResult{Absent: true}, nil
}

func (h *HostNamespaceAssessmentHandler) Execute(ctx context.Context, operation operations.PreparedOperation) (operations.Execution, error) {
	namespace := operation.Invocation.Target.Name
	templates, refs, state := listPodTemplates(ctx, h.client, namespace)
	var hostPID, hostNetwork, hostIPC int64
	for _, template := range templates {
		if template.Spec.HostPID {
			hostPID++
		}
		if template.Spec.HostNetwork {
			hostNetwork++
		}
		if template.Spec.HostIPC {
			hostIPC++
		}
	}
	return operations.Execution{Facts: []operations.FactInput{
		countFact("host_pid_pod_count", state, hostPID, refs),
		countFact("host_network_pod_count", state, hostNetwork, refs),
		countFact("host_ipc_pod_count", state, hostIPC, refs),
	}}, nil
}
