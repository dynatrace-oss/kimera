// Package handlers carries the concrete registry-v1 operation handlers. Handlers consume
// decoded typed input through the operations SDK and never import runexec.
package handlers

import (
	"context"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

// AssessNamespaceHandler measures the bounded workload, service and NetworkPolicy inventory
// of one target namespace. It is nil-object controller-direct and writes no target object.
type AssessNamespaceHandler struct {
	client kubernetes.Interface
}

func NewAssessNamespaceHandler(client kubernetes.Interface) *AssessNamespaceHandler {
	return &AssessNamespaceHandler{client: client}
}

func (h *AssessNamespaceHandler) Prepare(_ context.Context, _ operations.Invocation) (operations.Preparation, error) {
	return operations.Preparation{}, nil
}

func (h *AssessNamespaceHandler) Observe(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.Observation, error) {
	return operations.Observation{Disposition: operations.ObservationAbsent}, nil
}

func (h *AssessNamespaceHandler) Cleanup(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.CleanupResult, error) {
	return operations.CleanupResult{Absent: true}, nil
}

// listCall is one inventory measurement leg: the reference template binding, the counted
// length and the classified call outcome.
type listCall struct {
	reference string
	count     int
	forbidden bool
	failed    bool
}

func (c listCall) state() operationassert.FactState {
	switch {
	case c.failed:
		return operationassert.FactError
	case c.forbidden:
		return operationassert.FactUnavailable
	default:
		return operationassert.FactObserved
	}
}

func (h *AssessNamespaceHandler) Execute(ctx context.Context, operation operations.PreparedOperation) (operations.Execution, error) {
	namespace := operation.Invocation.Target.Name
	digest := operation.Invocation.InvocationDigest
	calls := map[string]listCall{}
	measure := func(key, group, version, resource string, list func() (int, error)) {
		call := listCall{reference: "k8s:list/" + group + "/" + version + "/" + resource + "/ns/" + namespace}
		count, err := list()
		switch {
		case err == nil:
			call.count = count
		case apierrors.IsForbidden(err):
			call.forbidden = true
		default:
			call.failed = true
		}
		calls[key] = call
	}
	measure("deployments", "apps", "v1", "deployments", func() (int, error) {
		list, err := h.client.AppsV1().Deployments(namespace).List(ctx, listOptions())
		if err != nil {
			return 0, err
		}
		return len(list.Items), nil
	})
	measure("statefulsets", "apps", "v1", "statefulsets", func() (int, error) {
		list, err := h.client.AppsV1().StatefulSets(namespace).List(ctx, listOptions())
		if err != nil {
			return 0, err
		}
		return len(list.Items), nil
	})
	measure("daemonsets", "apps", "v1", "daemonsets", func() (int, error) {
		list, err := h.client.AppsV1().DaemonSets(namespace).List(ctx, listOptions())
		if err != nil {
			return 0, err
		}
		return len(list.Items), nil
	})
	measure("services", "core", "v1", "services", func() (int, error) {
		list, err := h.client.CoreV1().Services(namespace).List(ctx, listOptions())
		if err != nil {
			return 0, err
		}
		return len(list.Items), nil
	})
	measure("networkpolicies", "networking.k8s.io", "v1", "networkpolicies", func() (int, error) {
		list, err := h.client.NetworkingV1().NetworkPolicies(namespace).List(ctx, listOptions())
		if err != nil {
			return 0, err
		}
		return len(list.Items), nil
	})

	workloadRefs := sortedRefs([]string{calls["daemonsets"].reference, calls["deployments"].reference, calls["statefulsets"].reference})
	workloadState := operationassert.FactObserved
	workloadCount := int64(0)
	for _, key := range []string{"deployments", "statefulsets", "daemonsets"} {
		call := calls[key]
		if call.state() != operationassert.FactObserved {
			workloadState = mergeFailureState(workloadState, call.state())
		} else {
			workloadCount += int64(call.count)
		}
	}
	// A partial count is never emitted as observed: any failed dependency degrades the fact.
	if workloadState != operationassert.FactObserved {
		workloadCount = 0
	}

	inventoryState := operationassert.FactObserved
	for _, call := range calls {
		inventoryState = mergeFailureState(inventoryState, call.state())
	}

	facts := []operations.FactInput{
		countFact("workload_count", workloadState, workloadCount, workloadRefs),
		countFact("service_count", calls["services"].state(), int64(calls["services"].count), []string{calls["services"].reference}),
		countFact("network_policy_count", calls["networkpolicies"].state(), int64(calls["networkpolicies"].count), []string{calls["networkpolicies"].reference}),
	}
	inventoryRefs := sortedRefs([]string{
		calls["daemonsets"].reference, calls["deployments"].reference, calls["statefulsets"].reference,
		calls["services"].reference, calls["networkpolicies"].reference,
	})
	if inventoryState == operationassert.FactObserved {
		// Observed exactly when all five calls succeed; the value is zero by construction.
		inventoryRefs = append([]string{"fact:derived/" + digest}, inventoryRefs...)
	}
	facts = append(facts, operations.FactInput{
		Key:          "inventory_error_count",
		State:        inventoryState,
		Source:       "derived",
		Value:        observedInt(inventoryState, 0),
		EvidenceRefs: inventoryRefs,
	})
	return operations.Execution{Facts: facts}, nil
}

// mergeFailureState implements mixed-dependency precedence: non-403 error outranks 403
// unavailability, and either outranks observed.
func mergeFailureState(current, next operationassert.FactState) operationassert.FactState {
	if current == operationassert.FactError || next == operationassert.FactError {
		return operationassert.FactError
	}
	if current == operationassert.FactUnavailable || next == operationassert.FactUnavailable {
		return operationassert.FactUnavailable
	}
	return operationassert.FactObserved
}

func countFact(key string, state operationassert.FactState, count int64, refs []string) operations.FactInput {
	return operations.FactInput{
		Key:          key,
		State:        state,
		Source:       "kubernetes_api",
		Value:        observedInt(state, count),
		EvidenceRefs: refs,
	}
}

func observedInt(state operationassert.FactState, value int64) any {
	if state != operationassert.FactObserved {
		return nil
	}
	return value
}
