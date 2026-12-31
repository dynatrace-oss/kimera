package harnesskit

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
)

// TerminationMessageSource identifies which Pod-status termination state supplied the message.
type TerminationMessageSource string

const (
	TerminationMessageCurrent TerminationMessageSource = "current"
)

// TerminationMessageEvidence is one non-secret product-probe result read from Pod status.
type TerminationMessageEvidence struct {
	Namespace string
	Name      string
	UID       string
	Container string
	Message   string
	Source    TerminationMessageSource
}

// ReadProbeTerminationMessage reads a completed probe container message from Pod status.
func ReadProbeTerminationMessage(pod *corev1.Pod, containerName string) (TerminationMessageEvidence, error) {
	if pod == nil {
		return TerminationMessageEvidence{}, fmt.Errorf("probe pod status is absent")
	}
	if containerName == "" {
		return TerminationMessageEvidence{}, fmt.Errorf("probe container name is empty")
	}
	if pod.Namespace == "" || pod.Name == "" || pod.UID == "" {
		return TerminationMessageEvidence{}, fmt.Errorf("probe pod identity is incomplete")
	}
	if pod.Status.Phase != corev1.PodSucceeded && pod.Status.Phase != corev1.PodFailed {
		return TerminationMessageEvidence{}, fmt.Errorf("probe pod %s/%s is not terminal: %s", pod.Namespace, pod.Name, pod.Status.Phase)
	}

	matches := []corev1.ContainerStatus{}
	for _, status := range pod.Status.ContainerStatuses {
		if status.Name == containerName {
			matches = append(matches, status)
		}
	}
	if len(matches) != 1 {
		return TerminationMessageEvidence{}, fmt.Errorf("want exactly one status for probe container %q, got %d", containerName, len(matches))
	}
	status := matches[0]
	if containerStateMemberCount(status.State) != 1 || status.State.Terminated == nil {
		return TerminationMessageEvidence{}, fmt.Errorf("probe container %q current state is not exactly terminated", containerName)
	}
	lastMembers := containerStateMemberCount(status.LastTerminationState)
	if lastMembers > 1 || (lastMembers == 1 && status.LastTerminationState.Terminated == nil) {
		return TerminationMessageEvidence{}, fmt.Errorf("probe container %q last state is not exactly one terminated member", containerName)
	}
	current, last := status.State.Terminated, status.LastTerminationState.Terminated
	if last != nil && current.Message != last.Message {
		return TerminationMessageEvidence{}, fmt.Errorf("probe container %q has contradictory termination messages", containerName)
	}
	if current.Message == "" {
		return TerminationMessageEvidence{}, fmt.Errorf("probe container %q has no termination message", containerName)
	}
	if current.FinishedAt.IsZero() {
		return TerminationMessageEvidence{}, fmt.Errorf("probe container %q has no termination finish time", containerName)
	}
	return TerminationMessageEvidence{
		Namespace: pod.Namespace,
		Name:      pod.Name,
		UID:       string(pod.UID),
		Container: containerName,
		Message:   current.Message,
		Source:    TerminationMessageCurrent,
	}, nil
}

func containerStateMemberCount(state corev1.ContainerState) int {
	members := 0
	if state.Waiting != nil {
		members++
	}
	if state.Running != nil {
		members++
	}
	if state.Terminated != nil {
		members++
	}
	return members
}
