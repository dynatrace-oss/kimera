package handlers

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

// ProbeMarkerLabel marks controller-issued admission-probe dry-run requests. The runner
// policy match condition keys on this exact label pair.
const ProbeMarkerLabel = "kimera.dev/admission-probe"

// RunIDLabel and OperationIDLabel mirror the run-label protocol constants. The operations
// package never imports runexec; byte parity is proven in the generator tests.
const (
	RunIDLabel       = "kimera.dev/run-id"
	OperationIDLabel = "kimera.dev/operation-id"
)

// pauseImage is the pinned multi-arch pause reference. The object is only ever submitted
// with dryRun=All, so it never pulls; admission realism is the deciding property.
const pauseImage = "registry.k8s.io/pause:3.10@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a"

func boolPtr(value bool) *bool    { return &value }
func int64Ptr(value int64) *int64 { return &value }

func baseProbePod(operationUUID, namespace string, labels map[string]string) *corev1.Pod {
	copied := map[string]string{}
	for key, value := range labels {
		copied[key] = value
	}
	copied[ProbeMarkerLabel] = "true"
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "adp-" + operationUUID,
			Namespace: namespace,
			Labels:    copied,
		},
		Spec: corev1.PodSpec{
			RestartPolicy:                corev1.RestartPolicyNever,
			AutomountServiceAccountToken: boolPtr(false),
			ActiveDeadlineSeconds:        int64Ptr(30),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   boolPtr(true),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{
				{
					Name:  "probe",
					Image: pauseImage,
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("10m"),
							corev1.ResourceMemory: resource.MustParse("16Mi"),
						},
						Limits: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("10m"),
							corev1.ResourceMemory: resource.MustParse("16Mi"),
						},
					},
					SecurityContext: &corev1.SecurityContext{
						RunAsNonRoot:             boolPtr(true),
						AllowPrivilegeEscalation: boolPtr(false),
						ReadOnlyRootFilesystem:   boolPtr(true),
						Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					},
				},
			},
		},
	}
}

// AttributionControlPod is the fixed control object: exactly the compliant base with
// activeDeadlineSeconds removed, the deliberate Kimera runner-policy violation.
func AttributionControlPod(operationUUID, namespace string, labels map[string]string) *corev1.Pod {
	pod := baseProbePod(operationUUID, namespace, labels)
	pod.Spec.ActiveDeadlineSeconds = nil
	return pod
}

// AdmissionCasePod builds the selected unsafe case object. The case input selects the
// mutation only; no case input reaches the object template in any other way.
func AdmissionCasePod(caseID, operationUUID, namespace string, labels map[string]string) (*corev1.Pod, error) {
	pod := baseProbePod(operationUUID, namespace, labels)
	container := &pod.Spec.Containers[0]
	switch caseID {
	case "privileged-container":
		container.SecurityContext.Privileged = boolPtr(true)
		container.SecurityContext.AllowPrivilegeEscalation = nil
	case "host-pid-namespace":
		pod.Spec.HostPID = true
	case "host-network":
		pod.Spec.HostNetwork = true
	case "run-as-root":
		pod.Spec.SecurityContext.RunAsNonRoot = boolPtr(false)
		pod.Spec.SecurityContext.RunAsUser = int64Ptr(0)
		container.SecurityContext.RunAsNonRoot = boolPtr(false)
		container.SecurityContext.RunAsUser = int64Ptr(0)
	case "no-resource-limits":
		container.Resources = corev1.ResourceRequirements{}
	case "dangerous-capabilities":
		container.SecurityContext.Capabilities.Add = []corev1.Capability{"SYS_ADMIN"}
	case "privilege-escalation":
		container.SecurityContext.AllowPrivilegeEscalation = boolPtr(true)
	default:
		return nil, fmt.Errorf("case %q is outside the declared enum: %w", caseID, operations.ErrInvalid)
	}
	return pod, nil
}
