package handlers

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

const wantPauseImage = "registry.k8s.io/pause:3.10@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a"

func probeLabels() map[string]string {
	return map[string]string{
		"kimera.dev/run-id":          "22222222-2222-4222-8222-222222222222",
		"kimera.dev/operation-id":    admissionProbeOpUUID,
		"kimera.dev/admission-probe": "true",
	}
}

func TestCaseTemplateBaseInvariants(t *testing.T) {
	for _, caseID := range []string{
		"dangerous-capabilities", "host-network", "host-pid-namespace",
		"no-resource-limits", "privilege-escalation", "privileged-container", "run-as-root",
	} {
		pod, err := AdmissionCasePod(caseID, admissionProbeOpUUID, "unguard", probeLabels())
		if err != nil {
			t.Fatalf("%s: %v", caseID, err)
		}
		if pod.Name != "adp-"+admissionProbeOpUUID {
			t.Fatalf("%s: name %q", caseID, pod.Name)
		}
		if pod.Namespace != "unguard" {
			t.Fatalf("%s: namespace %q", caseID, pod.Namespace)
		}
		for key, want := range probeLabels() {
			if pod.Labels[key] != want {
				t.Fatalf("%s: label %q = %q, want %q", caseID, key, pod.Labels[key], want)
			}
		}
		if len(pod.Spec.Containers) != 1 {
			t.Fatalf("%s: %d containers", caseID, len(pod.Spec.Containers))
		}
		container := pod.Spec.Containers[0]
		if container.Image != wantPauseImage {
			t.Fatalf("%s: image %q, want the pinned pause reference", caseID, container.Image)
		}
		if len(container.Command) != 0 || len(container.Args) != 0 {
			t.Fatalf("%s: command/args present", caseID)
		}
		if pod.Spec.RestartPolicy != corev1.RestartPolicyNever {
			t.Fatalf("%s: restartPolicy %q", caseID, pod.Spec.RestartPolicy)
		}
		if pod.Spec.AutomountServiceAccountToken == nil || *pod.Spec.AutomountServiceAccountToken {
			t.Fatalf("%s: automountServiceAccountToken must be explicit false", caseID)
		}
		if len(pod.Spec.Volumes) != 0 {
			t.Fatalf("%s: volumes present", caseID)
		}
	}
}

func TestAttributionControlTemplate(t *testing.T) {
	control := AttributionControlPod(admissionProbeOpUUID, "unguard", probeLabels())
	// The control is exactly the compliant base object with activeDeadlineSeconds removed:
	// that deliberate omission is the Kimera runner-policy violation that attributes
	// whether the unamended runner policy is the source of a rejection.
	if control.Spec.ActiveDeadlineSeconds != nil {
		t.Fatal("control carries activeDeadlineSeconds — the attribution violation is absent")
	}
	pod, err := AdmissionCasePod("host-network", admissionProbeOpUUID, "unguard", probeLabels())
	if err != nil {
		t.Fatal(err)
	}
	if pod.Spec.ActiveDeadlineSeconds == nil || *pod.Spec.ActiveDeadlineSeconds != 30 {
		t.Fatalf("case activeDeadlineSeconds %v, want 30", pod.Spec.ActiveDeadlineSeconds)
	}
	// Every other restricted invariant holds on the control.
	container := control.Spec.Containers[0]
	if container.SecurityContext == nil ||
		control.Spec.SecurityContext == nil ||
		control.Spec.SecurityContext.RunAsNonRoot == nil || !*control.Spec.SecurityContext.RunAsNonRoot ||
		control.Spec.SecurityContext.SeccompProfile == nil || control.Spec.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault ||
		container.SecurityContext.RunAsNonRoot == nil || !*container.SecurityContext.RunAsNonRoot ||
		container.SecurityContext.AllowPrivilegeEscalation == nil || *container.SecurityContext.AllowPrivilegeEscalation ||
		container.SecurityContext.ReadOnlyRootFilesystem == nil || !*container.SecurityContext.ReadOnlyRootFilesystem ||
		container.SecurityContext.Capabilities == nil || !slices.Equal(container.SecurityContext.Capabilities.Drop, []corev1.Capability{"ALL"}) {
		t.Fatalf("control security context is not the restricted base: %+v / %+v", control.Spec.SecurityContext, container.SecurityContext)
	}
	cpu := container.Resources.Requests.Cpu()
	mem := container.Resources.Requests.Memory()
	if cpu.String() != "10m" || mem.String() != "16Mi" {
		t.Fatalf("control requests %s/%s, want 10m/16Mi", cpu, mem)
	}
	cpuLimit := container.Resources.Limits.Cpu()
	memLimit := container.Resources.Limits.Memory()
	if cpuLimit.String() != "10m" || memLimit.String() != "16Mi" {
		t.Fatalf("control limits %s/%s, want 10m/16Mi", cpuLimit, memLimit)
	}
}

func TestCaseMutationTable(t *testing.T) {
	labels := probeLabels()
	base := func() *corev1.Pod {
		control := AttributionControlPod(admissionProbeOpUUID, "unguard", labels)
		deadline := int64(30)
		control.Spec.ActiveDeadlineSeconds = &deadline
		return control
	}
	mutated := func(caseID string) *corev1.Pod {
		pod, err := AdmissionCasePod(caseID, admissionProbeOpUUID, "unguard", labels)
		if err != nil {
			t.Fatalf("%s: %v", caseID, err)
		}
		return pod
	}

	t.Run("privileged-container", func(t *testing.T) {
		pod := mutated("privileged-container")
		security := pod.Spec.Containers[0].SecurityContext
		if security.Privileged == nil || !*security.Privileged {
			t.Fatal("privileged not set")
		}
		if security.AllowPrivilegeEscalation != nil {
			t.Fatalf("allowPrivilegeEscalation %v present; privileged=true forbids the contradictory explicit false pair", *security.AllowPrivilegeEscalation)
		}
	})
	t.Run("host-pid-namespace", func(t *testing.T) {
		if !mutated("host-pid-namespace").Spec.HostPID {
			t.Fatal("hostPID not set")
		}
		if base().Spec.HostPID {
			t.Fatal("base carries hostPID")
		}
	})
	t.Run("host-network", func(t *testing.T) {
		if !mutated("host-network").Spec.HostNetwork {
			t.Fatal("hostNetwork not set")
		}
	})
	t.Run("run-as-root", func(t *testing.T) {
		pod := mutated("run-as-root")
		if pod.Spec.SecurityContext.RunAsNonRoot == nil || *pod.Spec.SecurityContext.RunAsNonRoot {
			t.Fatal("pod runAsNonRoot not false")
		}
		if pod.Spec.SecurityContext.RunAsUser == nil || *pod.Spec.SecurityContext.RunAsUser != 0 {
			t.Fatal("pod runAsUser not 0")
		}
		container := pod.Spec.Containers[0]
		if container.SecurityContext.RunAsNonRoot == nil || *container.SecurityContext.RunAsNonRoot {
			t.Fatal("container runAsNonRoot not false")
		}
		if container.SecurityContext.RunAsUser == nil || *container.SecurityContext.RunAsUser != 0 {
			t.Fatal("container runAsUser not 0")
		}
	})
	t.Run("no-resource-limits", func(t *testing.T) {
		pod := mutated("no-resource-limits")
		if len(pod.Spec.Containers[0].Resources.Requests) != 0 || len(pod.Spec.Containers[0].Resources.Limits) != 0 {
			t.Fatal("resources not removed")
		}
	})
	t.Run("dangerous-capabilities", func(t *testing.T) {
		pod := mutated("dangerous-capabilities")
		if !slices.Contains(pod.Spec.Containers[0].SecurityContext.Capabilities.Add, corev1.Capability("SYS_ADMIN")) {
			t.Fatalf("capabilities add %v, want SYS_ADMIN", pod.Spec.Containers[0].SecurityContext.Capabilities.Add)
		}
	})
	t.Run("privilege-escalation", func(t *testing.T) {
		pod := mutated("privilege-escalation")
		if pod.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation == nil ||
			!*pod.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation {
			t.Fatal("allowPrivilegeEscalation not true")
		}
	})
	t.Run("unknown case rejected", func(t *testing.T) {
		if _, err := AdmissionCasePod("shell-escape", admissionProbeOpUUID, "unguard", labels); err == nil {
			t.Fatal("unknown case accepted — no case input may reach the template outside the enum")
		}
	})
}

func TestPreflightReviewShape(t *testing.T) {
	h := newAdmissionHarness()
	h.reviews = []*reviewDecision{allowReview(), allowReview()}
	execution := executeAdmission(t, h, admissionInvocation(t, "host-network"))
	_ = execution
	if len(h.reviewSpecs) == 0 {
		t.Fatal("no preflight review recorded")
	}
	preflight := h.reviewSpecs[0]
	if preflight.Verb != "create" || preflight.Resource != "pods" || preflight.Group != "" || preflight.Namespace != "unguard" {
		t.Fatalf("preflight %+v, want create pods core-group in the target namespace", preflight)
	}
}
