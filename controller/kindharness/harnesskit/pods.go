package harnesskit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// FixtureNamespace hosts unlabeled fixtures; it is never deleted so pod events persist.
const FixtureNamespace = "kimera-it-fixtures"

// Harness-started pod roles.
const (
	RoleOperator = "operator"
	RoleFixture  = "fixture"
)

// Resources are the small requests and limits every harness container declares.
func Resources() corev1.ResourceRequirements {
	list := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("32Mi")}
	return corev1.ResourceRequirements{Requests: list.DeepCopy(), Limits: list.DeepCopy()}
}

// ProbePod is the compliant scaffolding pod shape.
func ProbePod(namespace, name, image string, args ...string) *corev1.Pod {
	deadline, no, yes := int64(600), false, true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: corev1.PodSpec{
			RestartPolicy:                corev1.RestartPolicyNever,
			ActiveDeadlineSeconds:        &deadline,
			AutomountServiceAccountToken: &no,
			SecurityContext:              &corev1.PodSecurityContext{RunAsNonRoot: &yes, SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
			Containers: []corev1.Container{{
				Name: "probe", Image: image, Args: args, ImagePullPolicy: corev1.PullNever, Resources: Resources(),
				SecurityContext: &corev1.SecurityContext{ReadOnlyRootFilesystem: &yes, AllowPrivilegeEscalation: &no, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}},
			}},
		},
	}
}

// EnsureNamespace creates a namespace if it is absent.
func EnsureNamespace(ctx context.Context, clients *Clients, name string) error {
	_, err := clients.Kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create namespace %s: %w", name, err)
	}
	return nil
}

// RecordPod adds one harness-started pod to the zero-registry-egress membership.
func (r Runtime) RecordPod(pod *corev1.Pod, role string) error {
	entry := HarnessPod{Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID), Role: role}
	return r.UpdateState(func(s *State) error {
		if !slices.Contains(s.HarnessPods, entry) {
			s.HarnessPods = append(s.HarnessPods, entry)
		}
		return nil
	})
}

// CreatePod submits a pod and records its membership from the returned object.
func (r Runtime) CreatePod(ctx context.Context, clients *Clients, pod *corev1.Pod) (*corev1.Pod, error) {
	created, err := clients.Kube.CoreV1().Pods(pod.Namespace).Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		return nil, fmt.Errorf("create pod %s/%s: %w", pod.Namespace, pod.Name, err)
	}
	return created, r.RecordPod(created, RoleFixture)
}

// WaitPod polls a pod until done reports true.
func WaitPod(ctx context.Context, clients *Clients, namespace, name string, bound time.Duration, done func(*corev1.Pod) bool) (*corev1.Pod, error) {
	var last *corev1.Pod
	err := Poll(ctx, bound, time.Second, func(ctx context.Context) (bool, error) {
		pod, err := clients.Kube.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return false, err
		}
		last = pod
		return done(pod), nil
	})
	if err != nil && last != nil {
		err = fmt.Errorf("pod %s/%s phase %s statuses %+v: %w", namespace, name, last.Status.Phase, last.Status.ContainerStatuses, err)
	}
	return last, err
}

// Succeeded is a WaitPod condition.
func Succeeded(pod *corev1.Pod) bool { return pod.Status.Phase == corev1.PodSucceeded }

// Finished reports a terminal phase.
func Finished(pod *corev1.Pod) bool {
	return pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed
}

// Ready reports the Ready condition.
func Ready(pod *corev1.Pod) bool {
	return slices.ContainsFunc(pod.Status.Conditions, func(c corev1.PodCondition) bool {
		return c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue
	})
}

// PodLogs reads the single container log.
func PodLogs(ctx context.Context, clients *Clients, namespace, name string) (string, error) {
	stream, err := clients.Kube.CoreV1().Pods(namespace).GetLogs(name, &corev1.PodLogOptions{}).Stream(ctx)
	if err != nil {
		return "", fmt.Errorf("read logs %s/%s: %w", namespace, name, err)
	}
	data, readErr := io.ReadAll(stream)
	return string(data), errors.Join(readErr, stream.Close())
}

// PullEvidence classifies one pod's image events.
type PullEvidence struct {
	AlreadyPresent int      `json:"alreadyPresent"`
	Violations     []string `json:"violations"`
}

// ImageEvidence lists the pod's events and applies the message-aware pull oracle.
func ImageEvidence(ctx context.Context, clients *Clients, namespace, name, uid string) (PullEvidence, error) {
	events, err := clients.Kube.CoreV1().Events(namespace).List(ctx, metav1.ListOptions{FieldSelector: "involvedObject.kind=Pod,involvedObject.name=" + name + ",involvedObject.uid=" + uid})
	if err != nil {
		return PullEvidence{}, fmt.Errorf("list events of %s/%s: %w", namespace, name, err)
	}
	return ClassifyPullEvents(events.Items), nil
}

// ClassifyPullEvents rejects any pull attempt or pull error.
func ClassifyPullEvents(events []corev1.Event) PullEvidence {
	evidence := PullEvidence{Violations: []string{}}
	for _, event := range events {
		switch {
		case event.Reason == "Pulling" || strings.Contains(event.Message, "Successfully pulled") || strings.Contains(event.Message, "ErrImagePull") || strings.Contains(event.Message, "ErrImageNeverPull") || event.Reason == "ErrImageNeverPull":
			evidence.Violations = append(evidence.Violations, event.Reason+": "+event.Message)
		case event.Reason == "Pulled" && strings.Contains(event.Message, "already present"):
			evidence.AlreadyPresent++
		}
	}
	return evidence
}
