package transferfixture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/sandbox"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

const (
	// UnguardNamespace is the managed namespace used by every transferred row.
	UnguardNamespace = "unguard"
	// AccountTokenPath is the projected service-account token path inspected inside the probe.
	AccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
)

// ServiceAccountClasses returns the runner class to ServiceAccount binding used by the fixtures.
func ServiceAccountClasses() map[string]string {
	return map[string]string{
		"api-observer":       "kimera-runner-api-observer",
		"connectivity-probe": "kimera-runner-connectivity-probe",
	}
}

// ClusterClients carries the two identities and runtime recorder needed by the transferred fixtures.
type ClusterClients struct {
	Admin      *harnesskit.Clients
	Controller *harnesskit.Clients
	Runtime    harnesskit.Runtime
}

// NewJobSpec builds the production-shaped Job input used by the transferred primitive rows.
func NewJobSpec(class, image, runUID, operationID string) runexec.JobSpec {
	return runexec.JobSpec{
		Namespace: UnguardNamespace, RunUID: runUID, OperationID: operationID, ServiceAccountClass: class, Image: image,
		Profile: sandbox.Profile{Class: sandbox.ExecutorFixedProbe, Entrypoint: "probe", TimeoutSeconds: 120}, Resources: harnesskit.Resources(),
		ActiveDeadlineSeconds: 120, TTLSecondsAfterFinished: 3600,
	}
}

// BuildJob builds a Job through the production runexec machine.
func BuildJob(spec runexec.JobSpec) (*batchv1.Job, error) {
	job, err := runexec.NewJobMachine(nil, nil, ServiceAccountClasses()).BuildJob(spec)
	if err != nil {
		return nil, fmt.Errorf("build transferred job: %w", err)
	}
	return job, nil
}

// VerifyProbeGrant proves that the controller identity can create batch Jobs in unguard.
func VerifyProbeGrant(ctx context.Context, admin *harnesskit.Clients) error {
	review, err := admin.Kube.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
		User: harnesskit.ControllerUser, ResourceAttributes: &authorizationv1.ResourceAttributes{Verb: "create", Group: "batch", Resource: "jobs", Namespace: UnguardNamespace},
	}}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("check controller batch/jobs grant: %w", err)
	}
	if !review.Status.Allowed {
		return errors.New("controller has no batch/jobs grant")
	}
	return nil
}

// RunJob submits a production-shaped Job as the controller identity and waits for its pod.
func RunJob(ctx context.Context, clients ClusterClients, spec runexec.JobSpec) (*batchv1.Job, *corev1.Pod, string, error) {
	if err := VerifyProbeGrant(ctx, clients.Admin); err != nil {
		return nil, nil, "", err
	}
	job, err := BuildJob(spec)
	if err != nil {
		return nil, nil, "", err
	}
	created, err := clients.Controller.Kube.BatchV1().Jobs(UnguardNamespace).Create(ctx, job, metav1.CreateOptions{})
	if err != nil {
		return nil, nil, "", fmt.Errorf("submit controller-identity job: %w", err)
	}
	if err := harnesskit.Poll(ctx, 90*time.Second, time.Second, func(ctx context.Context) (bool, error) {
		done, err := clients.Admin.Kube.BatchV1().Jobs(UnguardNamespace).Get(ctx, created.Name, metav1.GetOptions{})
		if err != nil {
			return false, fmt.Errorf("get transferred job: %w", err)
		}
		if done.Status.Succeeded+done.Status.Failed == 0 {
			return false, errors.New("job not finished")
		}
		created = done
		return true, nil
	}); err != nil {
		return nil, nil, "", fmt.Errorf("wait for transferred job: %w", err)
	}
	pods, err := listJobPods(ctx, clients.Admin, created)
	if err != nil {
		return nil, nil, "", err
	}
	if err := recordJobPods(pods, clients.Runtime); err != nil {
		return nil, nil, "", err
	}
	if len(pods) != 1 {
		return nil, nil, "", fmt.Errorf("want exactly one job pod, got %d", len(pods))
	}
	pod := &pods[0]
	logs, err := harnesskit.PodLogs(ctx, clients.Admin, UnguardNamespace, pod.Name)
	if err != nil {
		return nil, nil, "", fmt.Errorf("read transferred job log: %w", err)
	}
	return created, pod, logs, nil
}

func listJobPods(ctx context.Context, clients *harnesskit.Clients, job *batchv1.Job) ([]corev1.Pod, error) {
	pods, err := clients.Kube.CoreV1().Pods(job.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods for job %s/%s: %w", job.Namespace, job.Name, err)
	}
	children := make([]corev1.Pod, 0, 1)
	for i := range pods.Items {
		pod := &pods.Items[i]
		if slices.ContainsFunc(pod.OwnerReferences, func(ref metav1.OwnerReference) bool {
			return ref.APIVersion == batchv1.SchemeGroupVersion.String() && ref.Kind == "Job" && ref.Name == job.Name && ref.UID == job.UID
		}) {
			children = append(children, *pod)
		}
	}
	return children, nil
}

func observeJobPods(ctx context.Context, clients *harnesskit.Clients, job *batchv1.Job, bound time.Duration) ([]corev1.Pod, error) {
	children := []corev1.Pod{}
	if err := harnesskit.Poll(ctx, bound, time.Second, func(ctx context.Context) (bool, error) {
		var err error
		children, err = listJobPods(ctx, clients, job)
		if err != nil {
			return false, err
		}
		return len(children) > 0, nil
	}); err != nil {
		return nil, fmt.Errorf("observe child pods for job %s/%s: %w", job.Namespace, job.Name, err)
	}
	return children, nil
}

func recordJobPods(pods []corev1.Pod, runtime harnesskit.Runtime) error {
	errs := []error{}
	for i := range pods {
		if err := runtime.RecordPod(&pods[i], harnesskit.RoleFixture); err != nil {
			errs = append(errs, fmt.Errorf("record job pod %s/%s: %w", pods[i].Namespace, pods[i].Name, err))
		}
	}
	return errors.Join(errs...)
}

// RunJobCompletionFixture executes the transferred Job-completion row body.
func RunJobCompletionFixture(ctx context.Context, clients ClusterClients, spec runexec.JobSpec) error {
	job, pod, _, err := RunJob(ctx, clients, spec)
	if err != nil {
		return err
	}
	return ValidateJobCompletion(job, pod)
}

// RunPodLogFixture executes the transferred controller-identity pod-log row body.
func RunPodLogFixture(ctx context.Context, clients ClusterClients, spec runexec.JobSpec) error {
	_, pod, _, err := RunJob(ctx, clients, spec)
	if err != nil {
		return err
	}
	logs, err := harnesskit.PodLogs(ctx, clients.Controller, UnguardNamespace, pod.Name)
	if err != nil {
		return fmt.Errorf("read controller-identity pod log: %w", err)
	}
	return ValidatePodLog(logs)
}

// RunProjectedTokenClaimsFixture executes the transferred projected-token row body.
func RunProjectedTokenClaimsFixture(ctx context.Context, clients ClusterClients, spec runexec.JobSpec) error {
	_, pod, logs, err := RunJob(ctx, clients, spec)
	if err != nil {
		return err
	}
	claims, err := DecodeTokenClaims(logs)
	if err != nil {
		return err
	}
	account, err := clients.Admin.Kube.CoreV1().ServiceAccounts(UnguardNamespace).Get(ctx, "kimera-runner-api-observer", metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get api-observer service account: %w", err)
	}
	return ValidateProjectedTokenClaims(claims, pod, account)
}

// RunZeroAPITokenFixture executes the transferred zero-API token-absence row body.
func RunZeroAPITokenFixture(ctx context.Context, clients ClusterClients, spec runexec.JobSpec) error {
	_, pod, _, err := RunJob(ctx, clients, spec)
	if err != nil {
		return err
	}
	return ValidateZeroAPITokenAbsence(pod)
}

// ValidateJobCompletion checks the transferred Job-completion oracle.
func ValidateJobCompletion(job *batchv1.Job, pod *corev1.Pod) error {
	complete := slices.ContainsFunc(job.Status.Conditions, func(condition batchv1.JobCondition) bool {
		return condition.Type == batchv1.JobComplete && condition.Status == corev1.ConditionTrue
	})
	if !complete || job.Status.Succeeded != 1 || pod.Status.Phase != corev1.PodSucceeded {
		return fmt.Errorf("job status %+v pod phase %s", job.Status, pod.Status.Phase)
	}
	return nil
}

// ValidatePodLog checks the exact result line of the transferred pod-log row.
func ValidatePodLog(logs string) error {
	if logs != "kimera-result-line\n" {
		return fmt.Errorf("log %q", logs)
	}
	return nil
}

// TokenClaims is the non-secret claims projection emitted by the probe.
type TokenClaims struct {
	Audience           []string `json:"aud"`
	Issuer             string   `json:"iss"`
	Subject            string   `json:"sub"`
	NotBefore          int64    `json:"nbf"`
	IssuedAt           int64    `json:"iat"`
	Expiry             int64    `json:"exp"`
	JTIPresent         bool     `json:"jtiPresent"`
	Namespace          string   `json:"namespace"`
	ServiceAccountName string   `json:"serviceAccountName"`
	ServiceAccountUID  string   `json:"serviceAccountUID"`
	PodName            string   `json:"podName"`
	PodUID             string   `json:"podUID"`
	NodeName           string   `json:"nodeName"`
	WarnAfter          int64    `json:"warnAfter"`
}

// DecodeTokenClaims parses probe output without exposing the token itself.
func DecodeTokenClaims(logs string) (*TokenClaims, error) {
	claims := &TokenClaims{}
	if err := json.Unmarshal([]byte(logs), claims); err != nil {
		return nil, fmt.Errorf("decode token claims: %w", err)
	}
	return claims, nil
}

// ValidateProjectedTokenClaims checks the exact projected-token oracle.
func ValidateProjectedTokenClaims(claims *TokenClaims, pod *corev1.Pod, account *corev1.ServiceAccount) error {
	const issuer = "https://kubernetes.default.svc.cluster.local"
	switch {
	case !slices.Equal(claims.Audience, []string{issuer}) || claims.Issuer != issuer,
		claims.Subject != "system:serviceaccount:unguard:kimera-runner-api-observer",
		claims.NotBefore != claims.IssuedAt || claims.Expiry-claims.IssuedAt != 31536000 || claims.WarnAfter-claims.IssuedAt != 3607,
		!claims.JTIPresent || claims.Namespace != UnguardNamespace || claims.ServiceAccountName != account.Name || claims.ServiceAccountUID != string(account.UID),
		claims.PodName != pod.Name || claims.PodUID != string(pod.UID) || claims.NodeName != pod.Spec.NodeName:
		return fmt.Errorf("claims %+v", claims)
	}
	if !slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.Projected != nil }) {
		return errors.New("no projected volume on the pod")
	}
	return nil
}

// ValidateZeroAPITokenAbsence checks the file-absent exit of the zero-API class.
func ValidateZeroAPITokenAbsence(pod *corev1.Pod) error {
	statuses := pod.Status.ContainerStatuses
	if len(statuses) != 1 || statuses[0].State.Terminated == nil || statuses[0].State.Terminated.ExitCode != 3 {
		return fmt.Errorf("want file-absent exit, got %+v", statuses)
	}
	return nil
}
