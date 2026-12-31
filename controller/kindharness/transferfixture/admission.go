package transferfixture

import (
	"context"
	"errors"
	"fmt"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

const (
	// RunnerPolicyPrefix is the policy-identifying prefix emitted by the admission dispatcher.
	RunnerPolicyPrefix = "ValidatingAdmissionPolicy 'kimera-runner-admission.validation.kimera.dev' with binding 'kimera-runner-admission.validation.kimera.dev' denied request: "
	// AuthorshipMessage is the exact admission message expected for the out-of-scope identity case.
	AuthorshipMessage = "only the controller may create or update run-labeled workloads, except that job-controller identities may create or update run-labeled Pods"
)

// AdmissionDenialCase is one policy-denial mutation and its ledger identity.
type AdmissionDenialCase struct {
	LedgerID string
	Message  string
	Mutate   func(*batchv1.Job)
}

// AdmissionDenialCases returns the transferred admission cause table.
func AdmissionDenialCases() []AdmissionDenialCase {
	return []AdmissionDenialCase{
		{
			LedgerID: "runner-service-account", Message: "runner serviceAccountName must name an approved runner ServiceAccount",
			Mutate: func(j *batchv1.Job) { j.Spec.Template.Spec.ServiceAccountName = "default" },
		},
		{
			LedgerID: "image-digest", Message: "container images must be pinned by sha256 digest",
			Mutate: func(j *batchv1.Job) {
				j.Spec.Template.Spec.Containers[0].Image = "docker.io/library/kimera-kind-probe:latest"
			},
		},
		{
			LedgerID: "token-projection", Message: "projected service-account tokens require an operation class with Kubernetes API access",
			Mutate: func(j *batchv1.Job) {
				j.Spec.Template.Spec.Volumes = []corev1.Volume{{Name: "token", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token"}}}}}}}
			},
		},
		{
			LedgerID: "host-namespaces", Message: "host namespaces are not approved",
			Mutate: func(j *batchv1.Job) { j.Spec.Template.Spec.HostNetwork = true },
		},
		{
			LedgerID: "hostpath", Message: "hostPath volumes are not approved",
			Mutate: func(j *batchv1.Job) {
				j.Spec.Template.Spec.Volumes = []corev1.Volume{{Name: "h", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/tmp"}}}}
			},
		},
		{
			LedgerID: "resources", Message: "resource requests and limits are required",
			Mutate: func(j *batchv1.Job) { j.Spec.Template.Spec.Containers[0].Resources = corev1.ResourceRequirements{} },
		},
		{
			LedgerID: "deadline", Message: "activeDeadlineSeconds is required",
			Mutate: func(j *batchv1.Job) { j.Spec.ActiveDeadlineSeconds = nil },
		},
	}
}

// CompliantJob builds the otherwise-compliant transferred admission fixture.
func CompliantJob(spec runexec.JobSpec) (*batchv1.Job, error) {
	return BuildJob(spec)
}

// ValidateDenial checks a 422 whose first cause is exactly the runner policy message.
func ValidateDenial(err error, message string) error {
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		return fmt.Errorf("want admission denial %q, got %v", message, err)
	}
	s := status.Status()
	causes := []string{}
	if s.Details != nil {
		for _, cause := range s.Details.Causes {
			causes = append(causes, cause.Message)
		}
	}
	if s.Code != 422 || s.Reason != metav1.StatusReasonInvalid || len(causes) == 0 || causes[0] != RunnerPolicyPrefix+message {
		return fmt.Errorf("want %q, got code %d reason %s causes %q: %v", message, s.Code, s.Reason, causes, err)
	}
	return nil
}

// DenialExpectation builds the exact ledger entry for one controller-identity denial.
func DenialExpectation(id, jobName, message string) auditcompare.Expectation {
	count := 1
	return auditcompare.Expectation{
		ID: id, Kind: auditcompare.KindExact, MatchType: auditcompare.MatchVAPDenial, Identity: harnesskit.ControllerUser,
		Verb: "create", APIGroup: "batch", Resource: "jobs", Namespace: UnguardNamespace, Name: jobName, Cause: RunnerPolicyPrefix + message, Count: &count,
	}
}

// SubmitDenied ledgers the expected denial, then submits as the controller identity.
func SubmitDenied(ctx context.Context, clients ClusterClients, ledger *auditcompare.LedgerWriter, id string, job *batchv1.Job, message string) error {
	if err := VerifyProbeGrant(ctx, clients.Admin); err != nil {
		return err
	}
	if _, err := ledger.Append(ctx, DenialExpectation(id, job.Name, message)); err != nil {
		return fmt.Errorf("append admission denial expectation: %w", err)
	}
	created, err := clients.Controller.Kube.BatchV1().Jobs(UnguardNamespace).Create(ctx, job, metav1.CreateOptions{})
	if validationErr := ValidateDenial(err, message); validationErr != nil {
		if created != nil {
			return errors.Join(validationErr, DeleteJob(ctx, clients.Admin, created.Name))
		}
		return validationErr
	}
	return nil
}

// SubmitCompliant submits the compliant control, records its child pods and removes it through the admin identity.
func SubmitCompliant(ctx context.Context, clients ClusterClients, job *batchv1.Job) error {
	if err := VerifyProbeGrant(ctx, clients.Admin); err != nil {
		return err
	}
	created, err := clients.Controller.Kube.BatchV1().Jobs(UnguardNamespace).Create(ctx, job, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("compliant controller job rejected: %w", err)
	}
	pods, observeErr := observeJobPods(ctx, clients.Admin, created, 90*time.Second)
	if observeErr == nil {
		observeErr = recordJobPods(pods, clients.Runtime)
	}
	return errors.Join(observeErr, DeleteJob(ctx, clients.Admin, created.Name))
}

// SubmitAuthorshipDenied submits the same shape as the cluster-admin identity and checks authorship denial.
func SubmitAuthorshipDenied(ctx context.Context, admin *harnesskit.Clients, job *batchv1.Job) error {
	created, err := admin.Kube.BatchV1().Jobs(UnguardNamespace).Create(ctx, job, metav1.CreateOptions{})
	if validationErr := ValidateDenial(err, AuthorshipMessage); validationErr != nil {
		if created != nil {
			return errors.Join(validationErr, DeleteJob(ctx, admin, created.Name))
		}
		return validationErr
	}
	return nil
}

// RunAdmissionDenialFixture builds, mutates, ledgers and submits one transferred denial case.
func RunAdmissionDenialFixture(ctx context.Context, clients ClusterClients, ledger *auditcompare.LedgerWriter, spec runexec.JobSpec, admissionCase AdmissionDenialCase) error {
	job, err := CompliantJob(spec)
	if err != nil {
		return err
	}
	admissionCase.Mutate(job)
	return SubmitDenied(ctx, clients, ledger, admissionCase.LedgerID, job, admissionCase.Message)
}

// RunCompliantControlFixture executes the transferred compliant-control row body.
func RunCompliantControlFixture(ctx context.Context, clients ClusterClients, spec runexec.JobSpec) error {
	job, err := CompliantJob(spec)
	if err != nil {
		return err
	}
	return SubmitCompliant(ctx, clients, job)
}

// RunAuthorshipFixture executes the transferred authorship-boundary row body.
func RunAuthorshipFixture(ctx context.Context, clients ClusterClients, spec runexec.JobSpec) error {
	job, err := CompliantJob(spec)
	if err != nil {
		return err
	}
	return SubmitAuthorshipDenied(ctx, clients.Admin, job)
}

// DeleteJob removes a Job with background propagation.
func DeleteJob(ctx context.Context, admin *harnesskit.Clients, name string) error {
	background := metav1.DeletePropagationBackground
	if err := admin.Kube.BatchV1().Jobs(UnguardNamespace).Delete(ctx, name, metav1.DeleteOptions{PropagationPolicy: &background}); err != nil {
		return fmt.Errorf("delete job %s: %w", name, err)
	}
	return nil
}
