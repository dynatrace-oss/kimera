package runexec

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/internal/kubeerr"
	"github.com/dynatrace-oss/kimera/controller/internal/sandbox"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

var ErrForeignObject = errors.New("foreign object at run-owned name")

var (
	digestImage = regexp.MustCompile(`^[^@]+@sha256:[0-9a-f]{64}$`)
	uuidShape   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

type JobSpec struct {
	Namespace               string
	RunUID                  string
	OperationID             string
	ServiceAccountClass     string
	Image                   string
	Profile                 sandbox.Profile
	Env                     []corev1.EnvVar
	Volumes                 []corev1.Volume
	VolumeMounts            []corev1.VolumeMount
	Resources               corev1.ResourceRequirements
	ActiveDeadlineSeconds   int64
	TTLSecondsAfterFinished int32
	BackoffLimit            int32
}

type JobMachine struct {
	reader          client.Reader
	writer          client.Client
	serviceAccounts map[string]string
}

func NewJobMachine(reader client.Reader, writer client.Client, serviceAccounts map[string]string) *JobMachine {
	accounts := make(map[string]string, len(serviceAccounts))
	for class, account := range serviceAccounts {
		accounts[class] = account
	}
	return &JobMachine{reader: reader, writer: writer, serviceAccounts: accounts}
}

func (m *JobMachine) BuildJob(spec JobSpec) (*batchv1.Job, error) {
	if err := validateJobSpec(spec, m.serviceAccounts); err != nil {
		return nil, err
	}
	account := m.serviceAccounts[spec.ServiceAccountClass]
	automount := spec.Profile.NeedsToken
	runLabels := map[string]string{LabelRunID: spec.RunUID, LabelOperationID: spec.OperationID}
	deadline := spec.ActiveDeadlineSeconds
	ttl := spec.TTLSecondsAfterFinished
	backoff := spec.BackoffLimit
	runAsNonRoot := true
	readOnlyRoot := true
	noPrivilegeEscalation := false

	job := &batchv1.Job{
		TypeMeta: metav1.TypeMeta{APIVersion: batchv1.SchemeGroupVersion.String(), Kind: "Job"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      deterministicName("job", spec.RunUID, spec.OperationID),
			Namespace: spec.Namespace,
			Labels:    copyLabels(runLabels),
		},
		Spec: batchv1.JobSpec{
			ActiveDeadlineSeconds:   &deadline,
			TTLSecondsAfterFinished: &ttl,
			BackoffLimit:            &backoff,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: copyLabels(runLabels)},
				Spec: corev1.PodSpec{
					ActiveDeadlineSeconds:        &deadline,
					RestartPolicy:                corev1.RestartPolicyNever,
					ServiceAccountName:           account,
					AutomountServiceAccountToken: &automount,
					SecurityContext:              &corev1.PodSecurityContext{RunAsNonRoot: &runAsNonRoot, SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
					Volumes:                      copyVolumes(spec.Volumes),
					Containers: []corev1.Container{{
						Name:            "runner",
						Image:           spec.Image,
						Command:         spec.Profile.Argv(),
						Env:             copyEnv(spec.Env),
						VolumeMounts:    copyVolumeMounts(spec.VolumeMounts),
						Resources:       *spec.Resources.DeepCopy(),
						SecurityContext: &corev1.SecurityContext{ReadOnlyRootFilesystem: &readOnlyRoot, AllowPrivilegeEscalation: &noPrivilegeEscalation, Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}},
					}},
				},
			},
		},
	}
	return job, nil
}

func validateJobSpec(spec JobSpec, serviceAccounts map[string]string) error {
	if spec.Namespace == "" || !uuidShape.MatchString(spec.RunUID) || !uuidShape.MatchString(spec.OperationID) {
		return fmt.Errorf("build runner job: invalid namespace or correlation identity")
	}
	if _, ok := serviceAccounts[spec.ServiceAccountClass]; !ok {
		return fmt.Errorf("build runner job: unapproved runner service account class")
	}
	if err := spec.Profile.Validate(); err != nil {
		return fmt.Errorf("build runner job: %w", err)
	}
	if !digestImage.MatchString(spec.Image) {
		return fmt.Errorf("build runner job: image is not pinned by sha256 digest")
	}
	if spec.ActiveDeadlineSeconds <= 0 || spec.TTLSecondsAfterFinished < 0 || spec.BackoffLimit < 0 {
		return fmt.Errorf("build runner job: deadline, ttl or backoff outside bounds")
	}
	for _, requirement := range []struct {
		list corev1.ResourceList
		name corev1.ResourceName
	}{
		{spec.Resources.Requests, corev1.ResourceCPU},
		{spec.Resources.Requests, corev1.ResourceMemory},
		{spec.Resources.Limits, corev1.ResourceCPU},
		{spec.Resources.Limits, corev1.ResourceMemory},
	} {
		quantity, ok := requirement.list[requirement.name]
		if !ok || quantity.IsZero() {
			return fmt.Errorf("build runner job: cpu and memory requests and limits are required")
		}
	}
	for _, env := range spec.Env {
		if env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil {
			return fmt.Errorf("build runner job: secret environment references are not approved")
		}
	}
	volumeNames := map[string]bool{}
	for _, volume := range spec.Volumes {
		if volume.Secret != nil || volume.HostPath != nil {
			return fmt.Errorf("build runner job: secret and hostPath volumes are not approved")
		}
		if volume.Projected != nil {
			for _, source := range volume.Projected.Sources {
				if source.Secret != nil {
					return fmt.Errorf("build runner job: projected secret sources are not approved")
				}
				if source.ServiceAccountToken != nil && !spec.Profile.NeedsToken {
					return fmt.Errorf("build runner job: projected service-account token requires a profile that needs it")
				}
			}
		}
		volumeNames[volume.Name] = true
	}
	for _, mount := range spec.VolumeMounts {
		if !volumeNames[mount.Name] {
			return fmt.Errorf("build runner job: volume mount references an undeclared volume")
		}
		if !slices.Contains(spec.Profile.WritablePaths, mount.MountPath) {
			return fmt.Errorf("build runner job: volume mount path is outside the profile")
		}
	}
	return nil
}

func deterministicName(prefix, runUID, operationID string) string {
	return prefix + "-" + runUID[:8] + "-" + operationID[:8]
}

func copyLabels(labels map[string]string) map[string]string {
	out := make(map[string]string, len(labels))
	for key, value := range labels {
		out[key] = value
	}
	return out
}

func copyEnv(values []corev1.EnvVar) []corev1.EnvVar {
	if values == nil {
		return nil
	}
	out := make([]corev1.EnvVar, len(values))
	for i := range values {
		out[i] = *values[i].DeepCopy()
	}
	return out
}

func copyVolumes(values []corev1.Volume) []corev1.Volume {
	if values == nil {
		return nil
	}
	out := make([]corev1.Volume, len(values))
	for i := range values {
		out[i] = *values[i].DeepCopy()
	}
	return out
}

func copyVolumeMounts(values []corev1.VolumeMount) []corev1.VolumeMount {
	if values == nil {
		return nil
	}
	out := make([]corev1.VolumeMount, len(values))
	for i := range values {
		out[i] = *values[i].DeepCopy()
	}
	return out
}

type JobCreateResult struct {
	Planned *batchv1.Job
	Created *batchv1.Job
}

// PrepareJob derives the canonical execution shape through a server dry-run. The returned
// object carries every apiserver default exactly as a real create would persist it, minus the
// generated identity keyed to the dry-run instance UID. Execute, Observe and Cleanup must all
// consume this shape so comparison never depends on a hand-maintained default mirror.
func (m *JobMachine) PrepareJob(ctx context.Context, job *batchv1.Job) (*batchv1.Job, error) {
	dryRun := job.DeepCopy()
	err := m.writer.Create(ctx, dryRun, client.DryRunAll, client.FieldOwner(FieldManager))
	if err != nil && apierrors.IsAlreadyExists(err) {
		// Recovery prepare: the object exists, so admission already evaluated it. Defaulting is
		// name-independent, and the generated identity is stripped, so a probe name yields the
		// same canonical spec.
		dryRun = job.DeepCopy()
		dryRun.Name = ""
		dryRun.GenerateName = job.Name + "-shape-"
		err = m.writer.Create(ctx, dryRun, client.DryRunAll, client.FieldOwner(FieldManager))
	}
	if err != nil {
		wrapped := fmt.Errorf("dry-run create runner job: %w", jobAPIError(err, "create", job))
		if apierrors.IsNotFound(err) {
			return nil, &ClassifiedError{Class: ErrorDefinite, Err: fmt.Errorf("%w: %w", ErrNamespaceAbsent, wrapped)}
		}
		return nil, classifyCallError(wrapped, err, false)
	}
	canonical := job.DeepCopy()
	canonical.Spec = *dryRun.Spec.DeepCopy()
	stripGeneratedJobIdentity(&canonical.Spec)
	return canonical, nil
}

func (m *JobMachine) CreateJob(ctx context.Context, job *batchv1.Job) (JobCreateResult, error) {
	planned := job.DeepCopy()
	stripGeneratedJobIdentity(&planned.Spec)
	created := planned.DeepCopy()
	if err := m.writer.Create(ctx, created, client.FieldOwner(FieldManager)); err != nil {
		if apierrors.IsAlreadyExists(err) {
			observation, observeErr := m.ObserveJob(ctx, planned)
			if observeErr != nil {
				return JobCreateResult{}, observeErr
			}
			if observation.Disposition == ObservationForeign {
				return JobCreateResult{}, fmt.Errorf("create runner job: %w", ErrForeignObject)
			}
			if observation.Disposition == ObservationOwned {
				adopted := planned.DeepCopy()
				adopted.UID = types.UID(observation.UID)
				return JobCreateResult{Planned: planned, Created: adopted}, nil
			}
		}
		return JobCreateResult{}, classifyCallError(fmt.Errorf("create runner job: %w", jobAPIError(err, "create", job)), err, true)
	}
	return JobCreateResult{Planned: planned, Created: created}, nil
}

type JobObservation struct {
	Disposition   ObservationDisposition
	UID           string
	ForeignObject *ForeignObjectRef
}

// foreignJobReference builds the typed identity of the foreign object at the planned identity.
// The operation label is copied as observed and stays untrusted downstream.
func foreignJobReference(planned, observed *batchv1.Job) *ForeignObjectRef {
	return &ForeignObjectRef{
		Kind:           "Job",
		Namespace:      observed.Namespace,
		Name:           observed.Name,
		UID:            string(observed.UID),
		OperationLabel: observed.Labels[LabelOperationID],
	}
}

func (m *JobMachine) ObserveJob(ctx context.Context, planned *batchv1.Job) (JobObservation, error) {
	observed := &batchv1.Job{}
	err := m.reader.Get(ctx, client.ObjectKeyFromObject(planned), observed)
	if apierrors.IsNotFound(err) {
		return JobObservation{Disposition: ObservationAbsent}, nil
	}
	if err != nil {
		return JobObservation{}, classifyCallError(fmt.Errorf("read runner job: %w", jobAPIError(err, "get", planned)), err, false)
	}
	if observed.Labels[LabelRunID] != planned.Labels[LabelRunID] || observed.Labels[LabelOperationID] != planned.Labels[LabelOperationID] {
		return JobObservation{Disposition: ObservationForeign, ForeignObject: foreignJobReference(planned, observed)}, nil
	}
	if !sameJobShape(planned, observed) {
		return JobObservation{Disposition: ObservationForeign, ForeignObject: foreignJobReference(planned, observed)}, nil
	}
	return JobObservation{Disposition: ObservationOwned, UID: string(observed.UID)}, nil
}

func sameJobShape(planned, observed *batchv1.Job) bool {
	plannedSpec := *planned.Spec.DeepCopy()
	observedSpec := *observed.Spec.DeepCopy()
	stripGeneratedJobIdentity(&plannedSpec)
	stripGeneratedJobIdentity(&observedSpec)
	return equality.Semantic.DeepEqual(plannedSpec, observedSpec)
}

func stripGeneratedJobIdentity(spec *batchv1.JobSpec) {
	spec.Selector = nil
	for _, key := range []string{"controller-uid", "job-name", "batch.kubernetes.io/controller-uid", "batch.kubernetes.io/job-name"} {
		delete(spec.Template.Labels, key)
	}
}

func (m *JobMachine) DeleteJob(ctx context.Context, planned *batchv1.Job, targetUID string) (CleanupResult, error) {
	observed := &batchv1.Job{}
	err := m.reader.Get(ctx, client.ObjectKeyFromObject(planned), observed)
	if apierrors.IsNotFound(err) {
		return CleanupResult{Absent: true}, nil
	}
	if err != nil {
		return CleanupResult{}, classifyCallError(fmt.Errorf("read runner job before delete: %w", jobAPIError(err, "get", planned)), err, false)
	}
	if targetUID == "" || string(observed.UID) != targetUID {
		return CleanupResult{Foreign: true, ForeignObject: foreignJobReference(planned, observed)}, fmt.Errorf("delete runner job: %w", ErrForeignObject)
	}
	uid := types.UID(targetUID)
	err = m.writer.Delete(ctx, observed, client.Preconditions{UID: &uid}, client.PropagationPolicy(metav1.DeletePropagationBackground))
	if apierrors.IsNotFound(err) {
		return CleanupResult{Absent: true}, nil
	}
	if err != nil {
		return CleanupResult{}, classifyCallError(fmt.Errorf("delete runner job: %w", jobAPIError(err, "delete", planned)), err, true)
	}
	return CleanupResult{}, nil
}

func jobAPIError(err error, verb string, job *batchv1.Job) error {
	return kubeerr.Wrap(err, permdeny.Operation{Verb: verb, Group: "batch", Resource: "jobs", Namespace: job.Namespace, Name: job.Name})
}
