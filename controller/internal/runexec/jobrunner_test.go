package runexec

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/dynatrace-oss/kimera/controller/internal/sandbox"
)

const (
	jobTestRunUID = "11111111-1111-4111-8111-111111111111"
	jobTestOpUID  = "22222222-2222-4222-8222-222222222222"
)

func runexecScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := batchv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func runnerAccounts() map[string]string {
	return map[string]string{
		"api-observer":       "kimera-runner-api-observer",
		"boundary-probe":     "kimera-runner-boundary-probe",
		"connectivity-probe": "kimera-runner-connectivity-probe",
		"measurement":        "kimera-runner-measurement",
	}
}

func validJobSpec() JobSpec {
	return JobSpec{
		Namespace:               "unguard",
		RunUID:                  jobTestRunUID,
		OperationID:             jobTestOpUID,
		ServiceAccountClass:     "measurement",
		Image:                   "example.com/probe@sha256:" + strings.Repeat("a", 64),
		Profile:                 sandbox.Profile{Class: sandbox.ExecutorFixedProbe, Entrypoint: "probe", TimeoutSeconds: 300},
		ActiveDeadlineSeconds:   300,
		TTLSecondsAfterFinished: 60,
		BackoffLimit:            0,
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("16Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
		},
	}
}

func buildValidJob(t *testing.T) *batchv1.Job {
	t.Helper()
	scheme := runexecScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	machine := NewJobMachine(c, c, runnerAccounts())
	job, err := machine.BuildJob(validJobSpec())
	if err != nil {
		t.Fatalf("build job: %v", err)
	}
	return job
}

func TestJobBuilderUsesProfileEntrypointOnly(t *testing.T) {
	container := buildValidJob(t).Spec.Template.Spec.Containers[0]
	if !slices.Equal(container.Command, []string{"/probe"}) || len(container.Args) != 0 {
		t.Fatalf("command = %v args = %v, want [/probe] and no args", container.Command, container.Args)
	}
}

func TestJobBuilderDeniesPrivilegeEscalation(t *testing.T) {
	security := buildValidJob(t).Spec.Template.Spec.Containers[0].SecurityContext
	if security == nil || security.AllowPrivilegeEscalation == nil || *security.AllowPrivilegeEscalation {
		t.Fatalf("security context = %+v, want allowPrivilegeEscalation false", security)
	}
}

func TestJobBuilderTokenOnlyWhenProfileRequires(t *testing.T) {
	machine := NewJobMachine(nil, nil, runnerAccounts())
	spec := validJobSpec()
	spec.ServiceAccountClass = "api-observer"
	job, err := machine.BuildJob(spec)
	if err != nil {
		t.Fatalf("build job without token: %v", err)
	}
	if job.Spec.Template.Spec.AutomountServiceAccountToken == nil || *job.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Fatal("automount set without profile NeedsToken")
	}
	spec.Profile.NeedsToken = true
	job, err = machine.BuildJob(spec)
	if err != nil {
		t.Fatalf("build job with token: %v", err)
	}
	if job.Spec.Template.Spec.AutomountServiceAccountToken == nil || !*job.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Fatal("automount not set with profile NeedsToken")
	}
}

func TestPrepareJobAbsentNamespaceIsDefiniteNamespaceAbsent(t *testing.T) {
	scheme := runexecScheme(t)
	base := fake.NewClientBuilder().WithScheme(scheme).Build()
	wrapped := interceptor.NewClient(base, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, isJob := obj.(*batchv1.Job); isJob {
				return apierrors.NewNotFound(schema.GroupResource{Group: "", Resource: "namespaces"}, obj.GetNamespace())
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	machine := NewJobMachine(wrapped, wrapped, runnerAccounts())
	job, err := machine.BuildJob(validJobSpec())
	if err != nil {
		t.Fatal(err)
	}
	_, err = machine.PrepareJob(context.Background(), job)
	if err == nil {
		t.Fatal("prepare in absent namespace succeeded")
	}
	if ClassOf(err) != ErrorDefinite {
		t.Fatalf("absent-namespace prepare class %v, want definite", ClassOf(err))
	}
	if !errors.Is(err, ErrNamespaceAbsent) {
		t.Fatalf("absent-namespace prepare missing sentinel: %v", err)
	}
}

func TestJobBuilderEnforcesAdmissionShape(t *testing.T) {
	job := buildValidJob(t)
	if job.Name != "job-11111111-22222222" || job.Namespace != "unguard" {
		t.Fatalf("unexpected object identity %s/%s", job.Namespace, job.Name)
	}
	for _, labels := range []map[string]string{job.Labels, job.Spec.Template.Labels} {
		if labels[LabelRunID] != jobTestRunUID || labels[LabelOperationID] != jobTestOpUID {
			t.Fatalf("missing run correlation labels: %+v", labels)
		}
	}
	if len(job.OwnerReferences) != 0 || len(job.Spec.Template.OwnerReferences) != 0 {
		t.Fatal("run workload carries forbidden owner references")
	}
	pod := job.Spec.Template.Spec
	if pod.ServiceAccountName != "kimera-runner-measurement" || pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken {
		t.Fatalf("zero-API runner token posture wrong: %+v", pod)
	}
	if pod.RestartPolicy != corev1.RestartPolicyNever || pod.SecurityContext == nil || pod.SecurityContext.RunAsNonRoot == nil || !*pod.SecurityContext.RunAsNonRoot || pod.SecurityContext.SeccompProfile == nil || pod.SecurityContext.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("pod security posture wrong: %+v", pod)
	}
	if job.Spec.ActiveDeadlineSeconds == nil || *job.Spec.ActiveDeadlineSeconds != 300 || pod.ActiveDeadlineSeconds == nil || *pod.ActiveDeadlineSeconds != 300 {
		t.Fatal("active deadline missing from job and pod template")
	}
	if job.Spec.TTLSecondsAfterFinished == nil || *job.Spec.TTLSecondsAfterFinished != 60 || job.Spec.BackoffLimit == nil || *job.Spec.BackoffLimit != 0 {
		t.Fatal("ttl or backoff discipline missing")
	}
	if len(pod.Containers) != 1 {
		t.Fatalf("container count %d", len(pod.Containers))
	}
	container := pod.Containers[0]
	security := container.SecurityContext
	if security == nil || security.ReadOnlyRootFilesystem == nil || !*security.ReadOnlyRootFilesystem || security.AllowPrivilegeEscalation == nil || *security.AllowPrivilegeEscalation || security.Capabilities == nil || len(security.Capabilities.Drop) != 1 || security.Capabilities.Drop[0] != "ALL" || len(security.Capabilities.Add) != 0 {
		t.Fatalf("container security posture wrong: %+v", security)
	}
	if container.Resources.Requests.Cpu().IsZero() || container.Resources.Requests.Memory().IsZero() || container.Resources.Limits.Cpu().IsZero() || container.Resources.Limits.Memory().IsZero() {
		t.Fatalf("resource requirements missing: %+v", container.Resources)
	}
}

func TestJobBuilderRejectsUnsafeInputs(t *testing.T) {
	scheme := runexecScheme(t)
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	machine := NewJobMachine(c, c, runnerAccounts())
	tests := []struct {
		name   string
		mutate func(*JobSpec)
	}{
		{name: "unpinned image", mutate: func(spec *JobSpec) { spec.Image = "example.com/probe:latest" }},
		{name: "unknown runner class", mutate: func(spec *JobSpec) { spec.ServiceAccountClass = "unknown" }},
		{name: "secret env", mutate: func(spec *JobSpec) {
			spec.Env = []corev1.EnvVar{{Name: "TOKEN", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "secret"}, Key: "token"}}}}
		}},
		{name: "secret volume", mutate: func(spec *JobSpec) {
			spec.Volumes = []corev1.Volume{{Name: "secret", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "secret"}}}}
		}},
		{name: "host path", mutate: func(spec *JobSpec) {
			spec.Volumes = []corev1.Volume{{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}}}
		}},
		{name: "projected token for zero api class", mutate: func(spec *JobSpec) {
			spec.Volumes = []corev1.Volume{{Name: "token", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token"}}}}}}}
		}},
		{name: "missing resources", mutate: func(spec *JobSpec) { spec.Resources = corev1.ResourceRequirements{} }},
		{name: "missing deadline", mutate: func(spec *JobSpec) { spec.ActiveDeadlineSeconds = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := validJobSpec()
			tt.mutate(&spec)
			if _, err := machine.BuildJob(spec); err == nil {
				t.Fatal("unsafe job input accepted")
			}
		})
	}
}

func TestRegistryIsClosedOverConstruction(t *testing.T) {
	// There is no empty production-registry shortcut: production composition constructs the
	// closed adapted registry through NewClosedRegistry, proven in registry_composition_test.go.
	executor := &fakeExecutor{}
	entries := map[string]Executor{"test_operation": executor}
	registry, err := NewRegistry(entries)
	if err != nil {
		t.Fatal(err)
	}
	delete(entries, "test_operation")
	if !registry.Registered("test_operation") {
		t.Fatal("registry did not close over construction entries")
	}
	if _, err := registry.Resolve("missing"); !errors.Is(err, ErrUnknownOperationType) {
		t.Fatalf("got %v, want unknown operation", err)
	}
	if _, err := NewRegistry(map[string]Executor{"bad": nil}); err == nil {
		t.Fatal("nil executor accepted")
	}
}

type fakeExecutor struct {
	planInput OperationInput
}

func (f *fakeExecutor) Prepare(_ context.Context, input OperationInput) (PreparedOperation, error) {
	f.planInput = input
	return PreparedOperation{Input: input}, nil
}
func (f *fakeExecutor) Observe(ctx context.Context, operation PreparedOperation, receipt ReceiptFacts) (Observation, error) {
	return Observation{Disposition: ObservationAbsent}, nil
}
func (f *fakeExecutor) Execute(context.Context, PreparedOperation) (ExecutionResult, error) {
	return ExecutionResult{}, nil
}
func (f *fakeExecutor) Cleanup(context.Context, PreparedOperation, ReceiptFacts) (CleanupResult, error) {
	return CleanupResult{Absent: true}, nil
}

func TestOperationInputCarriesPinnedTargetPreconditions(t *testing.T) {
	executor := &fakeExecutor{}
	registry, err := NewRegistry(map[string]Executor{"test_operation": executor})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := registry.Resolve("test_operation")
	if err != nil {
		t.Fatal(err)
	}
	input := OperationInput{
		RunUID: jobTestRunUID, OperationID: jobTestOpUID, Type: "test_operation",
		Targets: []TargetPrecondition{{Namespace: "unguard", Kind: "Deployment", Name: "app", UID: "88888888-8888-4888-8888-888888888888"}},
	}
	if _, err := resolved.Prepare(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	if len(executor.planInput.Targets) != 1 || executor.planInput.Targets[0].UID != input.Targets[0].UID {
		t.Fatalf("target precondition lost: %+v", executor.planInput.Targets)
	}
}

func TestJobObserveAdoptsOnlyMatchingLabelsAndExecutionShape(t *testing.T) {
	planned := buildValidJob(t)
	alterations := []struct {
		name   string
		mutate func(*batchv1.Job)
	}{
		{name: "image", mutate: func(job *batchv1.Job) {
			job.Spec.Template.Spec.Containers[0].Image = "example.com/other@sha256:" + strings.Repeat("b", 64)
		}},
		{name: "command", mutate: func(job *batchv1.Job) { job.Spec.Template.Spec.Containers[0].Command = []string{"/other"} }},
		{name: "service account", mutate: func(job *batchv1.Job) { job.Spec.Template.Spec.ServiceAccountName = "kimera-runner-api-observer" }},
		{name: "volume", mutate: func(job *batchv1.Job) {
			job.Spec.Template.Spec.Volumes = append(job.Spec.Template.Spec.Volumes, corev1.Volume{Name: "config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "config"}}}})
		}},
		{name: "environment", mutate: func(job *batchv1.Job) {
			job.Spec.Template.Spec.Containers[0].Env = append(job.Spec.Template.Spec.Containers[0].Env, corev1.EnvVar{Name: "ALTERED", Value: "true"})
		}},
		{name: "security context", mutate: func(job *batchv1.Job) {
			*job.Spec.Template.Spec.Containers[0].SecurityContext.ReadOnlyRootFilesystem = false
		}},
	}
	for _, tt := range alterations {
		t.Run(tt.name, func(t *testing.T) {
			scheme := runexecScheme(t)
			observed := planned.DeepCopy()
			observed.UID = types.UID("33333333-3333-4333-8333-333333333333")
			tt.mutate(observed)
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(observed).Build()
			machine := NewJobMachine(c, c, runnerAccounts())
			observation, err := machine.ObserveJob(context.Background(), planned)
			if err != nil {
				t.Fatalf("observe job: %v", err)
			}
			if observation.Disposition != ObservationForeign {
				t.Fatalf("altered execution shape adopted: %+v", observation)
			}
		})
	}
}

func TestJobObserveAdoptsExactShapeAndRejectsWrongLabels(t *testing.T) {
	planned := buildValidJob(t)
	scheme := runexecScheme(t)
	observed := planned.DeepCopy()
	observed.UID = types.UID("33333333-3333-4333-8333-333333333333")
	observed.ResourceVersion = "9"
	observed.CreationTimestamp = metav1.Now()
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(observed).Build()
	machine := NewJobMachine(c, c, runnerAccounts())
	observation, err := machine.ObserveJob(context.Background(), planned)
	if err != nil {
		t.Fatalf("observe job: %v", err)
	}
	if observation.Disposition != ObservationOwned || observation.UID != string(observed.UID) {
		t.Fatalf("exact shape not adopted: %+v", observation)
	}

	foreign := planned.DeepCopy()
	foreign.UID = types.UID("44444444-4444-4444-8444-444444444444")
	foreign.Labels[LabelOperationID] = "99999999-9999-4999-8999-999999999999"
	foreign.Spec.Template.Labels[LabelOperationID] = foreign.Labels[LabelOperationID]
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(foreign).Build()
	machine = NewJobMachine(c, c, runnerAccounts())
	observation, err = machine.ObserveJob(context.Background(), planned)
	if err != nil {
		t.Fatalf("observe foreign job: %v", err)
	}
	if observation.Disposition != ObservationForeign {
		t.Fatalf("wrong-label object adopted: %+v", observation)
	}
}

func TestPrepareJobDryRunsOnceAndCreateConsumesCanonicalShape(t *testing.T) {
	planned := buildValidJob(t)
	scheme := runexecScheme(t)
	var events []string
	c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			options := &client.CreateOptions{}
			for _, opt := range opts {
				opt.ApplyToCreate(options)
			}
			job := obj.(*batchv1.Job)
			if len(options.DryRun) != 0 {
				events = append(events, "dry-run")
				job.Spec.Template.Spec.DNSPolicy = corev1.DNSClusterFirst
				job.Spec.Template.Spec.SchedulerName = corev1.DefaultSchedulerName
				return nil
			}
			events = append(events, "create")
			if job.Spec.Template.Spec.DNSPolicy != corev1.DNSClusterFirst || job.Spec.Template.Spec.SchedulerName != corev1.DefaultSchedulerName {
				t.Error("real create did not use the prepared canonical execution shape")
			}
			job.UID = types.UID("33333333-3333-4333-8333-333333333333")
			return underlying.Create(ctx, obj, opts...)
		},
	}).Build()
	machine := NewJobMachine(c, c, runnerAccounts())
	canonical, err := machine.PrepareJob(context.Background(), planned)
	if err != nil {
		t.Fatalf("prepare job: %v", err)
	}
	if len(events) != 1 || events[0] != "dry-run" {
		t.Fatalf("prepare must dry-run exactly once: %v", events)
	}
	result, err := machine.CreateJob(context.Background(), canonical)
	if err != nil {
		t.Fatalf("create job: %v", err)
	}
	if len(events) != 2 || events[1] != "create" {
		t.Fatalf("create must consume the canonical shape without a second dry-run: %v", events)
	}
	if result.Planned.Spec.Template.Spec.DNSPolicy != corev1.DNSClusterFirst || result.Created.UID != types.UID("33333333-3333-4333-8333-333333333333") {
		t.Fatalf("unexpected create result: %+v", result)
	}
}

func TestDeleteJobUsesRecordedUIDPreconditionAndNeverDeletesReplacement(t *testing.T) {
	planned := buildValidJob(t)
	scheme := runexecScheme(t)
	uid := types.UID("33333333-3333-4333-8333-333333333333")
	observed := planned.DeepCopy()
	observed.UID = uid
	var preconditionUID *types.UID
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(observed).WithInterceptorFuncs(interceptor.Funcs{
		Delete: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			options := &client.DeleteOptions{}
			for _, opt := range opts {
				opt.ApplyToDelete(options)
			}
			if options.Preconditions != nil {
				preconditionUID = options.Preconditions.UID
			}
			return underlying.Delete(ctx, obj, opts...)
		},
	}).Build()
	machine := NewJobMachine(c, c, runnerAccounts())
	result, err := machine.DeleteJob(context.Background(), planned, string(uid))
	if err != nil {
		t.Fatalf("delete job: %v", err)
	}
	if result.Absent || preconditionUID == nil || *preconditionUID != uid {
		t.Fatalf("missing UID precondition or wrong result: %+v precondition %v", result, preconditionUID)
	}
	stored := &batchv1.Job{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(planned), stored); err == nil {
		t.Fatal("matching job was not deleted")
	}

	replacement := planned.DeepCopy()
	replacement.UID = types.UID("44444444-4444-4444-8444-444444444444")
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(replacement).Build()
	machine = NewJobMachine(c, c, runnerAccounts())
	result, err = machine.DeleteJob(context.Background(), planned, string(uid))
	if !errors.Is(err, ErrForeignObject) || !result.Foreign {
		t.Fatalf("replacement deletion got result %+v err %v", result, err)
	}
	stored = &batchv1.Job{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(planned), stored); err != nil {
		t.Fatalf("replacement object missing after foreign cleanup: %v", err)
	}

	c = fake.NewClientBuilder().WithScheme(scheme).Build()
	machine = NewJobMachine(c, c, runnerAccounts())
	result, err = machine.DeleteJob(context.Background(), planned, string(uid))
	if err != nil || !result.Absent {
		t.Fatalf("absent cleanup got result %+v err %v", result, err)
	}
}

func TestCreateJobAlreadyExistsAdoptsMatchingShapeAndRejectsForeign(t *testing.T) {
	planned := buildValidJob(t)
	scheme := runexecScheme(t)
	existing := planned.DeepCopy()
	existing.UID = types.UID("33333333-3333-4333-8333-333333333333")
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing).Build()
	machine := NewJobMachine(c, c, runnerAccounts())
	result, err := machine.CreateJob(context.Background(), planned)
	if err != nil {
		t.Fatalf("matching AlreadyExists not adopted: %v", err)
	}
	if result.Created.UID != existing.UID {
		t.Fatalf("adopted UID %q, want %q", result.Created.UID, existing.UID)
	}

	foreign := planned.DeepCopy()
	foreign.UID = types.UID("44444444-4444-4444-8444-444444444444")
	foreign.Spec.Template.Spec.Containers[0].Image = "example.com/foreign@sha256:" + strings.Repeat("c", 64)
	c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(foreign).Build()
	machine = NewJobMachine(c, c, runnerAccounts())
	if _, err := machine.CreateJob(context.Background(), planned); !errors.Is(err, ErrForeignObject) {
		t.Fatalf("got %v, want foreign object", err)
	}
	stored := &batchv1.Job{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(planned), stored); err != nil {
		t.Fatalf("foreign object missing after create denial: %v", err)
	}
}
