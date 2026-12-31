//go:build envtest

package runexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	crenvtest "sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
)

func envScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func errorChain(err error) string {
	parts := []string{}
	for current := err; current != nil; current = errors.Unwrap(current) {
		parts = append(parts, current.Error())
	}
	return strings.Join(parts, " | ")
}

func installRunnerAdmission(t *testing.T, c client.Client) {
	t.Helper()
	root := testenv.RepoRoot(t)
	policyData, err := os.ReadFile(filepath.Join(root, "controller", "config", "admission", "validatingadmissionpolicy-kimera-runner-admission.validation.kimera.dev.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	policy := &admissionv1.ValidatingAdmissionPolicy{}
	if err := yaml.Unmarshal(policyData, policy); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(context.Background(), policy); err != nil {
		t.Fatal(err)
	}
	bindingData, err := os.ReadFile(filepath.Join(root, "controller", "config", "admission", "validatingadmissionpolicybinding-kimera-runner-admission.validation.kimera.dev.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	binding := &admissionv1.ValidatingAdmissionPolicyBinding{}
	if err := yaml.Unmarshal(bindingData, binding); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(context.Background(), binding); err != nil {
		t.Fatal(err)
	}
}

func createNamespace(t *testing.T, c client.Client, name string) {
	t.Helper()
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if err := c.Create(context.Background(), namespace); err != nil {
		t.Fatal(err)
	}
}

func envJobSpec(namespace, operationID string) JobSpec {
	spec := validJobSpec()
	spec.Namespace = namespace
	spec.OperationID = operationID
	return spec
}

func TestEnvtestJobMachineAdmissionAndAmbiguity(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, nil)
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			installRunnerAdmission(t, c)
			namespace := "runexec-env"
			createNamespace(t, c, namespace)
			role := &rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{Name: "runexec-envtest-controller"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"get", "list", "create", "delete"}},
					{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get", "list", "delete"}},
				},
			}
			if err := c.Create(context.Background(), role); err != nil {
				t.Fatal(err)
			}
			binding := &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "runexec-envtest-controller"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "system:serviceaccount:kimera-system:kimera-controller"}},
			}
			if err := c.Create(context.Background(), binding); err != nil {
				t.Fatal(err)
			}
			user, err := env.AddUser(crenvtest.User{Name: "system:serviceaccount:kimera-system:kimera-controller"}, env.Config)
			if err != nil {
				t.Fatal(err)
			}
			controllerClient, err := client.NewWithWatch(user.Config(), client.Options{Scheme: envScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			machine := NewJobMachine(controllerClient, controllerClient, runnerAccounts())

			t.Run("valid shape admitted and server defaults adopted", func(t *testing.T) {
				job, err := machine.BuildJob(envJobSpec(namespace, "22222222-2222-4222-8222-222222222222"))
				if err != nil {
					t.Fatal(err)
				}
				canonical, err := machine.PrepareJob(context.Background(), job)
				if err != nil {
					t.Fatalf("prepare: %s", errorChain(err))
				}
				result, err := machine.CreateJob(context.Background(), canonical)
				if err != nil {
					t.Fatalf("admission-conformant job rejected: %s", errorChain(err))
				}
				if result.Created.UID == "" {
					t.Fatal("created job lacks UID")
				}
				observation, err := machine.ObserveJob(context.Background(), result.Planned)
				if err != nil {
					t.Fatal(err)
				}
				if observation.Disposition != ObservationOwned || observation.UID != string(result.Created.UID) {
					t.Fatalf("server-defaulted shape not adopted: %+v", observation)
				}
			})

			t.Run("secret volume rejected by admission", func(t *testing.T) {
				spec := envJobSpec(namespace, "33333333-3333-4333-8333-333333333333")
				spec.Volumes = []corev1.Volume{{Name: "secret", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "secret"}}}}
				if _, err := machine.BuildJob(spec); err == nil {
					t.Fatal("builder accepted a secret volume")
				}
			})

			t.Run("ambiguous persisted create adopts without duplicate", func(t *testing.T) {
				operationID := "44444444-4444-4444-8444-444444444444"
				persisted := false
				wrapped := interceptor.NewClient(controllerClient, interceptor.Funcs{Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					options := &client.CreateOptions{}
					for _, opt := range opts {
						opt.ApplyToCreate(options)
					}
					if len(options.DryRun) == 0 && !persisted {
						err := underlying.Create(ctx, obj, opts...)
						if err == nil {
							persisted = true
							return errors.New("injected create timeout after persist")
						}
						return err
					}
					return underlying.Create(ctx, obj, opts...)
				}})
				ambiguousMachine := NewJobMachine(controllerClient, wrapped, runnerAccounts())
				job, err := ambiguousMachine.BuildJob(envJobSpec(namespace, operationID))
				if err != nil {
					t.Fatal(err)
				}
				canonical, err := machine.PrepareJob(context.Background(), job)
				if err != nil {
					t.Fatalf("prepare: %s", errorChain(err))
				}
				if _, err := ambiguousMachine.CreateJob(context.Background(), canonical); err == nil {
					t.Fatal("injected ambiguity did not surface")
				}
				observation, err := machine.ObserveJob(context.Background(), canonical)
				if err != nil {
					t.Fatalf("persisted object observation failed: %v", err)
				}
				if observation.Disposition != ObservationOwned || observation.UID == "" {
					t.Fatalf("persisted object not adopted by direct observation: %+v", observation)
				}
				jobs := &batchv1.JobList{}
				if err := c.List(context.Background(), jobs, client.InNamespace(namespace), client.MatchingLabels{LabelOperationID: operationID}); err != nil {
					t.Fatal(err)
				}
				if len(jobs.Items) != 1 {
					t.Fatalf("persisted ambiguity created %d jobs", len(jobs.Items))
				}
			})

			t.Run("unpersisted ambiguity retries once", func(t *testing.T) {
				operationID := "55555555-5555-4555-8555-555555555555"
				failed := false
				wrapped := interceptor.NewClient(controllerClient, interceptor.Funcs{Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					options := &client.CreateOptions{}
					for _, opt := range opts {
						opt.ApplyToCreate(options)
					}
					if len(options.DryRun) == 0 && !failed {
						failed = true
						return errors.New("injected create timeout without persist")
					}
					return underlying.Create(ctx, obj, opts...)
				}})
				ambiguousMachine := NewJobMachine(controllerClient, wrapped, runnerAccounts())
				job, err := ambiguousMachine.BuildJob(envJobSpec(namespace, operationID))
				if err != nil {
					t.Fatal(err)
				}
				canonical, err := machine.PrepareJob(context.Background(), job)
				if err != nil {
					t.Fatalf("prepare: %s", errorChain(err))
				}
				if _, err := ambiguousMachine.CreateJob(context.Background(), canonical); err == nil {
					t.Fatal("injected non-persisting ambiguity did not surface")
				}
				observation, err := machine.ObserveJob(context.Background(), canonical)
				if err != nil {
					t.Fatal(err)
				}
				if observation.Disposition != ObservationAbsent {
					t.Fatalf("unpersisted object observation %+v", observation)
				}
				if _, err := machine.CreateJob(context.Background(), canonical); err != nil {
					t.Fatalf("safe retry failed: %v", err)
				}
				jobs := &batchv1.JobList{}
				if err := c.List(context.Background(), jobs, client.InNamespace(namespace), client.MatchingLabels{LabelOperationID: operationID}); err != nil {
					t.Fatal(err)
				}
				if len(jobs.Items) != 1 {
					t.Fatalf("unpersisted retry created %d jobs", len(jobs.Items))
				}
			})

			t.Run("uid precondition prevents replacement delete", func(t *testing.T) {
				operationID := "66666666-6666-4666-8666-666666666666"
				job, err := machine.BuildJob(envJobSpec(namespace, operationID))
				if err != nil {
					t.Fatal(err)
				}
				result, err := machine.CreateJob(context.Background(), job)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := machine.DeleteJob(context.Background(), result.Planned, strings.Repeat("7", 36)); !errors.Is(err, ErrForeignObject) {
					t.Fatalf("got %v, want foreign replacement protection", err)
				}
				stored := &batchv1.Job{}
				if err := c.Get(context.Background(), client.ObjectKeyFromObject(job), stored); err != nil {
					t.Fatalf("replacement-protected object deleted: %v", err)
				}
				cleanup, err := machine.DeleteJob(context.Background(), result.Planned, string(result.Created.UID))
				if err != nil {
					t.Fatal(err)
				}
				if cleanup.Absent {
					t.Fatal("first delete reported absent before re-observation")
				}
				if err := c.Get(context.Background(), client.ObjectKeyFromObject(job), stored); !apierrors.IsNotFound(err) {
					t.Fatalf("job after preconditioned delete: %v", err)
				}
			})
		})
	}
}

func TestEnvtestExecutorErrorTaxonomy(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, nil)
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			installRunnerAdmission(t, c)
			namespace := "runexec-taxonomy"
			createNamespace(t, c, namespace)
			role := &rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{Name: "runexec-taxonomy-controller"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"get", "list", "create", "delete"}},
				},
			}
			if err := c.Create(context.Background(), role); err != nil {
				t.Fatal(err)
			}
			binding := &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "runexec-taxonomy-controller"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "system:serviceaccount:kimera-system:kimera-controller"}},
			}
			if err := c.Create(context.Background(), binding); err != nil {
				t.Fatal(err)
			}
			user, err := env.AddUser(crenvtest.User{Name: "system:serviceaccount:kimera-system:kimera-controller"}, env.Config)
			if err != nil {
				t.Fatal(err)
			}
			controllerClient, err := client.NewWithWatch(user.Config(), client.Options{Scheme: envScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			machine := NewJobMachine(controllerClient, controllerClient, runnerAccounts())

			t.Run("admission policy denial is policy-denied not retryable", func(t *testing.T) {
				deadline := time.Now().Add(30 * time.Second)
				attempt := 0
				for {
					attempt++
					operationID := fmt.Sprintf("7777%04x-7777-4777-8777-777777777777", attempt)
					job, buildErr := machine.BuildJob(envJobSpec(namespace, operationID))
					if buildErr != nil {
						t.Fatal(buildErr)
					}
					delete(job.Labels, LabelOperationID)
					_, err = machine.CreateJob(context.Background(), job)
					if err != nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("label-stripped job admitted after policy activation window")
					}
					time.Sleep(250 * time.Millisecond)
				}
				var statusErr *apierrors.StatusError
				if !errors.As(err, &statusErr) || !strings.Contains(statusErr.ErrStatus.Message, "ValidatingAdmissionPolicy") {
					t.Fatalf("apiserver denial message shape changed: %s", errorChain(err))
				}
				if got := ClassOf(err); got != ErrorPolicyDenied {
					t.Fatalf("VAP denial class %d, want policy-denied: %s", got, errorChain(err))
				}
			})

			t.Run("rbac denial is permission not policy-denied", func(t *testing.T) {
				unbound, err := env.AddUser(crenvtest.User{Name: "system:serviceaccount:kimera-system:unbound"}, env.Config)
				if err != nil {
					t.Fatal(err)
				}
				unboundClient, err := client.NewWithWatch(unbound.Config(), client.Options{Scheme: envScheme(t)})
				if err != nil {
					t.Fatal(err)
				}
				unboundMachine := NewJobMachine(unboundClient, unboundClient, runnerAccounts())
				job, err := machine.BuildJob(envJobSpec(namespace, "88888888-8888-4888-8888-888888888888"))
				if err != nil {
					t.Fatal(err)
				}
				_, err = unboundMachine.CreateJob(context.Background(), job)
				if err == nil {
					t.Fatal("job create without RBAC succeeded")
				}
				var statusErr *apierrors.StatusError
				if !errors.As(err, &statusErr) || !strings.Contains(statusErr.ErrStatus.Message, "cannot create resource") {
					t.Fatalf("apiserver RBAC message shape changed: %s", errorChain(err))
				}
				if got := ClassOf(err); got != ErrorPermission {
					t.Fatalf("RBAC denial class %d, want permission: %s", got, errorChain(err))
				}
				operation, evidenceOK := PermissionOperationOf(err)
				if !evidenceOK || operation.Verb != "create" || operation.Resource != "jobs" {
					t.Fatalf("in-tree machine lost typed operation evidence: %+v ok=%v", operation, evidenceOK)
				}
			})
		})
	}
}

func TestEnvtestPreparedOperationSeam(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run(version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, nil)
			c, err := client.NewWithWatch(env.Config, client.Options{Scheme: envScheme(t)})
			if err != nil {
				t.Fatal(err)
			}
			createNamespace(t, c, "runexec-seam")
			machine := NewJobMachine(c, c, runnerAccounts())

			t.Run("prepare returns server-defaulted canonical shape", func(t *testing.T) {
				job, err := machine.BuildJob(envJobSpec("runexec-seam", "12121212-1212-4212-8212-121212121212"))
				if err != nil {
					t.Fatal(err)
				}
				canonical, err := machine.PrepareJob(context.Background(), job)
				if err != nil {
					t.Fatalf("prepare: %v", err)
				}
				if canonical.Spec.Parallelism == nil || canonical.Spec.Completions == nil {
					t.Fatal("canonical shape lacks server job defaults")
				}
				pod := canonical.Spec.Template.Spec
				if pod.DNSPolicy != corev1.DNSClusterFirst || pod.TerminationGracePeriodSeconds == nil || pod.SchedulerName != corev1.DefaultSchedulerName {
					t.Fatal("canonical shape lacks server pod defaults")
				}
				if canonical.Spec.Selector != nil {
					t.Fatal("canonical shape carries unstable generated selector")
				}
			})

			t.Run("canonical shape creates and adopts without handwritten normalization", func(t *testing.T) {
				job, err := machine.BuildJob(envJobSpec("runexec-seam", "13131313-1313-4313-8313-131313131313"))
				if err != nil {
					t.Fatal(err)
				}
				canonical, err := machine.PrepareJob(context.Background(), job)
				if err != nil {
					t.Fatal(err)
				}
				result, err := machine.CreateJob(context.Background(), canonical)
				if err != nil {
					t.Fatalf("create from canonical shape: %v", err)
				}
				observation, err := machine.ObserveJob(context.Background(), canonical)
				if err != nil {
					t.Fatal(err)
				}
				if observation.Disposition != ObservationOwned || observation.UID != string(result.Created.UID) {
					t.Fatalf("canonical shape not adopted: %+v", observation)
				}
			})

			t.Run("altered image remains foreign against canonical shape", func(t *testing.T) {
				job, err := machine.BuildJob(envJobSpec("runexec-seam", "14141414-1414-4414-8414-141414141414"))
				if err != nil {
					t.Fatal(err)
				}
				canonical, err := machine.PrepareJob(context.Background(), job)
				if err != nil {
					t.Fatal(err)
				}
				foreign := canonical.DeepCopy()
				foreign.Spec.Template.Spec.Containers[0].Image = "example.com/other@sha256:" + strings.Repeat("b", 64)
				if err := c.Create(context.Background(), foreign); err != nil {
					t.Fatal(err)
				}
				observation, err := machine.ObserveJob(context.Background(), canonical)
				if err != nil {
					t.Fatal(err)
				}
				if observation.Disposition != ObservationForeign {
					t.Fatalf("altered image adopted: %+v", observation)
				}
			})

			t.Run("prepare classifies dry-run failure as non-mutating", func(t *testing.T) {
				job, err := machine.BuildJob(envJobSpec("runexec-seam", "15151515-1515-4515-8515-151515151515"))
				if err != nil {
					t.Fatal(err)
				}
				injected := errors.New("injected dry-run transport failure")
				wrapped := interceptor.NewClient(c, interceptor.Funcs{Create: func(ctx context.Context, underlying client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					options := &client.CreateOptions{}
					for _, opt := range opts {
						opt.ApplyToCreate(options)
					}
					if len(options.DryRun) != 0 {
						return injected
					}
					return underlying.Create(ctx, obj, opts...)
				}})
				failing := NewJobMachine(wrapped, wrapped, runnerAccounts())
				_, err = failing.PrepareJob(context.Background(), job)
				if err == nil {
					t.Fatal("injected dry-run failure missing")
				}
				if got := ClassOf(err); got != ErrorRetryable {
					t.Fatalf("non-mutating prepare failure class %d, want retryable", got)
				}
			})
		})
	}
}
