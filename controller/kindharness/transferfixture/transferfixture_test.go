package transferfixture

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

func TestValidateJobCompletionRequiresCompleteCondition(t *testing.T) {
	complete := []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}}
	tests := []struct {
		name       string
		conditions []batchv1.JobCondition
		succeeded  int32
		phase      corev1.PodPhase
		wantErr    bool
	}{
		{name: "complete", conditions: complete, succeeded: 1, phase: corev1.PodSucceeded},
		{name: "missing condition", succeeded: 1, phase: corev1.PodSucceeded, wantErr: true},
		{name: "false condition", conditions: []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionFalse}}, succeeded: 1, phase: corev1.PodSucceeded, wantErr: true},
		{name: "wrong success count", conditions: complete, phase: corev1.PodSucceeded, wantErr: true},
		{name: "wrong pod phase", conditions: complete, succeeded: 1, phase: corev1.PodRunning, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			job := &batchv1.Job{Status: batchv1.JobStatus{Succeeded: tt.succeeded, Conditions: tt.conditions}}
			pod := &corev1.Pod{Status: corev1.PodStatus{Phase: tt.phase}}
			err := ValidateJobCompletion(job, pod)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateJobCompletion error %v, want error %v", err, tt.wantErr)
			}
		})
	}
}

func TestListJobPodsSelectsExactOwnerReference(t *testing.T) {
	job := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: UnguardNamespace, Name: "job-x", UID: "job-uid"}}
	matching := jobPod("child", job, "job-uid")
	wrongUID := jobPod("wrong-uid", job, "other-uid")
	wrongKind := jobPod("wrong-kind", job, "job-uid")
	wrongKind.OwnerReferences[0].Kind = "CronJob"
	clientset := fake.NewClientset(matching, wrongUID, wrongKind)
	clients := &harnesskit.Clients{Kube: clientset}

	pods, err := listJobPods(context.Background(), clients, job)
	if err != nil {
		t.Fatalf("list job pods: %v", err)
	}
	if len(pods) != 1 || pods[0].Name != "child" {
		t.Fatalf("pods %+v, want only child", pods)
	}
}

func TestSubmitCompliantRecordsChildPodBeforeDelete(t *testing.T) {
	job := testJob()
	child := jobPod("child", &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: UnguardNamespace, Name: job.Name, UID: "job-uid"}}, "job-uid")
	adminFake := fake.NewClientset(child)
	allowSubjectAccessReviews(adminFake)
	deleted := []string{}
	adminFake.PrependReactor("delete", "jobs", func(action ktesting.Action) (bool, runtime.Object, error) {
		deleted = append(deleted, action.(ktesting.DeleteAction).GetName())
		return true, nil, nil
	})
	controllerFake := fake.NewClientset()
	controllerFake.PrependReactor("create", "jobs", func(action ktesting.Action) (bool, runtime.Object, error) {
		created := action.(ktesting.CreateAction).GetObject().(*batchv1.Job).DeepCopy()
		created.UID = "job-uid"
		return true, created, nil
	})
	clients := ClusterClients{
		Admin:      &harnesskit.Clients{Kube: adminFake},
		Controller: &harnesskit.Clients{Kube: controllerFake},
		Runtime:    testRuntime(t),
	}

	if err := SubmitCompliant(context.Background(), clients, job); err != nil {
		t.Fatalf("submit compliant: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != job.Name {
		t.Fatalf("deleted jobs %v, want [%s]", deleted, job.Name)
	}
	state, err := clients.Runtime.LoadState()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	want := harnesskit.HarnessPod{Namespace: UnguardNamespace, Name: "child", UID: "pod-uid", Role: harnesskit.RoleFixture}
	if len(state.HarnessPods) != 1 || state.HarnessPods[0] != want {
		t.Fatalf("harness pods %+v, want [%+v]", state.HarnessPods, want)
	}
}

func TestSubmitDeniedDeletesAcceptedJob(t *testing.T) {
	job := testJob()
	adminFake := fake.NewClientset()
	allowSubjectAccessReviews(adminFake)
	deleted := recordJobDeletes(adminFake)
	controllerFake := fake.NewClientset()
	controllerFake.PrependReactor("create", "jobs", acceptJob)
	clients := ClusterClients{
		Admin:      &harnesskit.Clients{Kube: adminFake},
		Controller: &harnesskit.Clients{Kube: controllerFake},
	}

	err := SubmitDenied(context.Background(), clients, testLedger(t), "runner-service-account", job, "runner serviceAccountName must name an approved runner ServiceAccount")
	if err == nil {
		t.Fatal("unexpected successful create passed denial validation")
	}
	if len(*deleted) != 1 || (*deleted)[0] != job.Name {
		t.Fatalf("deleted jobs %v, want [%s]", *deleted, job.Name)
	}
}

func TestSubmitAuthorshipDeniedDeletesAcceptedJob(t *testing.T) {
	job := testJob()
	clientset := fake.NewClientset()
	clientset.PrependReactor("create", "jobs", acceptJob)
	deleted := recordJobDeletes(clientset)

	err := SubmitAuthorshipDenied(context.Background(), &harnesskit.Clients{Kube: clientset}, job)
	if err == nil {
		t.Fatal("unexpected successful create passed authorship validation")
	}
	if len(*deleted) != 1 || (*deleted)[0] != job.Name {
		t.Fatalf("deleted jobs %v, want [%s]", *deleted, job.Name)
	}
}

func testJob() *batchv1.Job {
	return &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: UnguardNamespace, Name: "job-x"}}
}

func jobPod(name string, job *batchv1.Job, uid string) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: job.Namespace,
		Name:      name,
		UID:       "pod-uid",
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: batchv1.SchemeGroupVersion.String(),
			Kind:       "Job",
			Name:       job.Name,
			UID:        types.UID(uid),
		}},
	}}
}

func allowSubjectAccessReviews(clientset *fake.Clientset) {
	clientset.PrependReactor("create", "subjectaccessreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
		review := action.(ktesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview).DeepCopy()
		review.Status.Allowed = true
		return true, review, nil
	})
}

func acceptJob(action ktesting.Action) (bool, runtime.Object, error) {
	job := action.(ktesting.CreateAction).GetObject().(*batchv1.Job).DeepCopy()
	job.UID = "job-uid"
	return true, job, nil
}

func recordJobDeletes(clientset *fake.Clientset) *[]string {
	deleted := &[]string{}
	clientset.PrependReactor("delete", "jobs", func(action ktesting.Action) (bool, runtime.Object, error) {
		*deleted = append(*deleted, action.(ktesting.DeleteAction).GetName())
		return true, nil, nil
	})
	return deleted
}

func testRuntime(t *testing.T) harnesskit.Runtime {
	t.Helper()
	runtimeDir := t.TempDir()
	rt := harnesskit.Runtime{Dir: runtimeDir}
	if err := rt.SaveState(&harnesskit.State{Phases: map[string]string{}}); err != nil {
		t.Fatalf("save runtime state: %v", err)
	}
	return rt
}

func testLedger(t *testing.T) *auditcompare.LedgerWriter {
	t.Helper()
	inventory, err := auditcompare.ParseAdmissionInventory("../../config/admission")
	if err != nil {
		t.Fatalf("parse admission inventory: %v", err)
	}
	clock := func(context.Context) (string, time.Duration, error) {
		return time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC).Format(http.TimeFormat), 100 * time.Millisecond, nil
	}
	return auditcompare.NewLedgerWriter(filepath.Join(t.TempDir(), "ledger.jsonl"), inventory, clock)
}
