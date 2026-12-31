//go:build kindharness

package behavioral

import (
	"bytes"
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/kindharness/transferfixture"
)

func owner(t *testing.T, namespace, name string) *corev1.ConfigMap {
	t.Helper()
	return must[*corev1.ConfigMap](t)(suite.Admin.Kube.CoreV1().ConfigMaps(namespace).Create(t.Context(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{}))
}

func ownerRef(object *corev1.ConfigMap) metav1.OwnerReference {
	return metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: object.Name, UID: object.UID}
}

func gone(t *testing.T, key client.ObjectKey, object client.Object, bound time.Duration) {
	t.Helper()
	if err := harnesskit.Poll(t.Context(), bound, time.Second, func(ctx context.Context) (bool, error) {
		err := suite.Admin.Client.Get(ctx, key, object)
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	}); err != nil {
		t.Fatalf("%s still present: %v", key, err)
	}
}

// harness-row: same-namespace-owner-cascade
// Same-namespace owner cascade.
func TestSameNamespaceOwnerCascade(t *testing.T) {
	suffix := strconv.FormatInt(time.Now().UnixNano()%1e9, 36)
	parent := owner(t, unguard, "owner-cascade-owner-"+suffix)
	suspend := true
	pod := harnesskit.ProbePod(unguard, "owner-cascade", probeImage(t), "sleep", "1s")
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: unguard, Name: "owner-cascade-dependent-" + suffix, OwnerReferences: []metav1.OwnerReference{ownerRef(parent)}},
		Spec:       batchv1.JobSpec{Suspend: &suspend, Template: corev1.PodTemplateSpec{Spec: pod.Spec}},
	}
	if err := suite.Admin.Client.Create(t.Context(), job); err != nil {
		t.Fatal(err)
	}
	if err := suite.Admin.Client.Delete(t.Context(), parent); err != nil {
		t.Fatal(err)
	}
	gone(t, client.ObjectKeyFromObject(job), &batchv1.Job{}, time.Minute)
}

// harness-row: cross-namespace-owner-collection
// Cross-namespace owner collection.
func TestCrossNamespaceOwnerCollected(t *testing.T) {
	suffix := strconv.FormatInt(time.Now().UnixNano()%1e9, 36)
	parent := owner(t, system, "cross-ns-owner-owner-"+suffix)
	t.Cleanup(func() {
		if err := suite.Admin.Client.Delete(context.Background(), parent); err != nil {
			t.Error(err)
		}
	})
	dependent := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: unguard, Name: "cross-ns-owner-dependent-" + suffix, OwnerReferences: []metav1.OwnerReference{ownerRef(parent)}}}
	if err := suite.Admin.Client.Create(t.Context(), dependent); err != nil {
		t.Fatal(err)
	}
	if err := harnesskit.Poll(t.Context(), time.Minute, time.Second, func(ctx context.Context) (bool, error) {
		events, err := suite.Admin.Kube.CoreV1().Events(unguard).List(ctx, metav1.ListOptions{FieldSelector: "involvedObject.name=" + dependent.Name + ",reason=OwnerRefInvalidNamespace"})
		return err == nil && len(events.Items) > 0, err
	}); err != nil {
		t.Fatalf("no OwnerRefInvalidNamespace event: %v", err)
	}
	gone(t, client.ObjectKeyFromObject(dependent), &corev1.ConfigMap{}, time.Minute)
	spec := transferfixture.NewJobSpec("connectivity-probe", probeImage(t), uuid(t), uuid(t), "sleep", "1s")
	job := must[*batchv1.Job](t)(transferfixture.BuildJob(spec))
	if len(job.OwnerReferences) != 0 || job.Labels[runexec.LabelRunID] == "" || job.Labels[runexec.LabelOperationID] == "" {
		t.Fatalf("BuildJob ownership shape %+v %+v", job.OwnerReferences, job.Labels)
	}
}

// operatorWatchesSurviveCallTimeout fails while the API breaker cuts the operator's watches
// at its call timeout, which stalls reconciliation at unpredictable times.
func operatorWatchesSurviveCallTimeout(t *testing.T) {
	t.Helper()
	const callTimeout = 10 * time.Second // KIMERA_BREAKER_CALL_TIMEOUT of the pinned manifest
	pods := must[*corev1.PodList](t)(suite.Admin.Kube.CoreV1().Pods(system).List(t.Context(), metav1.ListOptions{}))
	if len(pods.Items) != 1 || pods.Items[0].Status.StartTime == nil {
		t.Fatalf("operator pod not found: %d", len(pods.Items))
	}
	time.Sleep(time.Until(pods.Items[0].Status.StartTime.Add(3 * callTimeout)))
	state := must[*harnesskit.State](t)(suite.State())
	raw := must[[]byte](t)(suite.Tools.Run(t.Context(), nil, "docker", "exec", state.ClusterName+"-control-plane", "cat", "/var/log/kubernetes/kube-apiserver-audit.log"))
	events := must[[]auditcompare.AuditEvent](t)(auditcompare.DecodeEvents(bytes.NewReader(raw[:bytes.LastIndexByte(raw, '\n')+1])))
	cut, watches := 0, 0
	for _, e := range events {
		if e.User.Username != harnesskit.ControllerUser || e.Verb != "watch" || e.Stage != auditcompare.StageResponseComplete || strings.HasPrefix(e.UserAgent, "kimera-") && !strings.HasPrefix(e.UserAgent, "kimera-operator") {
			continue
		}
		watches++
		if lasted := e.StageTimestamp.Sub(e.RequestReceivedTimestamp); lasted > callTimeout-time.Second && lasted < callTimeout+time.Second {
			cut++
		}
	}
	if cut != 0 {
		t.Errorf("watch-breaker regression: %d of %d completed operator watches ended at the %s call timeout", cut, watches, callTimeout)
	}
}

// harness-row: finalizer-ordered-deletion
// Finalizer-ordered deletion.
func TestFinalizerOrderedDeletion(t *testing.T) {
	t.Run("operator watches survive the breaker call timeout", operatorWatchesSurviveCallTimeout)
	f := newRun(t, "finalizer-order", unguard, false)
	run := waitRun(t, f, time.Minute, func(r *validationv1alpha1.ValidationRun) bool {
		return slices.Contains(r.Finalizers, validationv1alpha1.RunCleanupFinalizer) && r.Status.Phase == validationv1alpha1.PhaseAwaitingApproval
	})
	list := &validationv1alpha1.ValidationRunList{}
	watcher := must[watch.Interface](t)(suite.Admin.Client.Watch(t.Context(), list, client.InNamespace(system), &client.ListOptions{FieldSelector: nameSelector(run.Name), Raw: &metav1.ListOptions{ResourceVersion: run.ResourceVersion}}))
	defer watcher.Stop()
	if err := suite.Admin.Client.Delete(t.Context(), run.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	timeout := time.After(3 * time.Minute)
	// Removing the last finalizer deletes the object in the same storage write
	// (apiserver deleteWithoutFinalizers), so DELETED is the finalizer removal.
	sawPending, proven := false, false
	for {
		select {
		case event, open := <-watcher.ResultChan():
			if !open {
				t.Fatal("watch closed early")
			}
			current, ok := event.Object.(*validationv1alpha1.ValidationRun)
			if !ok {
				t.Fatalf("watch event %s %+v", event.Type, event.Object)
			}
			finalized := !slices.Contains(current.Finalizers, validationv1alpha1.RunCleanupFinalizer)
			t.Logf("%s phase %s finalizer %v", event.Type, current.Status.Phase, !finalized)
			if !sawPending {
				if current.DeletionTimestamp == nil || finalized {
					t.Fatalf("first modification lacks deletion-pending finalizer: %+v", current.ObjectMeta)
				}
				sawPending = true
				continue
			}
			if finalized && event.Type != watch.Deleted && !cleanupProven(current) {
				t.Errorf("finalizer removed before cleanup verification: %+v", current.Status)
			}
			if event.Type == watch.Deleted {
				if !proven {
					t.Error("finalizer removed before an observed cleanup verification")
				}
				return
			}
			proven = cleanupProven(current)
		case <-timeout:
			status := must[*validationv1alpha1.ValidationRun](t)(readRun(t.Context(), f))
			t.Fatalf("run not deleted: %+v", status.Status)
		}
	}
}

func cleanupProven(run *validationv1alpha1.ValidationRun) bool {
	if run.Status.Phase == validationv1alpha1.PhaseCleanupVerified || run.Status.Phase == validationv1alpha1.PhaseCompleted {
		return true
	}
	c, ok := condition(run, "CleanupVerified")
	return ok && c.Status == "True"
}

// harness-row: guard-lease-release
// Guard lease release on deletion.
func TestGuardLeaseReleasedOnDeletion(t *testing.T) {
	f := newRun(t, "lease-release", unguard, true)
	run := waitRun(t, f, 3*time.Minute, func(r *validationv1alpha1.ValidationRun) bool {
		return r.Status.Phase == validationv1alpha1.PhaseCompleted
	})
	uid := func(name string) string {
		return string(must[*nsObject](t)(suite.Admin.Kube.CoreV1().Namespaces().Get(t.Context(), name, metav1.GetOptions{})).UID)
	}
	locks := must[[]runcontrol.TargetLock](t)(runcontrol.TargetLockSet(run.Spec.Target, []operatorconfig.NamespaceIdentity{{Name: unguard, UID: uid(unguard)}}))
	if len(locks) != 1 {
		t.Fatalf("want one deterministic lock, got %+v", locks)
	}
	holder, now := string(run.UID), metav1.NewMicroTime(time.Now())
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: locks[0].Namespace, Name: locks[0].Name, Labels: map[string]string{runexec.LabelRunID: holder, runcontrol.LockTargetLabel: locks[0].Form}},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: &holder, AcquireTime: &now},
	}
	if err := controller(t).Client.Create(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
	if err := suite.Admin.Client.Get(t.Context(), client.ObjectKeyFromObject(lease), &coordinationv1.Lease{}); err != nil {
		t.Fatalf("correlated lease not observed: %v", err)
	}
	if err := suite.Admin.Client.Delete(t.Context(), run.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	gone(t, client.ObjectKeyFromObject(run), &validationv1alpha1.ValidationRun{}, 3*time.Minute)
	gone(t, client.ObjectKeyFromObject(lease), &coordinationv1.Lease{}, time.Minute)
	leases := must[*coordinationv1.LeaseList](t)(suite.Admin.Kube.CoordinationV1().Leases("").List(t.Context(), metav1.ListOptions{LabelSelector: runexec.LabelRunID + "=" + holder}))
	if len(leases.Items) != 0 || correlatedObjects(t, holder) != 0 {
		t.Fatalf("run-labelled objects remain: %d leases", len(leases.Items))
	}
}
