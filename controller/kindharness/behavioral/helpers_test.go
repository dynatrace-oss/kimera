//go:build kindharness

package behavioral

import (
	"context"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

const (
	unguard = "unguard"
	system  = "kimera-system"
)

func must[T any](t *testing.T) func(T, error) T {
	t.Helper()
	return func(value T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

func uuid(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func controller(t *testing.T) *harnesskit.Clients {
	t.Helper()
	return must[*harnesskit.Clients](t)(suite.Runtime.ControllerClients())
}

func ledger(t *testing.T) *auditcompare.LedgerWriter {
	t.Helper()
	return must[*auditcompare.LedgerWriter](t)(suite.Runtime.Ledger(suite.Admin, suite.Root+"/controller/config/admission"))
}

func probeImage(t *testing.T) string {
	t.Helper()
	return must[*harnesskit.State](t)(suite.State()).Images["probe"].DigestRef
}

func createNamespace(t *testing.T, name string) {
	t.Helper()
	if err := harnesskit.EnsureNamespace(t.Context(), suite.Admin, name); err != nil {
		t.Fatal(err)
	}
}

func deletePod(t *testing.T, namespace, name string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := suite.Admin.Kube.CoreV1().Pods(namespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		t.Errorf("delete pod %s: %v", name, err)
	}
}

// waitFinished returns the terminal pod and its log.
func waitFinished(t *testing.T, pod *corev1.Pod) (*corev1.Pod, string) {
	t.Helper()
	done := must[*corev1.Pod](t)(harnesskit.WaitPod(t.Context(), suite.Admin, pod.Namespace, pod.Name, 90*time.Second, harnesskit.Finished))
	logs := must[string](t)(harnesskit.PodLogs(t.Context(), suite.Admin, pod.Namespace, pod.Name))
	return done, logs
}

type unstructuredObject = unstructured.Unstructured

type nsObject = corev1.Namespace

func templateOf(pod *corev1.Pod, labels map[string]string) corev1.PodTemplateSpec {
	return corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: pod.Spec}
}

func nameSelector(name string) fields.Selector {
	return fields.OneTermEqualSelector("metadata.name", name)
}
