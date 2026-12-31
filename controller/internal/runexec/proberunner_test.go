package runexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/dynatrace-oss/kimera/controller/operations/probeexec"
	"github.com/dynatrace-oss/kimera/controller/operations/probeproto"
)

type trustAll struct{}

func (trustAll) Verify(context.Context, string) error { return nil }

func probePayload(t *testing.T, req probeproto.Request) []byte {
	t.Helper()
	req.Version = probeproto.Version
	req.OperationID = jobTestOpUID
	req.InvocationDigest = strings.Repeat("b", 64)
	req.DeadlineMS = probeproto.DeadlineMS
	payload, err := probeproto.EncodeRequest(req)
	if err != nil {
		t.Fatalf("encode request: %v", err)
	}
	return payload
}

func tcpPayload(t *testing.T) []byte {
	t.Helper()
	return probePayload(t, probeproto.Request{Probe: probeproto.ProbeTCP, Params: probeproto.Params{Host: "example", Port: 80}})
}

func tcpResponse(payload []byte) string {
	sum := sha256.Sum256(payload)
	return `{"binary":"connectivity","outcome":"completed","probe":"tcp","request_sha256":"` + hex.EncodeToString(sum[:]) +
		`","result":{"attempts":1,"connect":"connected"},"version":"kimera-probe/v1"}`
}

// probeFixture returns a runner whose Job creation also creates a pod that terminated with message.
func probeFixture(t *testing.T, message string) (*JobProbeRunner, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(runexecScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := w.Create(ctx, obj, opts...); err != nil {
				return err
			}
			job, ok := obj.(*batchv1.Job)
			if !ok {
				return nil
			}
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: job.Name + "-pod", Namespace: job.Namespace, Labels: job.Spec.Template.Labels},
				Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
					Name:  probeContainerName,
					State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: message}},
				}}},
			}
			return w.Create(ctx, pod)
		},
	}).Build()
	return NewProbeRunner(NewJobMachine(c, c, runnerAccounts()), trustAll{}, validJobSpec(), time.Millisecond), c
}

func onlyJob(t *testing.T, c client.Client) batchv1.Job {
	t.Helper()
	var jobs batchv1.JobList
	if err := c.List(t.Context(), &jobs); err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	if len(jobs.Items) != 1 {
		t.Fatalf("jobs = %d, want 1", len(jobs.Items))
	}
	return jobs.Items[0]
}

func TestProbeCommandIsTheImageEntrypoint(t *testing.T) {
	tests := []struct {
		name    string
		request probeproto.Request
		want    string
	}{
		{"tcp", probeproto.Request{Probe: probeproto.ProbeTCP, Params: probeproto.Params{Host: "example", Port: 80}}, "/kimera-probe"},
		{"http", probeproto.Request{Probe: probeproto.ProbeHTTP, Params: probeproto.Params{Host: "example", Port: 80, Path: "/healthz"}}, "/kimera-probe"},
		{"capabilities", probeproto.Request{Probe: probeproto.ProbeCapabilities}, "/kimera-probe"},
		{"file_boundary", probeproto.Request{Probe: probeproto.ProbeFileBoundary, Params: probeproto.Params{Boundary: "dev_mem"}}, "/kimera-probe"},
		{"processes", probeproto.Request{Probe: probeproto.ProbeProcesses}, "/kimera-probe"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := probePayload(t, tt.request)
			runner, c := probeFixture(t, "")
			_, err := runner.Run(t.Context(), probeexec.ProbeRequest{Image: validJobSpec().Image, Payload: payload})
			if !errors.Is(err, ErrProbeUnavailable) {
				t.Fatalf("err = %v, want ErrProbeUnavailable", err)
			}
			container := onlyJob(t, c).Spec.Template.Spec.Containers[0]
			if len(container.Command) != 1 || container.Command[0] != tt.want {
				t.Fatalf("command = %v, want [%s]", container.Command, tt.want)
			}
			if len(container.Args) != 0 {
				t.Fatalf("args = %v, want none", container.Args)
			}
			var carried string
			for _, env := range container.Env {
				if env.Name == probeproto.RequestEnv {
					carried = env.Value
				}
			}
			if carried != string(payload) {
				t.Fatalf("request env = %q, want the encoded payload", carried)
			}
		})
	}
}

func TestMissingTerminationMessageIsUnavailableNotPass(t *testing.T) {
	payload := tcpPayload(t)
	tests := []struct {
		name    string
		message string
	}{
		{"empty message", ""},
		{"not json", "boom"},
		{"wrong request hash", strings.Replace(tcpResponse(payload), "request_sha256\":\"", "request_sha256\":\"0", 1)},
		{"truncated", tcpResponse(payload)[:40]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner, _ := probeFixture(t, tt.message)
			got, err := runner.Run(t.Context(), probeexec.ProbeRequest{Image: validJobSpec().Image, Payload: payload})
			if !errors.Is(err, ErrProbeUnavailable) || got != nil {
				t.Fatalf("got (%q, %v), want (nil, ErrProbeUnavailable)", got, err)
			}
		})
	}

	t.Run("no pod before deadline", func(t *testing.T) {
		c := fake.NewClientBuilder().WithScheme(runexecScheme(t)).Build()
		runner := NewProbeRunner(NewJobMachine(c, c, runnerAccounts()), trustAll{}, validJobSpec(), time.Millisecond)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		got, err := runner.Run(ctx, probeexec.ProbeRequest{Image: validJobSpec().Image, Payload: payload})
		if !errors.Is(err, ErrProbeUnavailable) || got != nil {
			t.Fatalf("got (%q, %v), want (nil, ErrProbeUnavailable)", got, err)
		}
	})

	t.Run("valid message is returned", func(t *testing.T) {
		runner, _ := probeFixture(t, tcpResponse(payload))
		got, err := runner.Run(t.Context(), probeexec.ProbeRequest{Image: validJobSpec().Image, Payload: payload})
		if err != nil || string(got) != tcpResponse(payload) {
			t.Fatalf("got (%q, %v), want the termination message", got, err)
		}
	})
}
