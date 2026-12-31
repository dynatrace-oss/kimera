package runexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/internal/sandbox"
	"github.com/dynatrace-oss/kimera/controller/operations/probeexec"
	"github.com/dynatrace-oss/kimera/controller/operations/probeproto"
)

// ErrProbeUnavailable marks a probe run that produced no valid response. It is never a pass.
var ErrProbeUnavailable = errors.New("probe result unavailable")

const (
	probeContainerName = "runner"
	// probeEntrypoint is the single path each kimera-probe/v1 image ships; the image selects the binary.
	probeEntrypoint sandbox.ProbeEntrypoint = "kimera-probe"
)

// JobProbeRunner runs one probe as a Job and reads the response from the container termination message.
type JobProbeRunner struct {
	machine  *JobMachine
	verifier probeexec.ImageVerifier
	base     JobSpec
	poll     time.Duration
}

// NewProbeRunner returns a runner that verifies every image before it creates a Job.
// base carries the namespace, identity, service-account class, resources and limits of the run.
func NewProbeRunner(machine *JobMachine, verifier probeexec.ImageVerifier, base JobSpec, poll time.Duration) *JobProbeRunner {
	return &JobProbeRunner{machine: machine, verifier: verifier, base: base, poll: poll}
}

// Run implements probeexec.ProbeRunner. An unverified image fails before any Job exists.
func (r *JobProbeRunner) Run(ctx context.Context, req probeexec.ProbeRequest) ([]byte, error) {
	return probeexec.Execute(ctx, r.verifier, jobLauncher{r}, req)
}

type jobLauncher struct{ *JobProbeRunner }

func (l jobLauncher) Run(ctx context.Context, req probeexec.ProbeRequest) ([]byte, error) {
	if len(req.Payload) > probeproto.MaxRequestBytes {
		return nil, fmt.Errorf("run probe: %w", probeproto.ErrInvalid)
	}
	var head struct {
		Probe string `json:"probe"`
	}
	if err := json.Unmarshal(req.Payload, &head); err != nil {
		return nil, fmt.Errorf("read probe name: %w: %w", probeproto.ErrInvalid, err)
	}
	if probeproto.BinaryFor(head.Probe) == "" {
		return nil, fmt.Errorf("select probe binary: %w", probeproto.ErrInvalid)
	}

	spec := l.base
	spec.Image = req.Image
	spec.Profile.Entrypoint = probeEntrypoint
	spec.Env = append(slices.Clone(l.base.Env), corev1.EnvVar{Name: probeproto.RequestEnv, Value: string(req.Payload)})
	job, err := l.machine.BuildJob(spec)
	if err != nil {
		return nil, err
	}
	if _, err := l.machine.CreateJob(ctx, job); err != nil {
		return nil, err
	}

	message, err := l.awaitMessage(ctx, job)
	if err != nil {
		return nil, err
	}
	if _, err := probeproto.DecodeResponse([]byte(message), req.Payload); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProbeUnavailable, err)
	}
	return []byte(message), nil
}

// awaitMessage polls the run's pods until the probe container terminates.
func (l jobLauncher) awaitMessage(ctx context.Context, job *batchv1.Job) (string, error) {
	ticker := time.NewTicker(l.poll)
	defer ticker.Stop()
	for {
		var pods corev1.PodList
		err := l.machine.reader.List(ctx, &pods, client.InNamespace(job.Namespace), client.MatchingLabels{
			LabelRunID:       job.Labels[LabelRunID],
			LabelOperationID: job.Labels[LabelOperationID],
		})
		if err != nil {
			return "", fmt.Errorf("%w: list probe pods: %w", ErrProbeUnavailable, err)
		}
		for i := range pods.Items {
			for _, status := range pods.Items[i].Status.ContainerStatuses {
				if status.Name == probeContainerName && status.State.Terminated != nil {
					if status.State.Terminated.Message == "" {
						return "", fmt.Errorf("%w: empty termination message", ErrProbeUnavailable)
					}
					return status.State.Terminated.Message, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("%w: %w", ErrProbeUnavailable, ctx.Err())
		case <-ticker.C:
		}
	}
}
