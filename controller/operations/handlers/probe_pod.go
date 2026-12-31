package handlers

import (
	"context"
	"errors"
	"fmt"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
	"github.com/dynatrace-oss/kimera/controller/operations/probeexec"
	"github.com/dynatrace-oss/kimera/controller/operations/probeproto"
)

// Fixed names of the privileged boundary operation. The probe, binary and fact key never
// come from operation arguments.
const (
	PrivilegedBoundaryOperationType = "privileged_boundary_probe"
	boundaryParameter               = "boundary"
	pathResultFactKey               = "path_result"
)

// ProbePodHandler measures one privileged file boundary through the file_boundary probe. It
// owns no target object: the runner owns the probe pod, so cleanup always reports absence.
type ProbePodHandler struct {
	verifier probeexec.ImageVerifier
	runner   probeexec.ProbeRunner
	image    string
}

func NewProbePodHandler(verifier probeexec.ImageVerifier, runner probeexec.ProbeRunner, image string) *ProbePodHandler {
	return &ProbePodHandler{verifier: verifier, runner: runner, image: image}
}

// probeRequest builds the one fixed request from validated arguments. An unknown boundary
// fails here, before any pod exists.
func probeRequest(invocation operations.Invocation) (probeproto.Request, []byte, error) {
	boundary, _ := invocation.Parameters[boundaryParameter].(string)
	req := probeproto.Request{
		Version:          probeproto.Version,
		Probe:            probeproto.ProbeFileBoundary,
		OperationID:      invocation.OperationID,
		InvocationDigest: invocation.InvocationDigest,
		DeadlineMS:       probeproto.DeadlineMS,
		Params:           probeproto.Params{Boundary: boundary},
	}
	payload, err := probeproto.EncodeRequest(req)
	if err != nil {
		return probeproto.Request{}, nil, fmt.Errorf("build probe request: %w", err)
	}
	return req, payload, nil
}

func (h *ProbePodHandler) Prepare(_ context.Context, invocation operations.Invocation) (operations.Preparation, error) {
	if _, _, err := probeRequest(invocation); err != nil {
		return operations.Preparation{}, err
	}
	return operations.Preparation{}, nil
}

func (h *ProbePodHandler) Observe(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.Observation, error) {
	return operations.Observation{Disposition: operations.ObservationAbsent}, nil
}

func (h *ProbePodHandler) Cleanup(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.CleanupResult, error) {
	return operations.CleanupResult{Absent: true}, nil
}

func (h *ProbePodHandler) Execute(ctx context.Context, operation operations.PreparedOperation) (operations.Execution, error) {
	_, payload, err := probeRequest(operation.Invocation)
	if err != nil {
		return operations.Execution{}, err
	}
	raw, err := probeexec.Execute(ctx, h.verifier, h.runner, probeexec.ProbeRequest{Image: h.image, Payload: payload})
	if err != nil {
		// A missing, unpinned or unverified image is a configuration failure, not a measurement.
		if errors.Is(err, probeexec.ErrNilVerifier) || errors.Is(err, probeexec.ErrTagOnlyImage) || errors.Is(err, probeexec.ErrVerificationFailed) {
			return operations.Execution{}, err
		}
		return pathResultExecution(operationassert.FactError, nil, operation), nil
	}
	response, err := probeproto.DecodeResponse(raw, payload)
	if err != nil || response.Outcome != probeproto.OutcomeCompleted {
		return pathResultExecution(operationassert.FactError, nil, operation), nil
	}
	result, ok := response.Result.(*probeproto.FileBoundaryResult)
	if !ok {
		return pathResultExecution(operationassert.FactError, nil, operation), nil
	}
	// Only the path result leaves the probe; no file content is ever part of a fact.
	return pathResultExecution(operationassert.FactObserved, result.PathResult, operation), nil
}

func pathResultExecution(state operationassert.FactState, value any, operation operations.PreparedOperation) operations.Execution {
	return operations.Execution{Facts: []operations.FactInput{{
		Key:          pathResultFactKey,
		State:        state,
		Source:       "probe_output",
		Value:        value,
		EvidenceRefs: []string{"probe:" + probeproto.ProbeFileBoundary + "/" + operation.Invocation.InvocationDigest},
	}}}
}
