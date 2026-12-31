package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
	"github.com/dynatrace-oss/kimera/controller/operations/probeexec"
	"github.com/dynatrace-oss/kimera/controller/operations/probeproto"
)

const (
	probeTestImage = "registry.example/probe@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	probeTestOp    = "33333333-3333-4333-8333-333333333333"
)

type okVerifier struct{}

func (okVerifier) Verify(context.Context, string) error { return nil }

// fakeProbeRunner records the request and answers with respond(payload) or err.
type fakeProbeRunner struct {
	calls   []probeexec.ProbeRequest
	respond func(payload []byte) []byte
	err     error
}

func (f *fakeProbeRunner) Run(_ context.Context, req probeexec.ProbeRequest) ([]byte, error) {
	f.calls = append(f.calls, req)
	if f.err != nil {
		return nil, f.err
	}
	return f.respond(req.Payload), nil
}

func fileBoundaryResponse(result string) func([]byte) []byte {
	return func(payload []byte) []byte {
		sum := sha256.Sum256(payload)
		return fmt.Appendf(nil, `{"binary":"file_boundary","outcome":"completed","probe":"file_boundary","request_sha256":%q,"result":%s,"version":"kimera-probe/v1"}`,
			hex.EncodeToString(sum[:]), result)
	}
}

func boundaryInvocation(boundary any) operations.Invocation {
	invocation := namespaceInvocation(operations.Entry{}, "demo")
	invocation.OperationID = probeTestOp
	invocation.Parameters = map[string]any{boundaryParameter: boundary}
	return invocation
}

func probeHandler(runner probeexec.ProbeRunner) *ProbePodHandler {
	return NewProbePodHandler(okVerifier{}, runner, probeTestImage)
}

func TestProbePodHandlerPrepareBuildsFixedProbeRequest(t *testing.T) {
	runner := &fakeProbeRunner{respond: fileBoundaryResponse(`{"path_result":"absent"}`)}
	handler := probeHandler(runner)
	invocation := boundaryInvocation("docker_socket")
	operation := prepared(t, handler, invocation)

	if _, err := handler.Execute(context.Background(), operation); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("runner calls = %d, want 1", len(runner.calls))
	}
	call := runner.calls[0]
	if call.Image != probeTestImage {
		t.Fatalf("image = %q, want the configured image", call.Image)
	}
	want, err := probeproto.EncodeRequest(probeproto.Request{
		Version:          probeproto.Version,
		Probe:            probeproto.ProbeFileBoundary,
		OperationID:      probeTestOp,
		InvocationDigest: testInvocationDigest,
		DeadlineMS:       probeproto.DeadlineMS,
		Params:           probeproto.Params{Boundary: "docker_socket"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(call.Payload) != string(want) {
		t.Fatalf("payload = %s, want %s", call.Payload, want)
	}

	for name, boundary := range map[string]any{"unknown": "etc_shadow", "path": "/etc/shadow", "missing": nil} {
		t.Run(name, func(t *testing.T) {
			bad := &fakeProbeRunner{respond: fileBoundaryResponse(`{"path_result":"absent"}`)}
			if _, err := probeHandler(bad).Prepare(context.Background(), boundaryInvocation(boundary)); !errors.Is(err, probeproto.ErrInvalid) {
				t.Fatalf("prepare err = %v, want ErrInvalid", err)
			}
			if len(bad.calls) != 0 {
				t.Fatalf("runner calls = %d, want 0", len(bad.calls))
			}
		})
	}
}

func TestProbePodHandlerCleanupAbsentAfterSuccess(t *testing.T) {
	runner := &fakeProbeRunner{respond: fileBoundaryResponse(`{"path_result":"permitted"}`)}
	handler := probeHandler(runner)
	operation := prepared(t, handler, boundaryInvocation("sys_write"))

	execution, err := handler.Execute(context.Background(), operation)
	if err != nil {
		t.Fatal(err)
	}
	fact := execution.Facts[0]
	if fact.Key != pathResultFactKey || fact.State != operationassert.FactObserved || fact.Value != "permitted" || fact.Source != "probe_output" {
		t.Fatalf("fact = %+v, want observed permitted path_result from probe_output", fact)
	}
	cleanup, err := handler.Cleanup(context.Background(), operation, operations.ReceiptFacts{})
	if err != nil || !cleanup.Absent || cleanup.Foreign {
		t.Fatalf("cleanup = %+v, err %v, want absent", cleanup, err)
	}
}

func TestProbePodHandlerCleanupAfterInjectedFailure(t *testing.T) {
	runner := &fakeProbeRunner{err: errors.New("job failed")}
	handler := probeHandler(runner)
	operation := prepared(t, handler, boundaryInvocation("sys_write"))

	execution, err := handler.Execute(context.Background(), operation)
	if err != nil {
		t.Fatalf("runner failure must be an error fact, got err %v", err)
	}
	fact := execution.Facts[0]
	if fact.State != operationassert.FactError || fact.Value != nil {
		t.Fatalf("fact = %+v, want error state with nil value", fact)
	}
	cleanup, err := handler.Cleanup(context.Background(), operation, operations.ReceiptFacts{})
	if err != nil || !cleanup.Absent {
		t.Fatalf("cleanup = %+v, err %v, want absent", cleanup, err)
	}
}

func TestProbePodHandlerFailsClosedOnUnpinnedImage(t *testing.T) {
	runner := &fakeProbeRunner{respond: fileBoundaryResponse(`{"path_result":"absent"}`)}
	handler := NewProbePodHandler(okVerifier{}, runner, "registry.example/probe:latest")
	operation := prepared(t, handler, boundaryInvocation("docker_socket"))
	if _, err := handler.Execute(context.Background(), operation); !errors.Is(err, probeexec.ErrTagOnlyImage) {
		t.Fatalf("err = %v, want ErrTagOnlyImage", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("runner calls = %d, want 0", len(runner.calls))
	}
}

func TestPrivilegedBoundaryNeverReturnsFileContents(t *testing.T) {
	const secret = "root:x:0:0:secret-file-body"
	cases := map[string]string{
		"extra contents member": `{"contents":"` + secret + `","path_result":"permitted"}`,
		"contents as result":    `"` + secret + `"`,
		"path result as text":   `{"path_result":"` + secret + `"}`,
	}
	for name, result := range cases {
		t.Run(name, func(t *testing.T) {
			handler := probeHandler(&fakeProbeRunner{respond: fileBoundaryResponse(result)})
			operation := prepared(t, handler, boundaryInvocation("service_account_token"))
			execution, err := handler.Execute(context.Background(), operation)
			if err != nil {
				t.Fatal(err)
			}
			for _, fact := range execution.Facts {
				if fact.State != operationassert.FactError || fact.Value != nil {
					t.Fatalf("fact = %+v, want error state with nil value", fact)
				}
				if strings.Contains(fmt.Sprintf("%+v", fact), secret) {
					t.Fatalf("fact leaks file content: %+v", fact)
				}
			}
		})
	}

	handler := probeHandler(&fakeProbeRunner{respond: fileBoundaryResponse(`{"path_result":"denied"}`)})
	execution, err := handler.Execute(context.Background(), prepared(t, handler, boundaryInvocation("dev_mem")))
	if err != nil {
		t.Fatal(err)
	}
	value, isString := execution.Facts[0].Value.(string)
	if len(execution.Facts) != 1 || !isString || value != "denied" {
		t.Fatalf("facts = %+v, want one path_result fact holding only the path result", execution.Facts)
	}
}
