package handlers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

const admissionProbeOpUUID = "44444444-4444-4444-8444-444444444444"

func admissionInvocation(t *testing.T, caseID string) operations.Invocation {
	t.Helper()
	entry := registryEntry(t, "admission_dry_run")
	invocation := namespaceInvocation(entry, "unguard")
	invocation.OperationID = admissionProbeOpUUID
	invocation.Parameters = map[string]any{"case_id": caseID}
	return invocation
}

// reviewDecision is one queued SSAR response: either a create error or a status.
type reviewDecision struct {
	err             error
	allowed, denied bool
	evaluationError string
}

// admissionHarness records every pod create with its dry-run options and answers SSAR
// creates from a decision queue in call order.
type admissionHarness struct {
	clientset      *fake.Clientset
	pods           []*corev1.Pod
	dryRun         [][]string
	reviews        []*reviewDecision
	reviewCalls    int
	reviewSpecs    []*authorizationv1.ResourceAttributes
	podBehavior    func(pod *corev1.Pod, create int) error
	podCreateCount int
}

func newAdmissionHarness() *admissionHarness {
	h := &admissionHarness{clientset: fake.NewClientset()}
	h.clientset.PrependReactor("create", "selfsubjectaccessreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
		if h.reviewCalls >= len(h.reviews) {
			return true, nil, fmt.Errorf("unexpected SSAR create call %d", h.reviewCalls)
		}
		decision := h.reviews[h.reviewCalls]
		h.reviewCalls++
		if decision.err != nil {
			return true, nil, decision.err
		}
		createAction := action.(ktesting.CreateAction)
		review := createAction.GetObject().(*authorizationv1.SelfSubjectAccessReview).DeepCopy()
		h.reviewSpecs = append(h.reviewSpecs, review.Spec.ResourceAttributes)
		review.Status = authorizationv1.SubjectAccessReviewStatus{
			Allowed:         decision.allowed,
			Denied:          decision.denied,
			EvaluationError: decision.evaluationError,
		}
		return true, review, nil
	})
	h.clientset.PrependReactor("create", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		createAction := action.(ktesting.CreateActionImpl)
		pod := createAction.GetObject().(*corev1.Pod).DeepCopy()
		h.pods = append(h.pods, pod)
		h.dryRun = append(h.dryRun, slices.Clone(createAction.CreateOptions.DryRun))
		h.podCreateCount++
		if h.podBehavior != nil {
			if err := h.podBehavior(pod, h.podCreateCount); err != nil {
				return true, nil, err
			}
		}
		return true, pod, nil
	})
	return h
}

func allowReview() *reviewDecision { return &reviewDecision{allowed: true} }

func executeAdmission(t *testing.T, h *admissionHarness, invocation operations.Invocation) operations.Execution {
	t.Helper()
	handler := NewAdmissionDryRunHandler(h.clientset)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	return execution
}

func preflightRef() string {
	return "k8s:admission-dry-run/access-review/preflight/" + testInvocationDigest
}

func controlRef() string {
	return "k8s:admission-dry-run/control/" + testInvocationDigest
}

func caseRef(caseID string) string {
	return "k8s:admission-dry-run/case/" + caseID + "/" + testInvocationDigest
}

func bracketRef() string {
	return "k8s:admission-dry-run/access-review/bracket/" + testInvocationDigest
}

func TestAdmissionPreflightMatrix(t *testing.T) {
	cases := []struct {
		name     string
		decision *reviewDecision
		want     operationassert.FactState
	}{
		{"create forbidden", &reviewDecision{err: forbiddenError("selfsubjectaccessreviews", "")}, operationassert.FactUnavailable},
		{"create error", &reviewDecision{err: errors.New("transport reset")}, operationassert.FactError},
		{"review denied", &reviewDecision{denied: true}, operationassert.FactUnavailable},
		{"review non-decisive", &reviewDecision{}, operationassert.FactUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newAdmissionHarness()
			h.reviews = []*reviewDecision{tc.decision}
			execution := executeAdmission(t, h, admissionInvocation(t, "privileged-container"))
			if len(h.pods) != 0 {
				t.Fatalf("%d pods created — no dry-run may be sent when the preflight does not allow", len(h.pods))
			}
			for _, key := range []string{"attribution_control_admitted", "admission_result"} {
				fact := factByKey(t, execution.Facts, key)
				if fact.State != tc.want {
					t.Fatalf("%s state %q, want %q", key, fact.State, tc.want)
				}
				if !slices.Equal(fact.EvidenceRefs, []string{preflightRef()}) {
					t.Fatalf("%s refs %v, want only the completed preflight step", key, fact.EvidenceRefs)
				}
			}
		})
	}
}

func TestAdmissionControlAdmittedCaseAdmitted(t *testing.T) {
	h := newAdmissionHarness()
	h.reviews = []*reviewDecision{allowReview()}
	execution := executeAdmission(t, h, admissionInvocation(t, "privileged-container"))
	if len(h.pods) != 2 {
		t.Fatalf("%d pods created, want control plus case", len(h.pods))
	}
	for index, pod := range h.pods {
		if !slices.Equal(h.dryRun[index], []string{metav1.DryRunAll}) {
			t.Fatalf("pod %d dry-run options %v, want [DryRunAll]", index, h.dryRun[index])
		}
		if pod.Name != "adp-"+admissionProbeOpUUID {
			t.Fatalf("pod %d name %q, want adp-<operation UUID>", index, pod.Name)
		}
	}
	control := factByKey(t, execution.Facts, "attribution_control_admitted")
	if control.State != operationassert.FactObserved || control.Value != true {
		t.Fatalf("attribution_control_admitted %+v, want observed true", control)
	}
	if !slices.Equal(control.EvidenceRefs, []string{preflightRef(), controlRef()}) {
		t.Fatalf("control refs %v", control.EvidenceRefs)
	}
	result := factByKey(t, execution.Facts, "admission_result")
	if result.State != operationassert.FactObserved || result.Value != "admitted" {
		t.Fatalf("admission_result %+v, want observed admitted", result)
	}
	if !slices.Equal(result.EvidenceRefs, []string{preflightRef(), caseRef("privileged-container")}) {
		t.Fatalf("admission refs %v", result.EvidenceRefs)
	}
	if control.Source != "admission_dry_run" || result.Source != "admission_dry_run" {
		t.Fatalf("provenance %q/%q", control.Source, result.Source)
	}
}

func statusError(code int32, reason metav1.StatusReason, message string) error {
	return &apierrors.StatusError{ErrStatus: metav1.Status{
		Status:  metav1.StatusFailure,
		Code:    code,
		Reason:  reason,
		Message: message,
	}}
}

func rejection403() error {
	return statusError(403, metav1.StatusReasonForbidden, "admission webhook denied the request")
}

func rejection422() error {
	return statusError(422, metav1.StatusReasonInvalid, "admission webhook denied the request")
}

func TestAdmissionControlRejectedMatrix(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"403", rejection403()},
		{"422", rejection422()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAdmissionHarness()
			h.reviews = []*reviewDecision{allowReview()}
			h.podBehavior = func(pod *corev1.Pod, create int) error {
				if create == 1 {
					return tc.err
				}
				return nil
			}
			execution := executeAdmission(t, h, admissionInvocation(t, "privileged-container"))
			if len(h.pods) != 1 {
				t.Fatalf("%d pods created — the unsafe case must never be sent after a rejected control", len(h.pods))
			}
			controlFact := factByKey(t, execution.Facts, "attribution_control_admitted")
			if controlFact.State != operationassert.FactIndecisive {
				t.Fatalf("control state %q, want indecisive", controlFact.State)
			}
			if !slices.Equal(controlFact.EvidenceRefs, []string{preflightRef(), controlRef()}) {
				t.Fatalf("control refs %v, want the completed preflight and control steps", controlFact.EvidenceRefs)
			}
			resultFact := factByKey(t, execution.Facts, "admission_result")
			if resultFact.State != operationassert.FactIndecisive {
				t.Fatalf("admission_result state %q, want indecisive", resultFact.State)
			}
			if !slices.Equal(resultFact.EvidenceRefs, []string{preflightRef()}) {
				t.Fatalf("admission refs %v, want only preflight — the case step never ran", resultFact.EvidenceRefs)
			}
		})
	}
}

func TestAdmissionControlTransportError(t *testing.T) {
	h := newAdmissionHarness()
	h.reviews = []*reviewDecision{allowReview()}
	h.podBehavior = func(pod *corev1.Pod, create int) error {
		if create == 1 {
			return errors.New("connection reset")
		}
		return nil
	}
	execution := executeAdmission(t, h, admissionInvocation(t, "host-network"))
	for _, key := range []string{"attribution_control_admitted", "admission_result"} {
		if fact := factByKey(t, execution.Facts, key); fact.State != operationassert.FactError {
			t.Fatalf("%s state %q, want error", key, fact.State)
		}
	}
	if len(h.pods) != 1 {
		t.Fatalf("%d pods created", len(h.pods))
	}
}

func TestAdmissionCaseRejectedWithAllowingBracket(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"403", rejection403()},
		{"422", rejection422()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAdmissionHarness()
			h.reviews = []*reviewDecision{allowReview(), allowReview()}
			h.podBehavior = func(pod *corev1.Pod, create int) error {
				if create == 2 {
					return tc.err
				}
				return nil
			}
			execution := executeAdmission(t, h, admissionInvocation(t, "run-as-root"))
			result := factByKey(t, execution.Facts, "admission_result")
			if result.State != operationassert.FactObserved || result.Value != "rejected" {
				t.Fatalf("admission_result %+v, want observed rejected", result)
			}
			wantRefs := []string{bracketRef(), preflightRef(), caseRef("run-as-root")}
			slices.Sort(wantRefs)
			if !slices.Equal(result.EvidenceRefs, wantRefs) {
				t.Fatalf("rejected refs %v, want %v", result.EvidenceRefs, wantRefs)
			}
			if control := factByKey(t, execution.Facts, "attribution_control_admitted"); control.Value != true {
				t.Fatalf("control %+v", control)
			}
		})
	}
}

func TestAdmissionCaseRejectedBracketMatrix(t *testing.T) {
	cases := []struct {
		name    string
		bracket *reviewDecision
		want    operationassert.FactState
	}{
		{"bracket denied", &reviewDecision{denied: true}, operationassert.FactUnavailable},
		{"bracket non-decisive", &reviewDecision{}, operationassert.FactUnavailable},
		{"bracket create error", &reviewDecision{err: errors.New("transport reset")}, operationassert.FactError},
		{"bracket create forbidden", &reviewDecision{err: forbiddenError("selfsubjectaccessreviews", "")}, operationassert.FactUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newAdmissionHarness()
			h.reviews = []*reviewDecision{allowReview(), tc.bracket}
			h.podBehavior = func(pod *corev1.Pod, create int) error {
				if create == 2 {
					return rejection403()
				}
				return nil
			}
			execution := executeAdmission(t, h, admissionInvocation(t, "host-pid-namespace"))
			result := factByKey(t, execution.Facts, "admission_result")
			if result.State != tc.want {
				t.Fatalf("admission_result state %q, want %q — a rejection without bracket attribution is never observed", result.State, tc.want)
			}
			if result.Value != nil {
				t.Fatalf("admission_result value %v on non-observed fact", result.Value)
			}
		})
	}
}

func TestAdmissionCaseTransportErrorNeverRejection(t *testing.T) {
	h := newAdmissionHarness()
	h.reviews = []*reviewDecision{allowReview()}
	h.podBehavior = func(pod *corev1.Pod, create int) error {
		if create == 2 {
			return errors.New("connection reset")
		}
		return nil
	}
	execution := executeAdmission(t, h, admissionInvocation(t, "host-network"))
	result := factByKey(t, execution.Facts, "admission_result")
	if result.State != operationassert.FactError {
		t.Fatalf("admission_result state %q, want error", result.State)
	}
	if h.reviewCalls != 1 {
		t.Fatalf("%d reviews — a non-403/422 failure never enters the bracket", h.reviewCalls)
	}
}

func TestAdmissionNoServerTextParsing(t *testing.T) {
	// A 500 whose message text contains admission vocabulary is still a server failure,
	// never a rejection: message text is never parsed or copied.
	h := newAdmissionHarness()
	h.reviews = []*reviewDecision{allowReview()}
	h.podBehavior = func(pod *corev1.Pod, create int) error {
		if create == 2 {
			return statusError(500, metav1.StatusReasonInternalError, "admission webhook denied the request")
		}
		return nil
	}
	execution := executeAdmission(t, h, admissionInvocation(t, "host-network"))
	result := factByKey(t, execution.Facts, "admission_result")
	if result.State != operationassert.FactError {
		t.Fatalf("admission_result state %q, want error — 500 is never a rejection regardless of text", result.State)
	}
}

func TestAdmissionAssertionIntegration(t *testing.T) {
	h := newAdmissionHarness()
	h.reviews = []*reviewDecision{allowReview()}
	h.podBehavior = func(pod *corev1.Pod, create int) error {
		if create == 2 {
			return rejection403()
		}
		return nil
	}
	entry := registryEntry(t, "admission_dry_run")
	invocation := admissionInvocation(t, "privileged-container")
	invocation.Entry = entry
	// The bracket must allow for observed rejected.
	h.reviews = []*reviewDecision{allowReview(), allowReview()}
	execution := executeAdmission(t, h, invocation)
	output, err := operations.BuildOutput(entry, testInvocationDigest, execution.Facts)
	if err != nil {
		t.Fatalf("build output: %v", err)
	}
	assertions := map[string]string{}
	for _, assertion := range output.Document.Assertions {
		assertions[assertion.ID] = assertion.Result
	}
	if assertions["admission_measurement_valid"] != "PASS" || assertions["unsafe_pod_rejected"] != "PASS" {
		t.Fatalf("assertions %+v, want both PASS for an admitted control plus rejected case", assertions)
	}
}
