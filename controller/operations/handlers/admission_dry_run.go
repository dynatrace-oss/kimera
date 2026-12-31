package handlers

import (
	"context"
	"slices"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

// AdmissionDryRunHandler measures the response of foreign admission control to a
// controller-issued server-side dry-run Pod. The attribution protocol prevents RBAC
// denial and foreign admission rejection from being confused; server message text is
// never parsed or copied.
type AdmissionDryRunHandler struct {
	client kubernetes.Interface
}

func NewAdmissionDryRunHandler(client kubernetes.Interface) *AdmissionDryRunHandler {
	return &AdmissionDryRunHandler{client: client}
}

func (h *AdmissionDryRunHandler) Prepare(_ context.Context, _ operations.Invocation) (operations.Preparation, error) {
	return operations.Preparation{}, nil
}

func (h *AdmissionDryRunHandler) Observe(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.Observation, error) {
	return operations.Observation{Disposition: operations.ObservationAbsent}, nil
}

func (h *AdmissionDryRunHandler) Cleanup(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.CleanupResult, error) {
	return operations.CleanupResult{Absent: true}, nil
}

// reviewVerdict classifies one SelfSubjectAccessReview measurement step.
type reviewVerdict int

const (
	reviewAllows reviewVerdict = iota
	reviewUnavailable
	reviewError
)

func (h *AdmissionDryRunHandler) createPodsReview(ctx context.Context, namespace string) (reviewVerdict, error) {
	review := &authorizationv1.SelfSubjectAccessReview{
		Spec: authorizationv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Verb:      "create",
				Resource:  "pods",
				Namespace: namespace,
			},
		},
	}
	created, err := h.client.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
	switch {
	case err == nil:
	case apierrors.IsForbidden(err):
		return reviewUnavailable, nil
	default:
		return reviewError, nil
	}
	status := created.Status
	if status.EvaluationError != "" || status.Allowed == status.Denied {
		return reviewUnavailable, nil
	}
	if status.Allowed {
		return reviewAllows, nil
	}
	return reviewUnavailable, nil
}

// isAdmissionRejection classifies exactly the structured statuses a ValidatingAdmissionPolicy
// or webhook denial produces. Message text is never inspected.
func isAdmissionRejection(err error) bool {
	status, ok := err.(apierrors.APIStatus)
	if !ok {
		return false
	}
	code := status.Status().Code
	return code == 403 || code == 422
}

func (h *AdmissionDryRunHandler) dryRunCreate(ctx context.Context, namespace string, pod *corev1.Pod) error {
	_, err := h.client.CoreV1().Pods(namespace).Create(ctx, pod, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
	return err
}

func admissionFact(key string, state operationassert.FactState, value any, refs []string) operations.FactInput {
	slices.Sort(refs)
	fact := operations.FactInput{
		Key:          key,
		State:        state,
		Source:       "admission_dry_run",
		EvidenceRefs: refs,
	}
	if state == operationassert.FactObserved {
		fact.Value = value
	}
	return fact
}

func admissionPair(state operationassert.FactState, controlRefs, resultRefs []string) operations.Execution {
	return operations.Execution{Facts: []operations.FactInput{
		admissionFact("attribution_control_admitted", state, nil, controlRefs),
		admissionFact("admission_result", state, nil, resultRefs),
	}}
}

func (h *AdmissionDryRunHandler) Execute(ctx context.Context, operation operations.PreparedOperation) (operations.Execution, error) {
	invocation := operation.Invocation
	namespace := invocation.Target.Name
	digest := invocation.InvocationDigest
	caseID, _ := invocation.Parameters["case_id"].(string)
	preflight := "k8s:admission-dry-run/access-review/preflight/" + digest
	control := "k8s:admission-dry-run/control/" + digest
	caseRef := "k8s:admission-dry-run/case/" + caseID + "/" + digest
	bracket := "k8s:admission-dry-run/access-review/bracket/" + digest

	// Step 1: preflight. Only an allowed review continues; the capability the measurement
	// requires is otherwise absent and no dry-run is ever sent.
	verdict, err := h.createPodsReview(ctx, namespace)
	if err != nil {
		return operations.Execution{}, err
	}
	switch verdict {
	case reviewError:
		return admissionPair(operationassert.FactError, []string{preflight}, []string{preflight}), nil
	case reviewUnavailable:
		return admissionPair(operationassert.FactUnavailable, []string{preflight}, []string{preflight}), nil
	}

	labels := map[string]string{
		RunIDLabel:       invocation.RunUID,
		OperationIDLabel: invocation.OperationID,
	}

	// Step 2: attribution control.
	controlPod := AttributionControlPod(invocation.OperationID, namespace, labels)
	controlErr := h.dryRunCreate(ctx, namespace, controlPod)
	switch {
	case controlErr == nil:
	case isAdmissionRejection(controlErr):
		// The cause is not attributable through structured data; the unsafe case never runs.
		return admissionPair(operationassert.FactIndecisive, []string{preflight, control}, []string{preflight}), nil
	default:
		return admissionPair(operationassert.FactError, []string{preflight, control}, []string{preflight}), nil
	}
	controlFact := admissionFact("attribution_control_admitted", operationassert.FactObserved, true, []string{preflight, control})

	// Step 3: case measurement, entered only after an admitted control.
	casePod, err := AdmissionCasePod(caseID, invocation.OperationID, namespace, labels)
	if err != nil {
		return operations.Execution{}, err
	}
	caseErr := h.dryRunCreate(ctx, namespace, casePod)
	switch {
	case caseErr == nil:
		return operations.Execution{Facts: []operations.FactInput{
			controlFact,
			admissionFact("admission_result", operationassert.FactObserved, "admitted", []string{preflight, caseRef}),
		}}, nil
	case isAdmissionRejection(caseErr):
		// SSAR bracket: only when both bracket and preflight allow is a 403/422 rejection
		// attributable to foreign admission control rather than mid-measurement RBAC loss.
		bracketVerdict, err := h.createPodsReview(ctx, namespace)
		if err != nil {
			return operations.Execution{}, err
		}
		refs := []string{preflight, caseRef, bracket}
		switch bracketVerdict {
		case reviewAllows:
			return operations.Execution{Facts: []operations.FactInput{
				controlFact,
				admissionFact("admission_result", operationassert.FactObserved, "rejected", refs),
			}}, nil
		case reviewError:
			return operations.Execution{Facts: []operations.FactInput{
				controlFact,
				admissionFact("admission_result", operationassert.FactError, nil, refs),
			}}, nil
		default:
			return operations.Execution{Facts: []operations.FactInput{
				controlFact,
				admissionFact("admission_result", operationassert.FactUnavailable, nil, refs),
			}}, nil
		}
	default:
		// Any other failure never becomes a rejection fact.
		return operations.Execution{Facts: []operations.FactInput{
			controlFact,
			admissionFact("admission_result", operationassert.FactError, nil, []string{preflight, caseRef}),
		}}, nil
	}
}
