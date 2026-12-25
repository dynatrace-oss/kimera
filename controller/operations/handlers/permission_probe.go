package handlers

import (
	"context"
	"slices"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

// PermissionProbeHandler measures authorizer verdicts for fixed and additional permission checks.
// A not-allowed review is measurement evidence, never authorization for the probe itself.
type PermissionProbeHandler struct {
	client kubernetes.Interface
}

func NewPermissionProbeHandler(client kubernetes.Interface) *PermissionProbeHandler {
	return &PermissionProbeHandler{client: client}
}

func (h *PermissionProbeHandler) Prepare(_ context.Context, _ operations.Invocation) (operations.Preparation, error) {
	return operations.Preparation{}, nil
}

func (h *PermissionProbeHandler) Observe(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.Observation, error) {
	return operations.Observation{Disposition: operations.ObservationAbsent}, nil
}

func (h *PermissionProbeHandler) Cleanup(_ context.Context, _ operations.PreparedOperation, _ operations.ReceiptFacts) (operations.CleanupResult, error) {
	return operations.CleanupResult{Absent: true}, nil
}

// reviewOutcome is the classified result of one SSAR measurement step.
type reviewOutcome struct {
	check       permissionCheck
	created     bool
	forbidden   bool
	failed      bool
	allowed     bool
	reviewError bool
}

func (h *PermissionProbeHandler) Execute(ctx context.Context, operation operations.PreparedOperation) (operations.Execution, error) {
	invocation := operation.Invocation
	namespace := invocation.Target.Name
	digest := invocation.InvocationDigest
	dangerous := stringSet(invocation.Parameters["dangerous_checks"])
	additional := stringSet(invocation.Parameters["additional_checks"])
	union := slices.Clone(dangerous)
	for _, check := range additional {
		if !slices.Contains(union, check) {
			union = append(union, check)
		}
	}
	slices.Sort(union)
	dangerousMembership := map[string]bool{}
	for _, check := range dangerous {
		dangerousMembership[check] = true
	}

	ssarRef := "k8s:ssar-set/" + digest
	derivedRef := "fact:derived/" + digest
	outcomes := make([]reviewOutcome, 0, len(union))
	for _, canonical := range union {
		check := parsePermissionCheck(canonical)
		attributes := &authorizationv1.ResourceAttributes{
			Verb:        check.verb,
			Group:       check.apiGroup(),
			Resource:    check.resource,
			Subresource: check.subresource,
		}
		if check.namespaced {
			attributes.Namespace = namespace
		}
		review := &authorizationv1.SelfSubjectAccessReview{
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: attributes},
		}
		outcome := reviewOutcome{check: check}
		created, err := h.client.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
		switch {
		case err == nil:
			outcome.created = true
		case apierrors.IsForbidden(err):
			outcome.forbidden = true
		default:
			outcome.failed = true
		}
		if outcome.created {
			status := created.Status
			outcome.reviewError = status.EvaluationError != "" || (status.Allowed && status.Denied)
			outcome.allowed = !outcome.reviewError && status.Allowed
		}
		outcomes = append(outcomes, outcome)
	}

	anyCreateError := false
	anyCreateForbidden := false
	for _, outcome := range outcomes {
		anyCreateError = anyCreateError || outcome.failed
		anyCreateForbidden = anyCreateForbidden || outcome.forbidden
	}

	baseRefs := []string{ssarRef}
	derivedRefs := []string{derivedRef, ssarRef}
	switch {
	case anyCreateError:
		// Non-403 creation failure: no verdict set exists at all, so every fact is error.
		return uniformFacts(baseRefs, operationassert.FactError), nil
	case anyCreateForbidden:
		return uniformFacts(baseRefs, operationassert.FactUnavailable), nil
	}

	reviewErrorCount := int64(0)
	allowedCount := int64(0)
	notAllowedCount := int64(0)
	allowedPermissions := []string{}
	allowedDangerous := []string{}
	for _, outcome := range outcomes {
		if outcome.reviewError {
			reviewErrorCount++
			continue
		}
		if outcome.allowed {
			allowedCount++
			allowedPermissions = append(allowedPermissions, outcome.check.canonical)
			if dangerousMembership[outcome.check.canonical] {
				allowedDangerous = append(allowedDangerous, outcome.check.canonical)
			}
		} else {
			notAllowedCount++
		}
	}

	resultState := operationassert.FactObserved
	if reviewErrorCount != 0 {
		// One non-decisive review makes every permission-result fact indecisive: partial
		// results are never decisive data.
		resultState = operationassert.FactIndecisive
	}
	// The derived marker appears exactly when the derivation completed; an indecisive
	// derivation carries the measurement references alone.
	countRefs := baseRefs
	if resultState == operationassert.FactObserved {
		countRefs = derivedRefs
	}
	facts := []operations.FactInput{
		{
			Key:          "review_error_count",
			State:        operationassert.FactObserved,
			Source:       "derived",
			Value:        reviewErrorCount,
			EvidenceRefs: derivedRefs,
		},
		countFactWithSource("allowed_count", resultState, allowedCount, "derived", countRefs),
		countFactWithSource("denied_count", resultState, notAllowedCount, "derived", countRefs),
		setFact("allowed_permissions", resultState, allowedPermissions, "self_subject_access_review", baseRefs),
		setFact("allowed_dangerous_permissions", resultState, allowedDangerous, "self_subject_access_review", baseRefs),
	}
	return operations.Execution{Facts: facts}, nil
}

func uniformFacts(baseRefs []string, state operationassert.FactState) operations.Execution {
	return operations.Execution{Facts: []operations.FactInput{
		{Key: "review_error_count", State: state, Source: "derived", EvidenceRefs: baseRefs},
		{Key: "allowed_count", State: state, Source: "derived", EvidenceRefs: baseRefs},
		{Key: "denied_count", State: state, Source: "derived", EvidenceRefs: baseRefs},
		{Key: "allowed_permissions", State: state, Source: "self_subject_access_review", EvidenceRefs: baseRefs},
		{Key: "allowed_dangerous_permissions", State: state, Source: "self_subject_access_review", EvidenceRefs: baseRefs},
	}}
}

func countFactWithSource(key string, state operationassert.FactState, count int64, source string, refs []string) operations.FactInput {
	return operations.FactInput{
		Key:          key,
		State:        state,
		Source:       source,
		Value:        observedInt(state, count),
		EvidenceRefs: refs,
	}
}

func setFact(key string, state operationassert.FactState, members []string, source string, refs []string) operations.FactInput {
	fact := operations.FactInput{
		Key:          key,
		State:        state,
		Source:       source,
		EvidenceRefs: refs,
	}
	if state == operationassert.FactObserved {
		slices.Sort(members)
		fact.Value = members
	}
	return fact
}

func stringSet(value any) []string {
	items, _ := value.([]string)
	return items
}
