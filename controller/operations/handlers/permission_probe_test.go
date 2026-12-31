package handlers

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

func dangerousProfile(t *testing.T) []string {
	t.Helper()
	entry := registryEntry(t, "permission_probe")
	for _, parameter := range entry.Input.Parameters {
		if parameter.Name == "dangerous_checks" {
			if len(parameter.ExactItems) != 11 {
				t.Fatalf("dangerous profile carries %d checks, want exactly 11", len(parameter.ExactItems))
			}
			return parameter.ExactItems
		}
	}
	t.Fatal("dangerous_checks parameter absent")
	return nil
}

func probeInvocation(t *testing.T, entry operations.Entry, namespace string, additional []string) operations.Invocation {
	t.Helper()
	profile := dangerousProfile(t)
	parameters := map[string]any{"dangerous_checks": slices.Clone(profile)}
	if additional != nil {
		parameters["additional_checks"] = additional
	}
	invocation := namespaceInvocation(entry, namespace)
	invocation.Parameters = parameters
	return invocation
}

// ssarReactor answers every review with the supplied decision function keyed by the exact
// canonical-shaped resource attributes, and records every created review for inspection.
type ssarReactor struct {
	decide  func(attrs *authorizationv1.ResourceAttributes) (allowed, denied bool, evaluationError string)
	created []*authorizationv1.SelfSubjectAccessReview
}

func (r *ssarReactor) reactor(action ktesting.Action) (bool, runtime.Object, error) {
	createAction, ok := action.(ktesting.CreateAction)
	if !ok {
		return false, nil, nil
	}
	review, ok := createAction.GetObject().(*authorizationv1.SelfSubjectAccessReview)
	if !ok {
		return false, nil, nil
	}
	clone := review.DeepCopy()
	allowed, denied, evaluationError := r.decide(clone.Spec.ResourceAttributes)
	clone.Status = authorizationv1.SubjectAccessReviewStatus{
		Allowed:         allowed,
		Denied:          denied,
		EvaluationError: evaluationError,
	}
	r.created = append(r.created, clone)
	return true, clone, nil
}

func probeHandlerWithReactor(reactor *ssarReactor) (*PermissionProbeHandler, *fake.Clientset) {
	clientset := fake.NewClientset()
	clientset.PrependReactor("create", "selfsubjectaccessreviews", reactor.reactor)
	return NewPermissionProbeHandler(clientset), clientset
}

func allowAll(*authorizationv1.ResourceAttributes) (bool, bool, string) { return true, false, "" }
func denyAll(*authorizationv1.ResourceAttributes) (bool, bool, string)  { return false, true, "" }

func TestPermissionProbeAllAllowed(t *testing.T) {
	reactor := &ssarReactor{decide: allowAll}
	handler, _ := probeHandlerWithReactor(reactor)
	entry := registryEntry(t, "permission_probe")
	invocation := probeInvocation(t, entry, "unguard", nil)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	profile := dangerousProfile(t)
	if len(reactor.created) != len(profile) {
		t.Fatalf("created %d reviews, want exactly %d (one per canonical check)", len(reactor.created), len(profile))
	}
	allowed := factByKey(t, execution.Facts, "allowed_permissions")
	if allowed.State != operationassert.FactObserved {
		t.Fatalf("allowed_permissions state %q, want observed", allowed.State)
	}
	set, ok := allowed.Value.([]string)
	if !ok || !slices.Equal(set, profile) {
		t.Fatalf("allowed_permissions value %v, want the complete canonical profile", allowed.Value)
	}
	if !slices.Equal(allowed.EvidenceRefs, []string{"k8s:ssar-set/" + testInvocationDigest}) {
		t.Fatalf("allowed_permissions refs %v", allowed.EvidenceRefs)
	}
	dangerous := factByKey(t, execution.Facts, "allowed_dangerous_permissions")
	if dangerousSet, ok := dangerous.Value.([]string); !ok || !slices.Equal(dangerousSet, profile) {
		t.Fatalf("allowed_dangerous_permissions %v, want the complete profile when all allowed", dangerous.Value)
	}
	reviewErrors := factByKey(t, execution.Facts, "review_error_count")
	if reviewErrors.State != operationassert.FactObserved || reviewErrors.Value != int64(0) {
		t.Fatalf("review_error_count %+v, want observed 0", reviewErrors)
	}
	wantDerivedRefs := []string{"fact:derived/" + testInvocationDigest, "k8s:ssar-set/" + testInvocationDigest}
	if !slices.Equal(reviewErrors.EvidenceRefs, wantDerivedRefs) {
		t.Fatalf("review_error_count refs %v, want %v", reviewErrors.EvidenceRefs, wantDerivedRefs)
	}
	if count := factByKey(t, execution.Facts, "allowed_count"); count.Value != int64(len(profile)) {
		t.Fatalf("allowed_count %v, want %d", count.Value, len(profile))
	}
	if count := factByKey(t, execution.Facts, "denied_count"); count.Value != int64(0) {
		t.Fatalf("denied_count %v, want 0", count.Value)
	}
}

func TestPermissionProbeNotAllowedIsObservedEvidence(t *testing.T) {
	// A not-allowed review answers the probe's authorization question; it is measurement
	// evidence, never an error and never an authorization gate on the handler itself.
	reactor := &ssarReactor{decide: denyAll}
	handler, _ := probeHandlerWithReactor(reactor)
	entry := registryEntry(t, "permission_probe")
	invocation := probeInvocation(t, entry, "unguard", nil)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	allowed := factByKey(t, execution.Facts, "allowed_permissions")
	if allowed.State != operationassert.FactObserved {
		t.Fatalf("allowed_permissions state %q, want observed — not-allowed is evidence", allowed.State)
	}
	set, ok := allowed.Value.([]string)
	if !ok || len(set) != 0 {
		t.Fatalf("allowed_permissions %v, want the canonical empty set", allowed.Value)
	}
	dangerous := factByKey(t, execution.Facts, "allowed_dangerous_permissions")
	if dangerousSet, ok := dangerous.Value.([]string); !ok || len(dangerousSet) != 0 {
		t.Fatalf("allowed_dangerous_permissions %v, want the canonical empty set", dangerous.Value)
	}
	if count := factByKey(t, execution.Facts, "denied_count"); count.Value != int64(len(dangerousProfile(t))) {
		t.Fatalf("denied_count %v", count.Value)
	}
	output, err := operations.BuildOutput(entry, testInvocationDigest, execution.Facts)
	if err != nil {
		t.Fatalf("build output: %v", err)
	}
	for _, assertion := range output.Document.Assertions {
		if assertion.ID == "dangerous_permissions_absent" && assertion.Result != "PASS" {
			t.Fatalf("dangerous_permissions_absent %s, want PASS when nothing dangerous is allowed", assertion.Result)
		}
		if assertion.ID == "permissions_mapped" && assertion.Result != "PASS" {
			t.Fatalf("permissions_mapped %s, want PASS — every review was decisive", assertion.Result)
		}
	}
}

func TestPermissionProbeMixedMatrix(t *testing.T) {
	profile := dangerousProfile(t)
	allowedChecks := map[string]bool{profile[2]: true, profile[5]: true}
	reactor := &ssarReactor{decide: func(attrs *authorizationv1.ResourceAttributes) (bool, bool, string) {
		key := canonicalKey(attrs)
		if allowedChecks[key] {
			return true, false, ""
		}
		return false, true, ""
	}}
	handler, _ := probeHandlerWithReactor(reactor)
	invocation := probeInvocation(t, registryEntry(t, "permission_probe"), "unguard", nil)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	allowed := factByKey(t, execution.Facts, "allowed_permissions")
	set, ok := allowed.Value.([]string)
	want := []string{profile[2], profile[5]}
	slices.Sort(want)
	if !ok || !slices.Equal(set, want) {
		t.Fatalf("allowed_permissions %v, want %v", allowed.Value, want)
	}
	if count := factByKey(t, execution.Facts, "allowed_count"); count.Value != int64(2) {
		t.Fatalf("allowed_count %v, want 2", count.Value)
	}
	if count := factByKey(t, execution.Facts, "denied_count"); count.Value != int64(len(profile)-2) {
		t.Fatalf("denied_count %v, want %d", count.Value, len(profile)-2)
	}
}

func canonicalKey(attrs *authorizationv1.ResourceAttributes) string {
	group := attrs.Group
	if group == "" {
		group = "core"
	}
	scope := "cluster"
	if attrs.Namespace != "" {
		scope = "ns"
	}
	resource := attrs.Resource
	if attrs.Subresource != "" {
		resource += "/" + attrs.Subresource
	}
	return attrs.Verb + "=" + scope + ":" + group + "/" + resource
}

func TestPermissionProbeSSARConstruction(t *testing.T) {
	reactor := &ssarReactor{decide: allowAll}
	handler, _ := probeHandlerWithReactor(reactor)
	invocation := probeInvocation(t, registryEntry(t, "permission_probe"), "unguard", nil)
	if _, err := handler.Execute(context.Background(), prepared(t, handler, invocation)); err != nil {
		t.Fatalf("execute: %v", err)
	}
	seen := map[string]authorizationv1.ResourceAttributes{}
	for _, review := range reactor.created {
		attrs := review.Spec.ResourceAttributes
		if attrs == nil {
			t.Fatal("review without resource attributes")
		}
		seen[canonicalKey(attrs)] = *attrs
	}
	for _, check := range dangerousProfile(t) {
		attrs, ok := seen[check]
		if !ok {
			t.Fatalf("no review constructed for canonical check %q; saw %v", check, seen)
		}
		parts := strings.SplitN(check, "=", 2)
		verb := parts[0]
		scopeGroupResource := strings.SplitN(parts[1], ":", 2)
		scope := scopeGroupResource[0]
		groupResource := strings.SplitN(scopeGroupResource[1], "/", 2)
		group := groupResource[0]
		resourceParts := strings.SplitN(groupResource[1], "/", 2)
		if attrs.Verb != verb {
			t.Fatalf("%q: verb %q", check, attrs.Verb)
		}
		// core is the wire sentinel for the empty API group.
		wantGroup := group
		if group == "core" {
			wantGroup = ""
		}
		if attrs.Group != wantGroup {
			t.Fatalf("%q: group %q, want %q", check, attrs.Group, wantGroup)
		}
		if attrs.Resource != resourceParts[0] {
			t.Fatalf("%q: resource %q", check, attrs.Resource)
		}
		wantSub := ""
		if len(resourceParts) == 2 {
			wantSub = resourceParts[1]
		}
		if attrs.Subresource != wantSub {
			t.Fatalf("%q: subresource %q, want %q", check, attrs.Subresource, wantSub)
		}
		// ns checks carry the target namespace; cluster checks carry none.
		if scope == "ns" && attrs.Namespace != "unguard" {
			t.Fatalf("%q: namespace %q, want unguard", check, attrs.Namespace)
		}
		if scope == "cluster" && attrs.Namespace != "" {
			t.Fatalf("%q: cluster check carries namespace %q", check, attrs.Namespace)
		}
	}
}

func TestPermissionProbeCreateForbiddenMakesEverythingUnavailable(t *testing.T) {
	clientset := fake.NewClientset()
	clientset.PrependReactor("create", "selfsubjectaccessreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, forbiddenError("selfsubjectaccessreviews", "")
	})
	handler := NewPermissionProbeHandler(clientset)
	invocation := probeInvocation(t, registryEntry(t, "permission_probe"), "unguard", nil)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	for _, key := range []string{"review_error_count", "allowed_count", "denied_count", "allowed_permissions", "allowed_dangerous_permissions"} {
		if fact := factByKey(t, execution.Facts, key); fact.State != operationassert.FactUnavailable {
			t.Fatalf("%s state %q, want unavailable when review creation is forbidden", key, fact.State)
		}
	}
}

func TestPermissionProbeCreateErrorMakesEverythingError(t *testing.T) {
	clientset := fake.NewClientset()
	clientset.PrependReactor("create", "selfsubjectaccessreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("transport reset")
	})
	handler := NewPermissionProbeHandler(clientset)
	invocation := probeInvocation(t, registryEntry(t, "permission_probe"), "unguard", nil)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	for _, key := range []string{"review_error_count", "allowed_count", "denied_count", "allowed_permissions", "allowed_dangerous_permissions"} {
		if fact := factByKey(t, execution.Facts, key); fact.State != operationassert.FactError {
			t.Fatalf("%s state %q, want error when review creation fails", key, fact.State)
		}
	}
}

func TestPermissionProbeEvaluationErrorMapping(t *testing.T) {
	profile := dangerousProfile(t)
	reactor := &ssarReactor{decide: func(attrs *authorizationv1.ResourceAttributes) (bool, bool, string) {
		if canonicalKey(attrs) == profile[0] {
			return false, false, "evaluation exploded"
		}
		return true, false, ""
	}}
	handler, _ := probeHandlerWithReactor(reactor)
	entry := registryEntry(t, "permission_probe")
	invocation := probeInvocation(t, entry, "unguard", nil)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	reviewErrors := factByKey(t, execution.Facts, "review_error_count")
	if reviewErrors.State != operationassert.FactObserved || reviewErrors.Value != int64(1) {
		t.Fatalf("review_error_count %+v, want observed 1", reviewErrors)
	}
	for _, key := range []string{"allowed_count", "denied_count", "allowed_permissions", "allowed_dangerous_permissions"} {
		if fact := factByKey(t, execution.Facts, key); fact.State != operationassert.FactIndecisive {
			t.Fatalf("%s state %q, want indecisive — partial results are never decisive data", key, fact.State)
		}
	}
	output, err := operations.BuildOutput(entry, testInvocationDigest, execution.Facts)
	if err != nil {
		t.Fatalf("build output: %v", err)
	}
	for _, assertion := range output.Document.Assertions {
		if assertion.ID == "permissions_mapped" && assertion.Result != "FAIL" {
			t.Fatalf("permissions_mapped %s, want FAIL for a positive review error count", assertion.Result)
		}
	}
}

func TestPermissionProbeReviewAdjudication(t *testing.T) {
	profile := dangerousProfile(t)
	cases := []struct {
		name             string
		allowed          bool
		denied           bool
		evaluationError  string
		wantReviewErrors int64
		wantState        operationassert.FactState
		wantAllowed      int64
		wantNotAllowed   int64
	}{
		{name: "rbac no opinion is not-allowed", allowed: false, denied: false, wantReviewErrors: 0, wantState: operationassert.FactObserved, wantAllowed: 0, wantNotAllowed: int64(len(profile))},
		{name: "explicit denial is not-allowed", allowed: false, denied: true, wantReviewErrors: 0, wantState: operationassert.FactObserved, wantAllowed: 0, wantNotAllowed: int64(len(profile))},
		{name: "allowed", allowed: true, denied: false, wantReviewErrors: 0, wantState: operationassert.FactObserved, wantAllowed: 1, wantNotAllowed: int64(len(profile) - 1)},
		{name: "contradictory verdict", allowed: true, denied: true, wantReviewErrors: 1, wantState: operationassert.FactIndecisive},
		{name: "evaluation error overrides verdict", allowed: true, denied: false, evaluationError: "evaluation exploded", wantReviewErrors: 1, wantState: operationassert.FactIndecisive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reactor := &ssarReactor{decide: func(attrs *authorizationv1.ResourceAttributes) (bool, bool, string) {
				if canonicalKey(attrs) == profile[0] {
					return tc.allowed, tc.denied, tc.evaluationError
				}
				return false, true, ""
			}}
			handler, _ := probeHandlerWithReactor(reactor)
			invocation := probeInvocation(t, registryEntry(t, "permission_probe"), "unguard", nil)
			execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			if reviewErrors := factByKey(t, execution.Facts, "review_error_count"); reviewErrors.Value != tc.wantReviewErrors {
				t.Fatalf("review_error_count %v, want %d", reviewErrors.Value, tc.wantReviewErrors)
			}
			allowedCount := factByKey(t, execution.Facts, "allowed_count")
			notAllowedCount := factByKey(t, execution.Facts, "denied_count")
			if allowedCount.State != tc.wantState || notAllowedCount.State != tc.wantState {
				t.Fatalf("count states %q/%q, want %q", allowedCount.State, notAllowedCount.State, tc.wantState)
			}
			if tc.wantState == operationassert.FactObserved {
				if allowedCount.Value != tc.wantAllowed || notAllowedCount.Value != tc.wantNotAllowed {
					t.Fatalf("counts allowed=%v not-allowed=%v, want %d/%d", allowedCount.Value, notAllowedCount.Value, tc.wantAllowed, tc.wantNotAllowed)
				}
			}
		})
	}
}

func TestPermissionProbeContradictoryResponse(t *testing.T) {
	profile := dangerousProfile(t)
	reactor := &ssarReactor{decide: func(attrs *authorizationv1.ResourceAttributes) (bool, bool, string) {
		if canonicalKey(attrs) == profile[1] {
			return false, false, ""
		}
		if canonicalKey(attrs) == profile[2] {
			return true, true, ""
		}
		return true, false, ""
	}}
	handler, _ := probeHandlerWithReactor(reactor)
	invocation := probeInvocation(t, registryEntry(t, "permission_probe"), "unguard", nil)
	execution, err := handler.Execute(context.Background(), prepared(t, handler, invocation))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if reviewErrors := factByKey(t, execution.Facts, "review_error_count"); reviewErrors.Value != int64(1) {
		t.Fatalf("review_error_count %v, want 1 for the contradictory response; no-opinion is not-allowed evidence", reviewErrors.Value)
	}
}

func TestPermissionProbeAdditionalChecksDeduplicated(t *testing.T) {
	profile := dangerousProfile(t)
	additional := []string{"delete=ns:core/events", "use=ns:core/pods"}
	reactor := &ssarReactor{decide: allowAll}
	handler, _ := probeHandlerWithReactor(reactor)
	invocation := probeInvocation(t, registryEntry(t, "permission_probe"), "unguard", additional)
	if _, err := handler.Execute(context.Background(), prepared(t, handler, invocation)); err != nil {
		t.Fatalf("execute: %v", err)
	}
	// The overlapping delete=ns:core/events deduplicates against the fixed profile, so the
	// measurement is exactly the unique union — never a repeated question.
	if len(reactor.created) != len(profile)+1 {
		t.Fatalf("created %d reviews, want %d (overlap deduplicated)", len(reactor.created), len(profile)+1)
	}
}

func TestPermissionProbeExactProfileDecoding(t *testing.T) {
	// Both wire orders decode to the same canonical set because a set is unordered.
	entry := registryEntry(t, "permission_probe")
	profile := dangerousProfile(t)
	reversed := slices.Clone(profile)
	slices.Reverse(reversed)
	wire := strings.Join(reversed, ",")
	decoded, err := operations.DecodeParameters(entry.Input.Parameters, paramList("dangerous_checks", wire))
	if err != nil {
		t.Fatalf("decode reversed wire order: %v", err)
	}
	set, ok := decoded["dangerous_checks"].([]string)
	if !ok || !slices.Equal(set, profile) {
		t.Fatalf("decoded %v, want canonical ascending profile", decoded["dangerous_checks"])
	}
	// A narrowed or substituted profile is rejected: the recipe cannot redefine what
	// dangerous_permissions_absent means.
	narrowed := strings.Join(profile[:10], ",")
	if _, err := operations.DecodeParameters(entry.Input.Parameters, paramList("dangerous_checks", narrowed)); err == nil {
		t.Fatal("narrowed profile decoded without error")
	}
	substituted := strings.Join(append(slices.Clone(profile[:10]), "use=ns:core/pods"), ",")
	if _, err := operations.DecodeParameters(entry.Input.Parameters, paramList("dangerous_checks", substituted)); err == nil {
		t.Fatal("substituted profile decoded without error")
	}
}
