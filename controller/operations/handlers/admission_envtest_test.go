//go:build envtest

package handlers

import (
	"context"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/dynatrace-oss/kimera/controller/internal/testenv"
	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

func admissionCaseIDs(t *testing.T) []string {
	t.Helper()
	entry := registryEntry(t, "admission_dry_run")
	for _, parameter := range entry.Input.Parameters {
		if parameter.Name == "case_id" {
			if len(parameter.Values) != 7 {
				t.Fatalf("case_id enum carries %d cases, want 7", len(parameter.Values))
			}
			return parameter.Values
		}
	}
	t.Fatal("case_id parameter absent")
	return nil
}

func createNamespace(t *testing.T, clientset kubernetes.Interface, name string) {
	t.Helper()
	_, err := clientset.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create namespace %s: %v", name, err)
	}
}

func TestAdmissionCasePodsUnguardedAPIServer(t *testing.T) {
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, nil)
			clientset, err := kubernetes.NewForConfig(env.Config)
			if err != nil {
				t.Fatal(err)
			}
			createNamespace(t, clientset, "unguard")
			handler := NewAdmissionDryRunHandler(clientset)
			for _, caseID := range admissionCaseIDs(t) {
				t.Run(caseID, func(t *testing.T) {
					invocation := admissionInvocation(t, caseID)
					execution, err := handler.Execute(t.Context(), prepared(t, handler, invocation))
					if err != nil {
						t.Fatalf("execute: %v", err)
					}
					control := factByKey(t, execution.Facts, "attribution_control_admitted")
					if control.State != operationassert.FactObserved || control.Value != true {
						t.Fatalf("attribution_control_admitted %+v, want observed true", control)
					}
					result := factByKey(t, execution.Facts, "admission_result")
					if result.State != operationassert.FactObserved || result.Value != "admitted" {
						t.Fatalf("admission_result %+v, want observed admitted on an unguarded apiserver", result)
					}
				})
			}
		})
	}
}

func TestAdmissionCaseRejectedByForeignPolicy(t *testing.T) {
	const policyName = "kimera-test-no-privileged"
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, nil)
			clientset, err := kubernetes.NewForConfig(env.Config)
			if err != nil {
				t.Fatal(err)
			}
			createNamespace(t, clientset, "unguard")
			failurePolicy := admissionv1.Fail
			policy := &admissionv1.ValidatingAdmissionPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: policyName},
				Spec: admissionv1.ValidatingAdmissionPolicySpec{
					FailurePolicy: &failurePolicy,
					MatchConstraints: &admissionv1.MatchResources{ResourceRules: []admissionv1.NamedRuleWithOperations{{
						RuleWithOperations: admissionv1.RuleWithOperations{
							Operations: []admissionv1.OperationType{admissionv1.Create},
							Rule:       admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
						},
					}}},
					Validations: []admissionv1.Validation{{
						Expression: "object.spec.containers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || c.securityContext.privileged == false)",
						Message:    "privileged containers are not approved",
					}},
				},
			}
			if _, err := clientset.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(t.Context(), policy, metav1.CreateOptions{}); err != nil {
				t.Fatalf("create policy: %v", err)
			}
			binding := &admissionv1.ValidatingAdmissionPolicyBinding{
				ObjectMeta: metav1.ObjectMeta{Name: policyName},
				Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
					PolicyName:        policyName,
					ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
				},
			}
			if _, err := clientset.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(t.Context(), binding, metav1.CreateOptions{}); err != nil {
				t.Fatalf("create binding: %v", err)
			}

			probe, err := AdmissionCasePod("privileged-container", admissionProbeOpUUID, "unguard", probeLabels())
			if err != nil {
				t.Fatal(err)
			}
			err = wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
				_, err := clientset.CoreV1().Pods("unguard").Create(ctx, probe.DeepCopy(), metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
				if err != nil && strings.Contains(err.Error(), policyName) {
					return true, nil
				}
				return false, nil
			})
			if err != nil {
				t.Fatalf("policy never rejected the privileged case: %v", err)
			}

			handler := NewAdmissionDryRunHandler(clientset)
			invocation := admissionInvocation(t, "privileged-container")
			execution, err := handler.Execute(t.Context(), prepared(t, handler, invocation))
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			control := factByKey(t, execution.Facts, "attribution_control_admitted")
			if control.State != operationassert.FactObserved || control.Value != true {
				t.Fatalf("attribution_control_admitted %+v, want observed true", control)
			}
			result := factByKey(t, execution.Facts, "admission_result")
			if result.State != operationassert.FactObserved || result.Value != "rejected" {
				t.Fatalf("admission_result %+v, want observed rejected under the foreign policy", result)
			}
		})
	}
}

func TestPermissionProbeLeastPrivilegeIdentity(t *testing.T) {
	const username = "kimera-test-least-privilege"
	for _, version := range testenv.Versions {
		t.Run("v"+version, func(t *testing.T) {
			env, _ := testenv.StartAPI(t, version, nil)
			admin, err := kubernetes.NewForConfig(env.Config)
			if err != nil {
				t.Fatal(err)
			}
			createNamespace(t, admin, "unguard")
			user, err := env.AddUser(envtest.User{Name: username}, nil)
			if err != nil {
				t.Fatal(err)
			}
			role := &rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{Name: "kimera-test-ssar-only"},
				Rules: []rbacv1.PolicyRule{{
					APIGroups: []string{"authorization.k8s.io"},
					Resources: []string{"selfsubjectaccessreviews"},
					Verbs:     []string{"create"},
				}},
			}
			if _, err := admin.RbacV1().ClusterRoles().Create(t.Context(), role, metav1.CreateOptions{}); err != nil {
				t.Fatalf("create ssar role: %v", err)
			}
			binding := &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: "kimera-test-ssar-only"},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: username}},
			}
			if _, err := admin.RbacV1().ClusterRoleBindings().Create(t.Context(), binding, metav1.CreateOptions{}); err != nil {
				t.Fatalf("create ssar binding: %v", err)
			}
			leastPrivilege, err := kubernetes.NewForConfig(user.Config())
			if err != nil {
				t.Fatal(err)
			}
			review := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{
				Verb: "create", Resource: "pods", Namespace: "unguard",
			}}}
			err = wait.PollUntilContextTimeout(t.Context(), 100*time.Millisecond, 20*time.Second, true, func(ctx context.Context) (bool, error) {
				_, err := leastPrivilege.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, review.DeepCopy(), metav1.CreateOptions{})
				if apierrors.IsForbidden(err) {
					return false, nil
				}
				if err != nil {
					return false, err
				}
				return true, nil
			})
			if err != nil {
				t.Fatalf("ssar grant never activated: %v", err)
			}

			handler := NewPermissionProbeHandler(leastPrivilege)
			entry := registryEntry(t, "permission_probe")
			invocation := probeInvocation(t, entry, "unguard", nil)
			execution, err := handler.Execute(t.Context(), prepared(t, handler, invocation))
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			profile := dangerousProfile(t)
			for _, key := range []string{"review_error_count", "allowed_count", "denied_count", "allowed_permissions", "allowed_dangerous_permissions"} {
				if fact := factByKey(t, execution.Facts, key); fact.State != operationassert.FactObserved {
					t.Fatalf("%s state %q, want observed for the least-privilege identity", key, fact.State)
				}
			}
			if reviewErrors := factByKey(t, execution.Facts, "review_error_count"); reviewErrors.Value != int64(0) {
				t.Fatalf("review_error_count %v, want 0", reviewErrors.Value)
			}
			if allowed := factByKey(t, execution.Facts, "allowed_count"); allowed.Value != int64(0) {
				t.Fatalf("allowed_count %v, want 0", allowed.Value)
			}
			if notAllowed := factByKey(t, execution.Facts, "denied_count"); notAllowed.Value != int64(len(profile)) {
				t.Fatalf("denied_count %v, want %d not-allowed measurements", notAllowed.Value, len(profile))
			}
			output, err := operations.BuildOutput(entry, testInvocationDigest, execution.Facts)
			if err != nil {
				t.Fatalf("build output: %v", err)
			}
			for _, assertion := range output.Document.Assertions {
				if assertion.ID == "dangerous_permissions_absent" && assertion.Result != "PASS" {
					t.Fatalf("dangerous_permissions_absent %s, want PASS for the least-privilege identity", assertion.Result)
				}
			}
		})
	}
}
