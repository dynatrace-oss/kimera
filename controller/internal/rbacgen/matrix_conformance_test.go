package rbacgen

import (
	"sort"
	"strings"
	"testing"
)

// Matrix conformance pinning of the TICKET consumer audit: the surviving operation-surface
// verb sets are exact. A missing verb and an undeclared extra verb both fail. The audit
// removes the dormant batch/jobs row, every pod verb except the dry-run create minimum,
// pods/log, SelfSubjectRulesReview creation, every watch on target workloads, Services and
// NetworkPolicies, and the update verb of both lease concern rows the guard mechanisms
// never use.

func roleRules(t *testing.T, matrix *Matrix, roleName string) []Rule {
	t.Helper()
	for _, role := range matrix.Controller.Roles {
		if role.Name == roleName {
			return role.Rules
		}
	}
	t.Fatalf("controller role %q absent from the matrix", roleName)
	return nil
}

func ruleVerbs(rules []Rule, resource string) ([]string, bool) {
	for _, rule := range rules {
		for _, candidate := range rule.Resources {
			if candidate == resource {
				verbs := append([]string{}, rule.Verbs...)
				sort.Strings(verbs)
				return verbs, true
			}
		}
	}
	return nil, false
}

func wantVerbs(t *testing.T, rules []Rule, resource string, want ...string) {
	t.Helper()
	verbs, found := ruleVerbs(rules, resource)
	if !found {
		t.Errorf("resource %s absent from the role rules", resource)
		return
	}
	sort.Strings(want)
	if strings.Join(verbs, ",") != strings.Join(want, ",") {
		t.Errorf("resource %s verbs [%s], want exactly [%s]", resource, strings.Join(verbs, ","), strings.Join(want, ","))
	}
}

func wantAbsent(t *testing.T, rules []Rule, resource string) {
	t.Helper()
	if _, found := ruleVerbs(rules, resource); found {
		t.Errorf("resource %s present in the role rules; the consumer audit removed it", resource)
	}
}

func TestMatrixManagedNamespaceOperationSurfaceExact(t *testing.T) {
	matrix, err := ParseMatrix(matrixPath(t))
	if err != nil {
		t.Fatalf("canonical matrix rejected: %v", err)
	}
	rules := roleRules(t, matrix, "kimera-controller-managed")
	wantVerbs(t, rules, "pods", "create")
	wantVerbs(t, rules, "deployments", "get", "list")
	wantVerbs(t, rules, "statefulsets", "get", "list")
	wantVerbs(t, rules, "daemonsets", "get", "list")
	wantVerbs(t, rules, "services", "get", "list")
	wantVerbs(t, rules, "networkpolicies", "get", "list")
	wantVerbs(t, rules, "events", "create", "patch")
	wantVerbs(t, rules, "leases", "create", "delete", "get", "list")
	wantAbsent(t, rules, "jobs")
	wantAbsent(t, rules, "pods/log")
}

func TestMatrixOperatorNamespaceEvidenceChannelExact(t *testing.T) {
	matrix, err := ParseMatrix(matrixPath(t))
	if err != nil {
		t.Fatalf("canonical matrix rejected: %v", err)
	}
	rules := roleRules(t, matrix, "kimera-controller-operator")
	wantVerbs(t, rules, "operationoutputs", "create", "get")
	wantVerbs(t, rules, "events", "create", "patch")
	leaseRows := [][]string{}
	for _, rule := range rules {
		for _, candidate := range rule.Resources {
			if candidate == "leases" {
				verbs := append([]string{}, rule.Verbs...)
				sort.Strings(verbs)
				leaseRows = append(leaseRows, verbs)
			}
		}
	}
	if len(leaseRows) != 2 {
		t.Fatalf("operator lease rows %d, want exactly leader election plus semaphore", len(leaseRows))
	}
	joined := []string{strings.Join(leaseRows[0], ","), strings.Join(leaseRows[1], ",")}
	sort.Strings(joined)
	want := []string{"create,get,update", "create,delete,get,list"}
	sort.Strings(want)
	if strings.Join(joined, ";") != strings.Join(want, ";") {
		t.Errorf("operator lease verb rows %v, want exactly %v", joined, want)
	}
}

func TestMatrixClusterScopeAuditExact(t *testing.T) {
	matrix, err := ParseMatrix(matrixPath(t))
	if err != nil {
		t.Fatalf("canonical matrix rejected: %v", err)
	}
	rules := roleRules(t, matrix, "kimera-controller-cluster")
	wantVerbs(t, rules, "selfsubjectaccessreviews", "create")
	wantAbsent(t, rules, "selfsubjectrulesreviews")
	wantVerbs(t, rules, "targetquarantines", "create", "delete", "get", "list")
	wantVerbs(t, rules, "targetquarantines/status", "update")
	wantVerbs(t, rules, "emergencycontrols", "get", "list", "watch")
	wantVerbs(t, rules, "emergencycontrols/status", "update")
}

func TestMatrixNoRemovedVerbSurvivesAnywhere(t *testing.T) {
	matrix, err := ParseMatrix(matrixPath(t))
	if err != nil {
		t.Fatalf("canonical matrix rejected: %v", err)
	}
	for _, role := range matrix.Controller.Roles {
		for _, rule := range ruleSets(role.Rules) {
			for _, resource := range rule.Resources {
				if resource == "jobs" || resource == "pods/log" || resource == "selfsubjectrulesreviews" {
					t.Errorf("removed resource %s survives in role %s", resource, role.Name)
				}
				if (resource == "deployments" || resource == "statefulsets" || resource == "daemonsets" || resource == "services" || resource == "networkpolicies") && containsVerb(rule.Verbs, "watch") {
					t.Errorf("watch verb survives on %s in role %s", resource, role.Name)
				}
				if resource == "pods" {
					for _, verb := range rule.Verbs {
						if verb != "create" {
							t.Errorf("pod verb %s survives in role %s; only the dry-run create minimum is granted", verb, role.Name)
						}
					}
				}
			}
		}
	}
}

func ruleSets(rules []Rule) []Rule {
	return rules
}

func containsVerb(verbs []string, want string) bool {
	for _, verb := range verbs {
		if verb == want {
			return true
		}
	}
	return false
}
