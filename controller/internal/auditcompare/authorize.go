package auditcompare

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dynatrace-oss/kimera/controller/internal/rbacgen"
)

var mutationVerbs = []string{"create", "update", "patch", "delete", "deletecollection"}

// hardDenied is the runtime overlay; no matrix rule or ledger entry exempts these.
func hardDenied(verb, group, resource, subresource string) bool {
	head, sub, found := strings.Cut(resource, "/")
	if found {
		subresource = sub
	}
	mutation := slices.Contains(mutationVerbs, verb)
	switch group {
	case "":
		return head == "secrets" && (verb == "list" || verb == "watch") ||
			head == "serviceaccounts" && subresource == "token" ||
			head == "nodes" && mutation
	case "rbac.authorization.k8s.io":
		return mutation && slices.Contains([]string{"roles", "clusterroles", "rolebindings", "clusterrolebindings"}, head)
	case "admissionregistration.k8s.io":
		return mutation && (head == "mutatingwebhookconfigurations" || head == "validatingwebhookconfigurations")
	case "apiextensions.k8s.io":
		return mutation && head == "customresourcedefinitions"
	}
	return false
}

type grant struct {
	rule       RuleRef
	scope      string
	namespaces []string // unused for cluster scope
}

func (g grant) covers(verb string, ref ObjectRef) bool {
	resource := ref.Resource
	if ref.Subresource != "" {
		resource += "/" + ref.Subresource
	}
	return g.rule.Verb == verb && g.rule.APIGroup == ref.APIGroup && g.rule.Resource == resource &&
		(g.scope == rbacgen.ScopeCluster || slices.Contains(g.namespaces, ref.Namespace))
}

type authorizer struct {
	identities map[string]bool
	revoker    string
	grants     []grant
}

func serviceAccountUser(namespace, name string) string {
	return "system:serviceaccount:" + namespace + ":" + name
}

// newAuthorizer ingests the matrix fail-closed: hard denials, bind/escalate and any wildcard are rejected.
func newAuthorizer(m *rbacgen.Matrix) (*authorizer, error) {
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("matrix ingestion: %w", err)
	}
	a := &authorizer{identities: map[string]bool{}}
	seen := map[RuleRef]bool{}
	var wildcard error
	add := func(identity, roleName, scope string, namespaces []string, rules []rbacgen.Rule) {
		a.identities[identity] = true
		for _, rule := range rules {
			for _, group := range rule.APIGroups {
				for _, resource := range rule.Resources {
					for _, verb := range rule.Verbs {
						if strings.Contains(group+resource+verb, "*") {
							wildcard = fmt.Errorf("matrix ingestion: wildcard in role %q", roleName)
						}
						ref := RuleRef{Identity: identity, Role: roleName, APIGroup: group, Resource: resource, Verb: verb}
						if !seen[ref] {
							seen[ref] = true
							a.grants = append(a.grants, grant{ref, scope, namespaces})
						}
					}
				}
			}
		}
	}
	operator := m.Render.OperatorNamespace
	addRoles := func(identity string, roles []rbacgen.Role) {
		a.identities[identity] = true
		for _, role := range roles {
			namespaces := m.Render.ManagedNamespaces
			if role.Scope == rbacgen.ScopeOperatorNamespace {
				namespaces = []string{operator}
			}
			add(identity, role.Name, role.Scope, namespaces, role.Rules)
		}
	}
	addRoles(serviceAccountUser(operator, m.Controller.ServiceAccount), m.Controller.Roles)
	a.revoker = serviceAccountUser(operator, m.Revoker.ServiceAccount)
	addRoles(a.revoker, m.Revoker.Roles)
	for _, runner := range m.Runners {
		name := rbacgen.RunnerSA(runner.Class)
		// Runner ClusterRoles are bound namespaced, in each managed namespace only.
		for _, namespace := range m.Render.ManagedNamespaces {
			identity := serviceAccountUser(namespace, name)
			a.identities[identity] = true
			for _, role := range runner.Roles {
				add(identity, name, rbacgen.ScopeManagedNamespaces, []string{namespace}, role.Rules)
			}
		}
	}
	return a, wildcard
}

func (a *authorizer) authorizing(identity, verb string, ref ObjectRef) []RuleRef {
	rules := []RuleRef{}
	for _, g := range a.grants {
		if g.rule.Identity == identity && g.covers(verb, ref) {
			rules = append(rules, g.rule)
		}
	}
	return rules
}
