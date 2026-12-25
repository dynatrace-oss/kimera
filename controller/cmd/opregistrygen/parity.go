package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dynatrace-oss/kimera/controller/internal/rbacgen"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

// requirement is one declared operation-surface grant: identity, logical scope, API
// group, resource (subresource concatenated) and the exact verb set.
type requirement struct {
	identity string
	scope    string
	group    string
	resource string
	verbs    map[string]bool
}

func requirementKey(identity, scope, group, resource string) string {
	return identity + "|" + scope + "|" + group + "|" + resource
}

func verbString(verbs map[string]bool) string {
	out := make([]string, 0, len(verbs))
	for verb := range verbs {
		out = append(out, verb)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func addRequirement(declared map[string]*requirement, identity, scope, group, resource string, verbs ...string) {
	key := requirementKey(identity, scope, group, resource)
	req, ok := declared[key]
	if !ok {
		req = &requirement{identity: identity, scope: scope, group: group, resource: resource, verbs: map[string]bool{}}
		declared[key] = req
	}
	for _, verb := range verbs {
		req.verbs[verb] = true
	}
}

// deriveRequirements computes the complete operation-controlled surface of one registry
// document: the registry verb rows, the consumer-audited seam rows, runner orchestration,
// scanner enumeration and the evidence channel.
func deriveRequirements(doc *operations.Document) (map[string]*requirement, []error) {
	declared := map[string]*requirement{}
	errs := []error{}

	// The consumer-audited seam rows: pinned-target verification GETs and the preflight
	// SSAR create are constant lifecycle needs of the executor composition.
	for _, resource := range []string{"deployments", "statefulsets", "daemonsets"} {
		addRequirement(declared, "controller", rbacgen.ScopeManagedNamespaces, "apps", resource, "get")
	}
	addRequirement(declared, "controller", rbacgen.ScopeManagedNamespaces, "", "services", "get")
	addRequirement(declared, "controller", rbacgen.ScopeManagedNamespaces, "networking.k8s.io", "networkpolicies", "get")
	addRequirement(declared, "controller", rbacgen.ScopeCluster, "authorization.k8s.io", "selfsubjectaccessreviews", "create")
	// The evidence channel: exactly create,get of operationoutputs in the operator
	// namespace. Exactness and exclusivity are verified in both directions below.
	addRequirement(declared, "controller", rbacgen.ScopeOperatorNamespace, "validation.kimera.dev", "operationoutputs", "create", "get")

	for _, entry := range doc.Entries {
		runner := entry.Execution.Mode == "runner_job"
		identity := "controller"
		if runner {
			identity = entry.Execution.RunnerClass
		}
		for _, row := range entry.Verbs {
			resource := row.Resource
			if row.Subresource != "" {
				resource = resource + "/" + row.Subresource
			}
			group := row.APIGroup
			if group == "core" {
				group = ""
			}
			switch row.Scope {
			case "cluster":
				if runner {
					errs = append(errs, fmt.Errorf("operation %s: runner verb row %s/%s is cluster-scoped; the v1 runner binding shape grants managed namespaces only", entry.OperationType, group, resource))
					continue
				}
				addRequirement(declared, identity, rbacgen.ScopeCluster, group, resource, row.Verbs...)
			case "namespace":
				addRequirement(declared, identity, rbacgen.ScopeManagedNamespaces, group, resource, row.Verbs...)
			default:
				errs = append(errs, fmt.Errorf("operation %s: verb row %s/%s scope %q unknown", entry.OperationType, group, resource, row.Scope))
			}
		}
		if runner {
			// Job orchestration: the controller authors, reads and deletes the runner Job
			// in the managed namespaces.
			addRequirement(declared, "controller", rbacgen.ScopeManagedNamespaces, "batch", "jobs", "create", "get", "delete")
		}
		for _, kind := range entry.Observation.OwnedObjectKinds {
			// Scanner enumeration: target-side owned kinds are listed by the controller.
			scope := rbacgen.ScopeManagedNamespaces
			if kind.Scope == "cluster" {
				scope = rbacgen.ScopeCluster
			}
			addRequirement(declared, "controller", scope, kind.APIGroup, kind.Resource, "list")
		}
	}
	return declared, errs
}

// grant is one matrix row exploded to identity, logical scope, group, resource and verbs.
type grant struct {
	identity string
	scope    string
	group    string
	resource string
	verbs    map[string]bool
}

// explodeMatrix flattens controller, runner and revoker roles into grants. Revoker rows are
// never operation surface. Runner roles bind in managed namespaces by the v1 binding shape.
func explodeMatrix(m *rbacgen.Matrix) []grant {
	out := []grant{}
	explode := func(identity, scope string, rules []rbacgen.Rule) {
		for _, rule := range rules {
			for _, group := range rule.APIGroups {
				for _, resource := range rule.Resources {
					verbs := map[string]bool{}
					for _, verb := range rule.Verbs {
						verbs[verb] = true
					}
					out = append(out, grant{identity: identity, scope: scope, group: group, resource: resource, verbs: verbs})
				}
			}
		}
	}
	for _, role := range m.Controller.Roles {
		explode("controller", role.Scope, role.Rules)
	}
	for _, runner := range m.Runners {
		for _, role := range runner.Roles {
			explode(runner.Class, rbacgen.ScopeManagedNamespaces, role.Rules)
		}
	}
	for _, role := range m.Revoker.Roles {
		explode("revoker", role.Scope, role.Rules)
	}
	return out
}

// placementScopes resolves which matrix scopes may carry one declared tuple. A controller
// namespaced row may be granted by a controller role scoped to managed namespaces or
// cluster; every other tuple binds exactly its declared logical scope.
func placementScopes(req *requirement) []string {
	if req.identity == "controller" && req.scope == rbacgen.ScopeManagedNamespaces {
		return []string{rbacgen.ScopeManagedNamespaces, rbacgen.ScopeCluster}
	}
	return []string{req.scope}
}

// surfacePairs is the derivable (identity, group, resource) universe. batch/jobs is
// unconditional: job orchestration is a derivation rule resource, so a dormant track-end
// row is undeclared surface even when no runner entry exists.
func surfacePairs(declared map[string]*requirement) map[string]bool {
	pairs := map[string]bool{}
	for _, req := range declared {
		pairs[req.identity+"|"+req.group+"|"+req.resource] = true
	}
	pairs["controller|batch|jobs"] = true
	return pairs
}

// checkParity proves exact equality between the operation-controlled tuples the registry
// derives and the matrix grants. Missing declared verbs fail, undeclared extra verbs on
// surface tuples fail, runner classes must exist with the required API-access posture,
// and operationoutputs may live only in the controller operator-namespace channel.
func checkParity(doc *operations.Document, m *rbacgen.Matrix) []error {
	declared, errs := deriveRequirements(doc)
	grants := explodeMatrix(m)

	// Runner class existence and API-access posture.
	classes := map[string]string{}
	for _, runner := range m.Runners {
		classes[runner.Class] = runner.APIAccess
	}
	for _, entry := range doc.Entries {
		if entry.Execution.Mode != "runner_job" {
			continue
		}
		class := entry.Execution.RunnerClass
		access, ok := classes[class]
		if !ok {
			errs = append(errs, fmt.Errorf("operation %s: runner class %q absent from the matrix", entry.OperationType, class))
			continue
		}
		if entry.Execution.KubernetesAPI && access == rbacgen.APIAccessNone {
			errs = append(errs, fmt.Errorf("operation %s: runner class %q carries apiAccess none but the entry consumes the Kubernetes API", entry.OperationType, class))
		}
	}

	// Forward: every declared tuple must be granted exactly. Controller namespaced rows
	// may sit in either managed or cluster scope; the union of verbs across the placed
	// grants must equal the declared set.
	for _, key := range sortedKeys(declared) {
		req := declared[key]
		got := map[string]bool{}
		for _, g := range grants {
			if g.identity != req.identity || g.group != req.group || g.resource != req.resource {
				continue
			}
			placed := false
			for _, scope := range placementScopes(req) {
				if g.scope == scope {
					placed = true
				}
			}
			if !placed {
				continue
			}
			for verb := range g.verbs {
				got[verb] = true
			}
		}
		if verbString(got) != verbString(req.verbs) {
			errs = append(errs, fmt.Errorf("%s %s/%s scope %s: matrix grants {%s}, declared exactly {%s}", req.identity, req.group, req.resource, req.scope, verbString(got), verbString(req.verbs)))
		}
	}

	// Reverse: a matrix grant on the derivable surface with no declared tuple is an
	// undeclared extra and fails closed. A registry-referenced runner identity is wholly
	// operation-controlled, so every one of its matrix grants is surface: a rogue grant
	// on a wholly undeclared resource fails parity exactly like an undeclared verb.
	referencedRunners := map[string]bool{}
	for _, entry := range doc.Entries {
		if entry.Execution.Mode == "runner_job" {
			referencedRunners[entry.Execution.RunnerClass] = true
		}
	}
	surface := surfacePairs(declared)
	for _, g := range grants {
		if !surface[g.identity+"|"+g.group+"|"+g.resource] && !referencedRunners[g.identity] {
			continue
		}
		covered := false
		for _, req := range declared {
			if req.identity != g.identity || req.group != g.group || req.resource != g.resource {
				continue
			}
			for _, scope := range placementScopes(req) {
				if g.scope == scope {
					covered = true
				}
			}
		}
		if !covered {
			errs = append(errs, fmt.Errorf("%s %s/%s scope %s: matrix grants {%s} undeclared by the operation registry", g.identity, g.group, g.resource, g.scope, verbString(g.verbs)))
		}
	}

	// Evidence-channel exclusivity: operationoutputs lives nowhere but the controller
	// operator-namespace channel.
	for _, g := range grants {
		if g.resource != "operationoutputs" {
			continue
		}
		if g.identity != "controller" || g.scope != rbacgen.ScopeOperatorNamespace {
			errs = append(errs, fmt.Errorf("operationoutputs granted to %s at scope %s; the evidence channel is exactly the controller operator-namespace tuple", g.identity, g.scope))
		}
	}
	return errs
}

func sortedKeys(declared map[string]*requirement) []string {
	out := make([]string, 0, len(declared))
	for key := range declared {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}
