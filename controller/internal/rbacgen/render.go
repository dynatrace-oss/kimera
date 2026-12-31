package rbacgen

import (
	"fmt"
	"strings"

	"sigs.k8s.io/yaml"
)

type obj = map[string]any

// Artifact is one rendered single-document manifest plus its output file name. The scan
// suite loads one object per file, so every artifact carries exactly one object.
type Artifact struct {
	File   string
	Object obj
}

// marshalArtifact renders one artifact deterministically: keys sort alphabetically through
// the JSON round trip inside sigs.k8s.io/yaml.
func marshalArtifact(a Artifact) ([]byte, error) {
	out, err := yaml.Marshal(a.Object)
	if err != nil {
		return nil, fmt.Errorf("marshal %s: %w", a.File, err)
	}
	return out, nil
}

func serviceAccount(ns, name string) obj {
	return obj{
		"apiVersion": "v1",
		"kind":       "ServiceAccount",
		"metadata":   obj{"name": name, "namespace": ns},
	}
}

func subjectSA(ns, name string) obj {
	return obj{"kind": "ServiceAccount", "name": name, "namespace": ns}
}

func clusterRoleBinding(name, role, saNS, sa string) obj {
	return obj{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRoleBinding",
		"metadata":   obj{"name": name},
		"roleRef":    obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
		"subjects":   []obj{subjectSA(saNS, sa)},
	}
}

func roleBinding(ns, name, role, saNS, sa string) obj {
	return obj{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata":   obj{"name": name, "namespace": ns},
		"roleRef":    obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
		"subjects":   []obj{subjectSA(saNS, sa)},
	}
}

// runnerIsolationPolicy is the network isolation artifact for run-labeled pods in one
// managed namespace: default-deny in both directions (B10.7). NetworkPolicy semantics are
// additive, so the empty rule lists are a baseline, not a prohibition: the operation registry owns later
// operation-specific egress allowances as separate allow policies, and relaxing egress
// never requires the controller to mutate this artifact.
func runnerIsolationPolicy(ns string) obj {
	return obj{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   obj{"name": "kimera-runner-isolation", "namespace": ns},
		"spec": obj{
			"podSelector": obj{
				"matchExpressions": []obj{{"key": "kimera.dev/run-id", "operator": "Exists"}},
			},
			"policyTypes": []string{"Ingress", "Egress"},
			"ingress":     []obj{},
			"egress":      []obj{},
		},
	}
}

// renderIdentityArtifacts renders every non-role manifest of the rbac directory:
// ServiceAccounts, bindings and the runner-isolation NetworkPolicies. Role definitions
// themselves are controller-gen output (B1) and are not rendered here.
func renderIdentityArtifacts(m *Matrix) []Artifact {
	out := []Artifact{}
	opNS := m.Render.OperatorNamespace
	out = append(out,
		Artifact{File: "serviceaccount-" + opNS + "-" + m.Controller.ServiceAccount + ".yaml", Object: serviceAccount(opNS, m.Controller.ServiceAccount)},
		Artifact{File: "serviceaccount-" + opNS + "-" + m.Revoker.ServiceAccount + ".yaml", Object: serviceAccount(opNS, m.Revoker.ServiceAccount)},
	)
	bind := func(role Role, sa string) {
		switch role.Scope {
		case ScopeCluster:
			out = append(out, Artifact{
				File:   "clusterrolebinding-" + role.Name + ".yaml",
				Object: clusterRoleBinding(role.Name, role.Name, opNS, sa),
			})
		case ScopeOperatorNamespace:
			out = append(out, Artifact{
				File:   "rolebinding-" + opNS + "-" + role.Name + ".yaml",
				Object: roleBinding(opNS, role.Name, role.Name, opNS, sa),
			})
		case ScopeManagedNamespaces:
			for _, managed := range m.Render.ManagedNamespaces {
				out = append(out, Artifact{
					File:   "rolebinding-" + managed + "-" + role.Name + ".yaml",
					Object: roleBinding(managed, role.Name, role.Name, opNS, sa),
				})
			}
		}
	}
	for _, role := range m.Controller.Roles {
		bind(role, m.Controller.ServiceAccount)
	}
	for _, role := range m.Revoker.Roles {
		bind(role, m.Revoker.ServiceAccount)
	}
	for _, managed := range m.Render.ManagedNamespaces {
		out = append(out, Artifact{
			File:   "networkpolicy-" + managed + "-kimera-runner-isolation.yaml",
			Object: runnerIsolationPolicy(managed),
		})
	}
	for _, runner := range m.Runners {
		for _, managed := range m.Render.ManagedNamespaces {
			out = append(out, Artifact{
				File:   "serviceaccount-" + managed + "-" + RunnerSA(runner.Class) + ".yaml",
				Object: serviceAccount(managed, RunnerSA(runner.Class)),
			})
		}
		role := RunnerRole(runner)
		if role == nil {
			continue
		}
		for _, managed := range m.Render.ManagedNamespaces {
			out = append(out, Artifact{
				File:   "rolebinding-" + managed + "-" + RunnerSA(runner.Class) + ".yaml",
				Object: roleBinding(managed, RunnerSA(runner.Class), RunnerSA(runner.Class), managed, RunnerSA(runner.Class)),
			})
		}
	}
	return out
}

// dedupeArtifacts asserts unique file names; a collision is a generator defect.
func dedupeArtifacts(in []Artifact) ([]Artifact, error) {
	seen := map[string]bool{}
	for _, a := range in {
		if seen[a.File] {
			return nil, fmt.Errorf("duplicate artifact file %s", a.File)
		}
		seen[a.File] = true
		if !strings.HasSuffix(a.File, ".yaml") {
			return nil, fmt.Errorf("artifact file %s does not end in .yaml", a.File)
		}
	}
	return in, nil
}
