// Package rbacgen renders every RBAC and admission artifact of the Kimera operator from the
// canonical permission matrix (schema kimera-rbac-matrix/v1) at
// controller/config/rbac/permission-matrix.yaml. Generated outputs: kubebuilder marker
// packages under controller/internal/rbacmarkers/ (the controller-gen input of design
// resolution B1), the runner and identity ServiceAccounts, all Role/ClusterRole bindings,
// the runner-isolation NetworkPolicies, the CEL ValidatingAdmissionPolicy and binding under
// controller/config/admission/, and the human permission document. The generation diff in
// the go gate proves matrix-to-artifact consistency; the rbacmatrix test suites prove the
// artifact content invariants and the enforcement behavior. The package is a pure library:
// no network, no cluster access.
package rbacgen

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

// Matrix schema constants of kimera-rbac-matrix/v1.
const (
	APIVersion = "kimera-rbac-matrix/v1"
	Kind       = "PermissionMatrix"
)

// Logical scope vocabulary. The render section resolves the concrete placement; the
// permission content never depends on it.
const (
	ScopeCluster           = "cluster"
	ScopeOperatorNamespace = "operator-namespace"
	ScopeManagedNamespaces = "managed-namespaces"
)

// Runner API-access vocabulary of B7. Mutation-executor classes are a reserved slot until
// the operation registry declares the vocabulary; they are never in the runner allowlist before that.
const (
	APIAccessNone     = "none"
	APIAccessReadOnly = "read-only"
)

var verbVocabulary = map[string]bool{
	"get": true, "list": true, "watch": true, "create": true,
	"update": true, "patch": true, "delete": true,
}

// Matrix is the parsed kimera-rbac-matrix/v1 document.
type Matrix struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Render     struct {
		OperatorNamespace string   `json:"operatorNamespace"`
		ManagedNamespaces []string `json:"managedNamespaces"`
	} `json:"render"`
	Controller struct {
		ServiceAccount string `json:"serviceAccount"`
		Concern        string `json:"concern"`
		Roles          []Role `json:"roles"`
	} `json:"controller"`
	Revoker struct {
		ServiceAccount string `json:"serviceAccount"`
		Concern        string `json:"concern"`
		Roles          []Role `json:"roles"`
	} `json:"revoker"`
	Runners []Runner `json:"runners"`
	// Reserved rows document future permission growth (B6 remediation rows, mutation-executor
	// slot). They render into the human document only, never into RBAC.
	Reserved []struct {
		Identity  string   `json:"identity"`
		Concern   string   `json:"concern"`
		Scope     string   `json:"scope"`
		APIGroups []string `json:"apiGroups"`
		Resources []string `json:"resources"`
		Note      string   `json:"note"`
	} `json:"reserved"`
	HardDenials []struct {
		Slug        string `json:"slug"`
		Description string `json:"description"`
	} `json:"hardDenials"`
}

// Role is one named RBAC role of the matrix. Scope resolves the binding placement.
type Role struct {
	Name    string `json:"name"`
	Scope   string `json:"scope"`
	Concern string `json:"concern"`
	Rules   []Rule `json:"rules"`
}

// Rule is one permission row: one or more API groups, resources and verbs.
type Rule struct {
	Concern   string   `json:"concern"`
	Note      string   `json:"note"`
	APIGroups []string `json:"apiGroups"`
	Resources []string `json:"resources"`
	Verbs     []string `json:"verbs"`
}

// Runner is one operation class. The ServiceAccount and ClusterRole names derive from the
// class as kimera-runner-<class>.
type Runner struct {
	Class     string `json:"class"`
	APIAccess string `json:"apiAccess"`
	Concern   string `json:"concern"`
	Roles     []Role `json:"roles"`
}

// RunnerSA derives the runner ServiceAccount name of one operation class.
func RunnerSA(class string) string {
	return "kimera-runner-" + class
}

// ParseMatrix reads and validates the matrix document at path.
func ParseMatrix(path string) (*Matrix, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read matrix %s: %w", path, err)
	}
	var head struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
	}
	if err := yaml.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("parse matrix %s: %w", path, err)
	}
	if head.APIVersion != APIVersion || head.Kind != Kind {
		return nil, fmt.Errorf("matrix %s: apiVersion/kind = %q/%q, want %s/%s", path, head.APIVersion, head.Kind, APIVersion, Kind)
	}
	matrix := &Matrix{}
	if err := yaml.UnmarshalStrict(raw, matrix); err != nil {
		return nil, fmt.Errorf("parse matrix %s (strict): %w", path, err)
	}
	if err := matrix.Validate(); err != nil {
		return nil, fmt.Errorf("matrix %s: %w", path, err)
	}
	return matrix, nil
}

// Validate enforces the schema invariants and the frozen hard-denial set against the
// matrix itself, so generation refuses a violating document before any artifact exists.
func (m *Matrix) Validate() error {
	problems := []string{}
	if m.Render.OperatorNamespace == "" {
		problems = append(problems, "render.operatorNamespace is empty")
	}
	if len(m.Render.ManagedNamespaces) == 0 {
		problems = append(problems, "render.managedNamespaces is empty")
	}
	if m.Controller.ServiceAccount == "" {
		problems = append(problems, "controller.serviceAccount is empty")
	}
	if m.Revoker.ServiceAccount == "" {
		problems = append(problems, "revoker.serviceAccount is empty")
	}
	names := map[string]bool{}
	checkRoles := func(owner string, roles []Role) {
		for _, role := range roles {
			if role.Name == "" {
				problems = append(problems, owner+": role with empty name")
			} else if names[role.Name] {
				problems = append(problems, owner+": duplicate role name "+role.Name)
			}
			names[role.Name] = true
			switch role.Scope {
			case ScopeCluster, ScopeOperatorNamespace, ScopeManagedNamespaces:
			default:
				problems = append(problems, fmt.Sprintf("%s: role %s scope %q unknown", owner, role.Name, role.Scope))
			}
			problems = append(problems, checkRules(owner+"/"+role.Name, role.Rules)...)
		}
	}
	checkRoles("controller", m.Controller.Roles)
	checkRoles("revoker", m.Revoker.Roles)
	for _, runner := range m.Runners {
		if runner.Class == "" {
			problems = append(problems, "runner with empty class")
			continue
		}
		switch runner.APIAccess {
		case APIAccessNone:
			for _, role := range runner.Roles {
				if len(role.Rules) > 0 {
					problems = append(problems, "runner "+runner.Class+": apiAccess none but carries rules")
				}
			}
		case APIAccessReadOnly:
		default:
			problems = append(problems, fmt.Sprintf("runner %s: apiAccess %q unknown", runner.Class, runner.APIAccess))
		}
		if len(runner.Roles) > 1 {
			problems = append(problems, "runner "+runner.Class+": more than one role; v1 renders exactly one ClusterRole per class")
		}
		for _, role := range runner.Roles {
			problems = append(problems, checkRules("runner/"+runner.Class, role.Rules)...)
			if runner.APIAccess == APIAccessReadOnly {
				for _, rule := range role.Rules {
					for _, verb := range rule.Verbs {
						if verb != "get" && verb != "list" {
							problems = append(problems, fmt.Sprintf("runner %s: read-only class carries verb %s", runner.Class, verb))
						}
					}
				}
			}
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("validation failed:\n%s", strings.Join(problems, "\n"))
	}
	return nil
}

// checkRules applies the frozen hard-denial set and the verb vocabulary to matrix rules.
func checkRules(owner string, rules []Rule) []string {
	problems := []string{}
	mutation := map[string]bool{"create": true, "update": true, "patch": true, "delete": true}
	for _, rule := range rules {
		for _, group := range rule.APIGroups {
			for _, resource := range rule.Resources {
				base, _, _ := strings.Cut(resource, "/")
				for _, verb := range rule.Verbs {
					at := fmt.Sprintf("%s: %s/%s verb %s", owner, group, resource, verb)
					if !verbVocabulary[verb] {
						problems = append(problems, at+" — verb outside the vocabulary")
					}
					if group == "*" || resource == "*" || verb == "*" {
						problems = append(problems, at+" — wildcard")
					}
					if group == "" && base == "secrets" && (verb == "list" || verb == "watch") {
						problems = append(problems, at+" — secret list/watch")
					}
					if group == "rbac.authorization.k8s.io" && mutation[verb] {
						problems = append(problems, at+" — cluster-RBAC mutation")
					}
					if verb == "bind" || verb == "escalate" || verb == "impersonate" {
						problems = append(problems, at+" — bind/escalate/impersonate")
					}
					if group == "" && resource == "serviceaccounts/token" {
						problems = append(problems, at+" — TokenRequest creation")
					}
					if group == "" && base == "nodes" && mutation[verb] {
						problems = append(problems, at+" — node mutation")
					}
					if group == "admissionregistration.k8s.io" && mutation[verb] &&
						(base == "mutatingwebhookconfigurations" || base == "validatingwebhookconfigurations") {
						problems = append(problems, at+" — webhook-configuration mutation")
					}
					if group == "apiextensions.k8s.io" && base == "customresourcedefinitions" && mutation[verb] {
						problems = append(problems, at+" — CRD mutation")
					}
				}
			}
		}
	}
	return problems
}

// RunnerClasses returns every runner class name in sorted order: the VAP allowlist.
func (m *Matrix) RunnerClasses() []string {
	out := []string{}
	for _, runner := range m.Runners {
		out = append(out, runner.Class)
	}
	sort.Strings(out)
	return out
}

// APIRunnerClasses returns the sorted class names whose operation declares Kubernetes API
// access: only these may receive a bound projected token inside the Pod.
func (m *Matrix) APIRunnerClasses() []string {
	out := []string{}
	for _, runner := range m.Runners {
		if runner.APIAccess != APIAccessNone {
			out = append(out, runner.Class)
		}
	}
	sort.Strings(out)
	return out
}

// RunnerRole returns the single role of a runner class, or nil for zero-API classes.
func RunnerRole(runner Runner) *Role {
	for _, role := range runner.Roles {
		if len(role.Rules) > 0 {
			return &role
		}
	}
	return nil
}
