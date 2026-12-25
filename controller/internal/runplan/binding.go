// Package runplan owns the shared ordered operation-plan binding consumed by validation,
// execution, cleanup and recovery. It computes identical invocation and plan-step digests
// everywhere and never performs live target or environment validation itself.
package runplan

import (
	"fmt"
	"slices"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

// BindingInput separates pinned target shape from supplied namespace identity. Execution
// supplies validated live environment facts; recovery supplies operator-configured identity.
type BindingInput struct {
	Sequence   operations.ValidatedSequence
	Target     validationv1alpha1.RunTarget
	Namespaces []operations.NamespaceIdentity
}

// BoundInvocation is one ordered bound operation invocation.
type BoundInvocation struct {
	Ordinal          int
	OperationType    string
	Parameters       map[string]any
	WireParameters   []apicommon.Parameter
	CanonicalTarget  operations.CanonicalTarget
	InvocationDigest string
	PlanStepDigest   string
	Entry            operations.Entry
}

// Bind validates each operation target scope against the supplied identity and computes both
// digests per plan step. It performs no deduplication: repeated byte-identical operations
// remain distinct positional plan steps.
func Bind(input BindingInput) ([]BoundInvocation, error) {
	identity := map[string]operations.NamespaceIdentity{}
	for _, namespace := range input.Namespaces {
		if namespace.Name == "" {
			return nil, fmt.Errorf("bind plan: namespace identity lacks a name")
		}
		if _, exists := identity[namespace.Name]; exists {
			return nil, fmt.Errorf("bind plan: duplicate namespace identity %q", namespace.Name)
		}
		identity[namespace.Name] = namespace
	}
	namespaces := make([]operations.NamespaceIdentity, 0, len(input.Target.Namespaces))
	workloads := []operations.WorkloadIdentity{}
	for _, namespace := range input.Target.Namespaces {
		resolved, found := identity[namespace.Name]
		if !found {
			return nil, fmt.Errorf("bind plan: target namespace %q has no supplied identity", namespace.Name)
		}
		namespaces = append(namespaces, resolved)
		for _, workload := range namespace.Workloads {
			workloads = append(workloads, operations.WorkloadIdentity{
				Namespace: namespace.Name,
				Kind:      workload.Kind,
				Name:      workload.Name,
				UID:       workload.UID,
			})
		}
	}
	planTarget := operations.PlanStepTarget{}
	for _, namespace := range input.Target.Namespaces {
		row := operations.PlanStepNamespace{Name: namespace.Name, Workloads: []operations.PlanStepWorkload{}}
		for _, workload := range namespace.Workloads {
			row.Workloads = append(row.Workloads, operations.PlanStepWorkload{Kind: workload.Kind, Name: workload.Name, UID: workload.UID})
		}
		planTarget.Namespaces = append(planTarget.Namespaces, row)
	}
	bound := make([]BoundInvocation, 0, len(input.Sequence.Operations))
	for _, operation := range input.Sequence.Operations {
		canonicalTarget, err := operations.ValidateTarget(operation.Entry, namespaces, workloads)
		if err != nil {
			return nil, fmt.Errorf("bind plan step %d: %w", operation.Ordinal, err)
		}
		invocationDigest, err := operations.InvocationDigest(operation.Entry.OperationType, operation.Parameters, canonicalTarget)
		if err != nil {
			return nil, fmt.Errorf("bind plan step %d invocation digest: %w", operation.Ordinal, err)
		}
		planStepDigest, err := operations.PlanStepDigest(operation.Ordinal, operation.Entry.OperationType, operation.Parameters, planTarget)
		if err != nil {
			return nil, fmt.Errorf("bind plan step %d plan-step digest: %w", operation.Ordinal, err)
		}
		bound = append(bound, BoundInvocation{
			Ordinal:          operation.Ordinal,
			OperationType:    operation.Entry.OperationType,
			Parameters:       operation.Parameters,
			WireParameters:   append([]apicommon.Parameter(nil), operation.WireParameters...),
			CanonicalTarget:  canonicalTarget,
			InvocationDigest: invocationDigest,
			PlanStepDigest:   planStepDigest,
			Entry:            operation.Entry,
		})
	}
	return bound, nil
}

// AccessRow is one exact controller-identity permission requirement.
type AccessRow struct {
	Group     string
	Resource  string
	Verb      string
	Namespace string
}

// DeriveAccessRequirements derives exact preflight rows from registry metadata, the evidence
// channel and the post-005D guard table. No row survives as a hard-coded legacy default.
func DeriveAccessRequirements(bound []BoundInvocation, targetNamespaces []string, operatorNamespace string, mutationClassified bool) []AccessRow {
	rows := map[AccessRow]struct{}{}
	add := func(group, resource, verb, namespace string) {
		rows[AccessRow{Group: group, Resource: resource, Verb: verb, Namespace: namespace}] = struct{}{}
	}
	seenEntries := map[string]bool{}
	for _, invocation := range bound {
		if seenEntries[invocation.OperationType] {
			continue
		}
		seenEntries[invocation.OperationType] = true
		entry := invocation.Entry
		if entry.Execution.Mode == operations.ExecutionControllerDirect {
			for _, verbRow := range entry.Verbs {
				group := verbRow.APIGroup
				if group == "core" {
					group = ""
				}
				resource := verbRow.Resource
				if verbRow.Subresource != "" {
					resource += "/" + verbRow.Subresource
				}
				for _, verb := range verbRow.Verbs {
					if verbRow.Scope == "cluster" {
						add(group, resource, verb, "")
					} else {
						for _, namespace := range targetNamespaces {
							add(group, resource, verb, namespace)
						}
					}
				}
			}
		}
		if entry.Execution.Mode == operations.ExecutionRunnerJob {
			for _, namespace := range targetNamespaces {
				for _, verb := range []string{"create", "get", "delete"} {
					add("batch", "jobs", verb, namespace)
				}
			}
		}
		for _, kind := range entry.Observation.OwnedObjectKinds {
			group := kind.APIGroup
			if group == "core" {
				group = ""
			}
			if kind.Scope == "cluster" {
				add(group, kind.Resource, "list", "")
			} else {
				for _, namespace := range targetNamespaces {
					add(group, kind.Resource, "list", namespace)
				}
			}
		}
	}
	if len(bound) != 0 {
		add(validationv1alpha1.Group, "operationoutputs", "create", operatorNamespace)
		add(validationv1alpha1.Group, "operationoutputs", "get", operatorNamespace)
	}
	if mutationClassified {
		for _, namespace := range targetNamespaces {
			for _, verb := range []string{"create", "get", "list", "delete"} {
				add("coordination.k8s.io", "leases", verb, namespace)
			}
		}
		for _, verb := range []string{"create", "get", "list", "delete"} {
			add("coordination.k8s.io", "leases", verb, operatorNamespace)
		}
		add(validationv1alpha1.Group, "targetquarantines", "get", "")
		add(validationv1alpha1.Group, "targetquarantines", "list", "")
		add(validationv1alpha1.Group, "emergencycontrols", "get", "")
	}
	out := make([]AccessRow, 0, len(rows))
	for row := range rows {
		out = append(out, row)
	}
	slices.SortFunc(out, func(left, right AccessRow) int {
		a := left.Group + "/" + left.Resource + "/" + left.Namespace + "/" + left.Verb
		b := right.Group + "/" + right.Resource + "/" + right.Namespace + "/" + right.Verb
		switch {
		case a < b:
			return -1
		case a > b:
			return 1
		default:
			return 0
		}
	})
	return out
}

// LookupPlanStep locates one bound invocation by positional plan-step digest.
func LookupPlanStep(bound []BoundInvocation, digest string) (BoundInvocation, bool) {
	for _, invocation := range bound {
		if invocation.PlanStepDigest == digest {
			return invocation, true
		}
	}
	return BoundInvocation{}, false
}
