package simulate

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

const providerProvenance = "provider_bundle"

// Simulate reports verbs, targets, counts, privileges, duration and cleanup for a bound plan.
// ObjectCount counts steps that create run-owned objects. MutationCount sums Entry.MutationCost.
// An effect is irreversible when its entry needs manual recovery or carries destructive risk.
func Simulate(bound []runplan.BoundInvocation, targetNamespaces []string, operatorNamespace string) (Response, error) {
	if len(bound) == 0 {
		return Response{}, errors.New("simulate plan: plan has no steps")
	}
	digest, err := runplan.RenderedPlanDigest(bound)
	if err != nil {
		return Response{}, fmt.Errorf("simulate plan: %w", err)
	}
	response := Response{PlanDigest: digest}
	verbs := map[string]*operations.VerbRow{}
	targets := map[operations.CanonicalTarget]struct{}{}
	providers := map[string]struct{}{}
	cleanups := map[string]struct{}{}
	irreversible := map[string]struct{}{}
	for _, invocation := range bound {
		entry := invocation.Entry
		targets[invocation.CanonicalTarget] = struct{}{}
		response.MutationCount += entry.MutationCost
		response.DurationSeconds += entry.TimeoutSeconds
		if slices.Contains(entry.SideEffects, operations.SideEffectRunOwnedObjectCreate) {
			response.ObjectCount++
		}
		if entry.Cleanup.Strategy != operations.CleanupNone {
			cleanups[entry.Cleanup.Strategy] = struct{}{}
		}
		if entry.Cleanup.Strategy == operations.CleanupManualRecovery || entry.Risk == "destructive" {
			effects := entry.SideEffects
			if len(effects) == 0 {
				effects = []string{entry.Risk}
			}
			for _, effect := range effects {
				irreversible[entry.OperationType+": "+effect] = struct{}{}
			}
		}
		for _, fact := range entry.Output.Facts {
			if fact.Provenance == providerProvenance {
				providers[entry.OperationType+": "+fact.Key] = struct{}{}
			}
		}
		for _, row := range entry.Verbs {
			key := row.APIGroup + "/" + row.Resource + "/" + row.Subresource + "/" + row.Scope
			merged, found := verbs[key]
			if !found {
				merged = &operations.VerbRow{APIGroup: row.APIGroup, Resource: row.Resource, Subresource: row.Subresource, Scope: row.Scope}
				verbs[key] = merged
			}
			merged.Verbs = append(merged.Verbs, row.Verbs...)
		}
	}
	response.Verbs = make([]operations.VerbRow, 0, len(verbs))
	for _, row := range verbs {
		slices.Sort(row.Verbs)
		row.Verbs = slices.Compact(row.Verbs)
		response.Verbs = append(response.Verbs, *row)
	}
	slices.SortFunc(response.Verbs, func(left, right operations.VerbRow) int {
		return cmp.Or(
			cmp.Compare(left.APIGroup, right.APIGroup),
			cmp.Compare(left.Resource, right.Resource),
			cmp.Compare(left.Subresource, right.Subresource),
			cmp.Compare(left.Scope, right.Scope),
		)
	})
	response.Targets = make([]operations.CanonicalTarget, 0, len(targets))
	for target := range targets {
		response.Targets = append(response.Targets, target)
	}
	slices.SortFunc(response.Targets, func(left, right operations.CanonicalTarget) int {
		return cmp.Or(
			cmp.Compare(left.Kind, right.Kind),
			cmp.Compare(left.Namespace, right.Namespace),
			cmp.Compare(left.WorkloadKind, right.WorkloadKind),
			cmp.Compare(left.Name, right.Name),
			cmp.Compare(left.UID, right.UID),
			cmp.Compare(left.NamespaceUID, right.NamespaceUID),
		)
	})
	response.Namespaces = slices.Compact(slices.Sorted(slices.Values(targetNamespaces)))
	if response.Namespaces == nil {
		response.Namespaces = []string{}
	}
	response.RequiredPrivileges = runplan.DeriveAccessRequirements(bound, response.Namespaces, operatorNamespace, response.MutationCount > 0)
	response.ProviderQueries = sortedKeys(providers)
	response.CleanupMethods = sortedKeys(cleanups)
	response.IrreversibleEffects = sortedKeys(irreversible)
	return response, nil
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}
