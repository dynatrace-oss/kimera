package operations

import (
	"fmt"
	"time"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/operations/riskorder"
)

// DenialError is a static machine-token validation denial. Reason is a closed vocabulary
// token consumed by terminal-cause mapping; Message is fixed bounded text with no cluster or
// attacker-controlled content.
type DenialError struct {
	Reason  string
	Message string
}

func (e *DenialError) Error() string {
	return fmt.Sprintf("validation denied: %s", e.Reason)
}

func deny(reason, message string) *DenialError {
	return &DenialError{Reason: reason, Message: message}
}

// ValidatedOperation is one pure-validated plan operation in array order.
type ValidatedOperation struct {
	Ordinal        int
	Entry          Entry
	Parameters     map[string]any
	WireParameters []apicommon.Parameter
}

// ValidatedSequence is the order-preserving output of pure recipe validation.
type ValidatedSequence struct {
	Operations []ValidatedOperation
}

// OperatorCeilings is the immutable operator budget configuration input.
type OperatorCeilings struct {
	Operations       int32
	Mutations        int32
	WallClockSeconds int32
	Concurrency      int32
}

var cleanupRecipeTokens = setOf("none", "delete_owned", "rollback", "manual_recovery")

// targetKindTable is the constructor-scoped pinned-target kind table. It is fixed at package
// initialization and never mutated from outside construction.
var targetKindTable = setOf("Deployment", "StatefulSet", "DaemonSet", "Service", "NetworkPolicy")

const maxPlannedOperations = 56

// ValidateRecipeOperations performs pure recipe validation: no run object, client, clock,
// randomness, live UID, environment fact or pinned-object state participates.
func ValidateRecipeOperations(spec validationv1alpha1.ValidationRecipeSpec, document *Document) (ValidatedSequence, error) {
	if spec.ObservationWindow != nil {
		if spec.ObservationWindow.Duration <= 0 || spec.ObservationWindow.Duration > 24*time.Hour {
			return ValidatedSequence{}, deny("RecipeSpecInvalid", "The observation window is not positive or exceeds 24 hours.")
		}
	}
	if _, err := riskorder.Rank(spec.Risk); err != nil {
		return ValidatedSequence{}, deny("RecipeSpecInvalid", "The recipe risk token is outside the O1 vocabulary.")
	}
	if !member(cleanupRecipeTokens, spec.Cleanup) {
		return ValidatedSequence{}, deny("RecipeSpecInvalid", "The recipe cleanup token is outside the closed vocabulary.")
	}
	var operations []validationv1alpha1.RecipeOperation
	switch spec.Version {
	case "validation-recipe/v1":
		if spec.Risk != "read_only" || spec.TrustedOperation != "assess_namespace" || spec.Cleanup != "none" {
			return ValidatedSequence{}, deny("RecipeSpecInvalid", "A v1 recipe diverges from the read-only single-operation shape.")
		}
		if len(spec.Operations) != 0 || spec.Budgets != nil {
			return ValidatedSequence{}, deny("RecipeSpecInvalid", "A v1 recipe carries v2 operations or budgets.")
		}
		operations = []validationv1alpha1.RecipeOperation{{Type: "assess_namespace"}}
	case "validation-recipe/v2":
		if len(spec.Operations) == 0 {
			return ValidatedSequence{}, deny("RecipeOperationMissing", "The recipe declares no executable operation.")
		}
		if spec.Budgets == nil {
			return ValidatedSequence{}, deny("RecipeBudgetMissing", "The recipe lacks required budget ceilings.")
		}
		if spec.TrustedOperation != "" {
			return ValidatedSequence{}, deny("RecipeSpecInvalid", "A v2 recipe carries the v1 trusted operation member.")
		}
		operations = spec.Operations
	default:
		return ValidatedSequence{}, deny("RecipeSpecInvalid", "The recipe version is outside the closed version domain.")
	}
	sequence := ValidatedSequence{Operations: make([]ValidatedOperation, 0, len(operations))}
	var mutationCostSum int64
	for ordinal, declared := range operations {
		entry, err := document.RecipeOperation(declared.Type)
		if err != nil {
			return ValidatedSequence{}, deny("OperationTypeUnregistered", "A recipe operation is not present in the closed executor registry.")
		}
		parameters, err := DecodeParameters(entry.Input.Parameters, declared.Parameters)
		if err != nil {
			return ValidatedSequence{}, deny("OperationParameterInvalid", "A recipe operation parameter is malformed, unknown or missing.")
		}
		if !riskorder.AtMost(entry.Risk, spec.Risk) {
			return ValidatedSequence{}, deny("RecipeSpecInvalid", "An operation risk exceeds the recipe risk ceiling.")
		}
		if spec.Cleanup == "none" && entry.MutationCost > 0 {
			return ValidatedSequence{}, deny("RecipeSpecInvalid", "A none-cleanup recipe carries a mutation-costing operation.")
		}
		if spec.Cleanup != "none" && entry.MutationCost > 0 && entry.Cleanup.Strategy != spec.Cleanup {
			return ValidatedSequence{}, deny("RecipeSpecInvalid", "An operation cleanup strategy diverges from the recipe cleanup token.")
		}
		mutationCostSum += int64(entry.MutationCost)
		wire := append([]apicommon.Parameter(nil), declared.Parameters...)
		sequence.Operations = append(sequence.Operations, ValidatedOperation{Ordinal: ordinal, Entry: entry, Parameters: parameters, WireParameters: wire})
	}
	if spec.Version == "validation-recipe/v2" {
		if int64(len(sequence.Operations)) > int64(spec.Budgets.Operations) {
			return ValidatedSequence{}, deny("RecipeBudgetExceeded", "The operation count exceeds the recipe operation ceiling.")
		}
		if mutationCostSum > int64(spec.Budgets.Mutations) {
			return ValidatedSequence{}, deny("RecipeBudgetExceeded", "The mutation cost sum exceeds the recipe mutation ceiling.")
		}
	}
	return sequence, nil
}

// ValidateRunAndRecipe performs pure run-and-recipe validation. It uses no live cluster state
// and never computes invocation digests because live UIDs are unbound.
func ValidateRunAndRecipe(run validationv1alpha1.ValidationRunSpec, recipe validationv1alpha1.ValidationRecipeSpec, sequence ValidatedSequence, ceilings OperatorCeilings) error {
	if _, err := time.Parse(time.RFC3339, string(run.Deadline)); err != nil {
		return deny("DeadlineMalformed", "The run deadline is not an RFC 3339 timestamp.")
	}
	namespaceCount := len(run.Target.Namespaces)
	workloadCount := 0
	for _, namespace := range run.Target.Namespaces {
		workloadCount += len(namespace.Workloads)
	}
	namespaceScoped := false
	workloadScoped := false
	for _, operation := range sequence.Operations {
		switch operation.Entry.Target.Kind {
		case TargetNamespace:
			namespaceScoped = true
		case TargetWorkload:
			workloadScoped = true
		}
	}
	if namespaceScoped && workloadScoped {
		return deny("ScopeTargetMismatch", "One recipe cannot mix namespace-scope and workload-scope operations.")
	}
	if namespaceScoped && (namespaceCount != 1 || workloadCount != 0) {
		return deny("ScopeTargetMismatch", "A namespace-scope operation set requires exactly one namespace and no workload target.")
	}
	if workloadScoped && (namespaceCount != 1 || workloadCount != 1) {
		return deny("ScopeTargetMismatch", "A workload-scope operation set requires exactly one pinned workload.")
	}
	selector := setOf(recipe.TargetSelector.Namespaces...)
	for _, namespace := range run.Target.Namespaces {
		if !member(selector, namespace.Name) {
			return deny("NamespaceNotEligible", "A target namespace is outside the recipe selector.")
		}
		for _, workload := range namespace.Workloads {
			if !member(targetKindTable, workload.Kind) {
				return deny("TargetKindUnsupported", "A pinned target kind is outside the operator permission matrix.")
			}
		}
	}
	effective, err := effectiveBudgets(run, recipe, ceilings)
	if err != nil {
		return err
	}
	operationCount := int64(len(sequence.Operations))
	if operationCount > maxPlannedOperations {
		return deny("ReceiptsExceedResidualReserve", "The planned operation set exceeds the receipt capacity reserved for residual evidence.")
	}
	if operationCount > effective.operations {
		return deny("BudgetExceedsRecipe", "The planned operation count exceeds the effective operation ceiling.")
	}
	var mutationCostSum int64
	for _, operation := range sequence.Operations {
		mutationCostSum += int64(operation.Entry.MutationCost)
	}
	if mutationCostSum > effective.mutations {
		return deny("BudgetExceedsRecipe", "The mutation cost sum exceeds the effective mutation ceiling.")
	}
	return nil
}

type resolvedBudgets struct {
	operations       int64
	mutations        int64
	wallClockSeconds int64
	concurrency      int64
}

func effectiveBudgets(run validationv1alpha1.ValidationRunSpec, recipe validationv1alpha1.ValidationRecipeSpec, ceilings OperatorCeilings) (resolvedBudgets, error) {
	effective := resolvedBudgets{
		operations:       int64(ceilings.Operations),
		mutations:        int64(ceilings.Mutations),
		wallClockSeconds: int64(ceilings.WallClockSeconds),
		concurrency:      int64(ceilings.Concurrency),
	}
	if recipe.Version == "validation-recipe/v1" {
		if run.Budget != nil {
			return resolvedBudgets{}, deny("BudgetExceedsRecipe", "A v1 recipe has no budget ceilings for overrides.")
		}
		if effective.operations > 1 {
			effective.operations = 1
		}
		effective.mutations = 0
		return effective, nil
	}
	ceiling := *recipe.Budgets
	lower := func(effectiveValue int64, recipeValue int32) int64 {
		if effectiveValue > int64(recipeValue) {
			return int64(recipeValue)
		}
		return effectiveValue
	}
	effective.operations = lower(effective.operations, ceiling.Operations)
	effective.mutations = lower(effective.mutations, ceiling.Mutations)
	effective.wallClockSeconds = lower(effective.wallClockSeconds, ceiling.WallClockSeconds)
	effective.concurrency = lower(effective.concurrency, ceiling.Concurrency)
	if run.Budget == nil {
		return effective, nil
	}
	type override struct {
		value   *int32
		ceiling int32
	}
	overrides := []override{
		{run.Budget.Operations, ceiling.Operations},
		{run.Budget.Mutations, ceiling.Mutations},
		{run.Budget.WallClockSeconds, ceiling.WallClockSeconds},
		{run.Budget.Concurrency, ceiling.Concurrency},
	}
	for _, item := range overrides {
		if item.value == nil {
			continue
		}
		if int64(*item.value) > int64(item.ceiling) {
			return resolvedBudgets{}, deny("BudgetExceedsRecipe", "A run budget override does not lower the recipe ceiling.")
		}
	}
	if run.Budget.Operations != nil && int64(*run.Budget.Operations) < effective.operations {
		effective.operations = int64(*run.Budget.Operations)
	}
	if run.Budget.Mutations != nil && int64(*run.Budget.Mutations) < effective.mutations {
		effective.mutations = int64(*run.Budget.Mutations)
	}
	if run.Budget.WallClockSeconds != nil && int64(*run.Budget.WallClockSeconds) < effective.wallClockSeconds {
		effective.wallClockSeconds = int64(*run.Budget.WallClockSeconds)
	}
	if run.Budget.Concurrency != nil && int64(*run.Budget.Concurrency) < effective.concurrency {
		effective.concurrency = int64(*run.Budget.Concurrency)
	}
	return effective, nil
}
