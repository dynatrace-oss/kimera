package runreconcile

import (
	"context"
	"fmt"
	"slices"

	"github.com/dynatrace-oss/kimera/controller/internal/runplan"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

type operationTypeSet interface {
	Registered(operationType string) bool
}

func validateRunPreparation(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe, env EnvironmentFacts, config operatorconfig.Config, registry operationTypeSet, catalog *operations.Document) (approval.RunFacts, error) {
	if err := validateRunStatic(run, recipe, env); err != nil {
		return approval.RunFacts{}, err
	}
	if catalog == nil {
		return approval.RunFacts{}, invalidValidation("OperationTypeUnregistered", "The immutable operation catalog is unavailable.")
	}
	// Pure validation is consumed separately from live target binding: it decides every
	// static shape, budget and registry-membership fact before any live fact is consumed.
	sequence, err := validateRecipePure(recipe.Spec, catalog)
	if err != nil {
		return approval.RunFacts{}, err
	}
	if err := validateRunAndRecipePure(run, recipe, sequence, config); err != nil {
		return approval.RunFacts{}, err
	}
	for _, operation := range sequence.Operations {
		if registry == nil || !registry.Registered(operation.Entry.OperationType) {
			return approval.RunFacts{}, invalidValidation("OperationTypeUnregistered", "A recipe operation is not present in the closed executor registry.")
		}
	}
	ceilings, err := effectiveRunCeilings(run, recipe, config)
	if err != nil {
		return approval.RunFacts{}, err
	}
	return approval.RunFacts{
		ClusterUID:    env.ClusterUID,
		NamespaceUIDs: namespaceUIDs(env),
		TargetUIDs:    targetUIDs(run.Spec.Target),
		RecipeDigest:  run.Spec.RecipeDigest,
		PlanDigest:    run.Spec.PlanDigest,
		RecipeRisk:    recipe.Spec.Risk,
		Ceilings:      ceilings,
	}, nil
}

func validateApprovalFacts(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe, env EnvironmentFacts, config operatorconfig.Config) (approval.RunFacts, error) {
	if err := validateRunStatic(run, recipe, env); err != nil {
		return approval.RunFacts{}, err
	}
	ceilings, err := effectiveRunCeilings(run, recipe, config)
	if err != nil {
		return approval.RunFacts{}, err
	}
	return approval.RunFacts{
		ClusterUID:    env.ClusterUID,
		NamespaceUIDs: namespaceUIDs(env),
		TargetUIDs:    targetUIDs(run.Spec.Target),
		RecipeDigest:  run.Spec.RecipeDigest,
		PlanDigest:    run.Spec.PlanDigest,
		RecipeRisk:    recipe.Spec.Risk,
		Ceilings:      ceilings,
	}, nil
}

func validateRunStatic(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe, env EnvironmentFacts) error {
	digest, err := runplan.RecipeDocumentDigest(recipe.Spec)
	if err != nil {
		return err
	}
	if digest != run.Spec.RecipeDigest {
		return invalidValidation("RecipeDigestMismatch", "The resolved recipe does not match the pinned digest.")
	}
	return validateTargetScope(run, recipe, env)
}

func validateTargetScope(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe, env EnvironmentFacts) error {
	for _, namespace := range run.Spec.Target.Namespaces {
		if !slices.Contains(recipe.Spec.TargetSelector.Namespaces, namespace.Name) {
			return invalidValidation("NamespaceNotEligible", "A target namespace is outside the recipe selector.")
		}
		factsIndex := slices.IndexFunc(env.Namespaces, func(candidate operatorconfig.NamespaceIdentity) bool {
			return candidate.Name == namespace.Name
		})
		if factsIndex == -1 {
			return invalidValidation("NamespaceNotManaged", "A target namespace lacks managed identity evidence.")
		}
		if env.Namespaces[factsIndex].UID == "" {
			return invalidValidation("NamespaceIdentityMismatch", "A target namespace identity is incomplete.")
		}
		if recipe.Spec.Version == "validation-recipe/v1" && len(namespace.Workloads) != 0 {
			return invalidValidation("ScopeTargetMismatch", "A namespace-scope recipe cannot carry workload targets.")
		}
	}
	return nil
}

func effectiveRunCeilings(run *validationv1alpha1.ValidationRun, recipe *validationv1alpha1.ValidationRecipe, config operatorconfig.Config) (approval.Ceilings, error) {
	if recipe.Spec.Version == "validation-recipe/v1" {
		if run.Spec.Budget != nil {
			return approval.Ceilings{}, invalidValidation("BudgetExceedsRecipe", "A v1 recipe has no budget ceilings for overrides.")
		}
		return config.Ceilings, nil
	}
	if recipe.Spec.Budgets == nil {
		return approval.Ceilings{}, invalidValidation("RecipeBudgetMissing", "The recipe lacks required budget ceilings.")
	}
	recipeCeilings := approval.Ceilings{
		Operations:       uint32(recipe.Spec.Budgets.Operations),
		Mutations:        uint32(recipe.Spec.Budgets.Mutations),
		WallClockSeconds: uint32(recipe.Spec.Budgets.WallClockSeconds),
		Concurrency:      uint32(recipe.Spec.Budgets.Concurrency),
	}
	if run.Spec.Budget != nil {
		for _, dimension := range []struct {
			override *int32
			ceiling  int32
		}{
			{run.Spec.Budget.Operations, recipe.Spec.Budgets.Operations},
			{run.Spec.Budget.Mutations, recipe.Spec.Budgets.Mutations},
			{run.Spec.Budget.WallClockSeconds, recipe.Spec.Budgets.WallClockSeconds},
			{run.Spec.Budget.Concurrency, recipe.Spec.Budgets.Concurrency},
		} {
			if dimension.override != nil && (*dimension.override <= 0 || *dimension.override > dimension.ceiling) {
				return approval.Ceilings{}, invalidValidation("BudgetExceedsRecipe", "A run budget override does not lower the recipe ceiling.")
			}
		}
	}
	ceilings := approval.Ceilings{
		Operations:       min(config.Ceilings.Operations, recipeCeilings.Operations),
		Mutations:        min(config.Ceilings.Mutations, recipeCeilings.Mutations),
		WallClockSeconds: min(config.Ceilings.WallClockSeconds, recipeCeilings.WallClockSeconds),
		Concurrency:      min(config.Ceilings.Concurrency, recipeCeilings.Concurrency),
	}
	if run.Spec.Budget != nil {
		if run.Spec.Budget.Operations != nil {
			ceilings.Operations = min(ceilings.Operations, uint32(*run.Spec.Budget.Operations))
		}
		if run.Spec.Budget.Mutations != nil {
			ceilings.Mutations = min(ceilings.Mutations, uint32(*run.Spec.Budget.Mutations))
		}
		if run.Spec.Budget.WallClockSeconds != nil {
			ceilings.WallClockSeconds = min(ceilings.WallClockSeconds, uint32(*run.Spec.Budget.WallClockSeconds))
		}
		if run.Spec.Budget.Concurrency != nil {
			ceilings.Concurrency = min(ceilings.Concurrency, uint32(*run.Spec.Budget.Concurrency))
		}
	}
	return ceilings, nil
}

func targetUIDs(target validationv1alpha1.RunTarget) []string {
	out := []string{}
	for _, namespace := range target.Namespaces {
		for _, workload := range namespace.Workloads {
			out = append(out, workload.UID)
		}
	}
	return out
}

type targetKindMapping struct {
	gvk      schema.GroupVersionKind
	group    string
	resource string
}

// targetKindMappingOf is the closed kind table of the operator permission matrix. It is a
// switch rather than a package-level map so no mutation surface exists.
func targetKindMappingOf(kind string) (targetKindMapping, bool) {
	switch kind {
	case "Deployment":
		return targetKindMapping{gvk: schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}, group: "apps", resource: "deployments"}, true
	case "StatefulSet":
		return targetKindMapping{gvk: schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "StatefulSet"}, group: "apps", resource: "statefulsets"}, true
	case "DaemonSet":
		return targetKindMapping{gvk: schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "DaemonSet"}, group: "apps", resource: "daemonsets"}, true
	case "Service":
		return targetKindMapping{gvk: schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Service"}, resource: "services"}, true
	case "NetworkPolicy":
		return targetKindMapping{gvk: schema.GroupVersionKind{Group: "networking.k8s.io", Version: "v1", Kind: "NetworkPolicy"}, group: "networking.k8s.io", resource: "networkpolicies"}, true
	default:
		return targetKindMapping{}, false
	}
}

func VerifyPinnedTargets(ctx context.Context, reader client.Reader, target validationv1alpha1.RunTarget) error {
	for _, namespace := range target.Namespaces {
		for _, workload := range namespace.Workloads {
			mapping, ok := targetKindMappingOf(workload.Kind)
			if !ok {
				return invalidValidation("TargetKindUnsupported", "A pinned target kind is outside the operator permission matrix.")
			}
			obj := &unstructured.Unstructured{}
			obj.SetGroupVersionKind(mapping.gvk)
			key := client.ObjectKey{Namespace: namespace.Name, Name: workload.Name}
			err := reader.Get(ctx, key, obj)
			if apierrors.IsNotFound(err) {
				return invalidValidation("TargetDrift", "A pinned target object is absent.")
			}
			if err != nil {
				return fmt.Errorf("read pinned target: %w", wrapAPIError(err, permdeny.Operation{Verb: "get", Group: mapping.group, Resource: mapping.resource, Namespace: namespace.Name, Name: workload.Name}))
			}
			if string(obj.GetUID()) != workload.UID {
				return invalidValidation("TargetDrift", "A pinned target object UID changed.")
			}
		}
	}
	return nil
}
