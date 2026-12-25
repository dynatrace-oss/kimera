package operations

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
	"github.com/dynatrace-oss/kimera/controller/operations/riskorder"
)

var (
	dnsSubdomainGroup = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	resourceToken     = regexp.MustCompile(`^[a-z][a-z0-9]{0,62}$`)
	runnerClassToken  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
	pascalKind        = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,62}$`)
	apiVersionShape   = regexp.MustCompile(`^v[0-9]+(alpha[0-9]+|beta[0-9]+)?$`)
	tokenShape        = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	printableASCII    = regexp.MustCompile(`^[\x20-\x7e]{1,512}$`)
)

var verbVocabulary = setOf("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection")
var mutationVerbs = setOf("create", "update", "patch", "delete", "deletecollection")
var factProvenances = setOf("kubernetes_api", "self_subject_access_review", "admission_dry_run", "probe_output", "provider_bundle", "derived")
var factTypes = setOf("boolean", "integer", "token", "token_set", "permission_check_set", "semver")
var persistentSideEffects = setOf(SideEffectRunOwnedObjectCreate, SideEffectRunOwnedObjectDelete, SideEffectPreexistingObjectPatch)

// resourceScopes is the constructor-scoped resource-scope table. A row not naming an entry
// here rejects rather than receiving an inferred scope; a subresource inherits its parent.
var resourceScopes = map[[2]string]string{
	{"core", "pods"}:                                                    "namespace",
	{"core", "services"}:                                                "namespace",
	{"core", "namespaces"}:                                              "cluster",
	{"core", "secrets"}:                                                 "namespace",
	{"core", "nodes"}:                                                   "cluster",
	{"core", "serviceaccounts"}:                                         "namespace",
	{"apps", "deployments"}:                                             "namespace",
	{"apps", "statefulsets"}:                                            "namespace",
	{"apps", "daemonsets"}:                                              "namespace",
	{"batch", "jobs"}:                                                   "namespace",
	{"networking.k8s.io", "networkpolicies"}:                            "namespace",
	{"authorization.k8s.io", "selfsubjectaccessreviews"}:                "cluster",
	{"authorization.k8s.io", "selfsubjectrulesreviews"}:                 "cluster",
	{"rbac.authorization.k8s.io", "roles"}:                              "namespace",
	{"rbac.authorization.k8s.io", "rolebindings"}:                       "namespace",
	{"rbac.authorization.k8s.io", "clusterroles"}:                       "cluster",
	{"rbac.authorization.k8s.io", "clusterrolebindings"}:                "cluster",
	{"admissionregistration.k8s.io", "mutatingwebhookconfigurations"}:   "cluster",
	{"admissionregistration.k8s.io", "validatingwebhookconfigurations"}: "cluster",
	{"apiextensions.k8s.io", "customresourcedefinitions"}:               "cluster",
}

// LookupOperation returns the entry with the exact operation ID.
func (d *Document) LookupOperation(id string) (Entry, bool) {
	for _, entry := range d.Entries {
		if entry.OperationType == id {
			return entry, true
		}
	}
	return Entry{}, false
}

// RecipeOperation resolves one recipe-declared operation ID fail-closed.
func (d *Document) RecipeOperation(id string) (Entry, error) {
	entry, found := d.LookupOperation(id)
	if !found {
		return Entry{}, fmt.Errorf("operation %q is not registered: %w", id, ErrUnknownOperation)
	}
	if !entry.RecipeVisible || entry.OperationClass != OperationClassExperiment {
		return Entry{}, fmt.Errorf("operation %q is not recipe-visible: %w", id, ErrUnknownOperation)
	}
	return entry, nil
}

// ValidateRegistry validates every semantic invariant of one parsed registry document.
// Violations are collected and joined; each names its invariant number.
func ValidateRegistry(document *Document) error {
	var violations []error
	fail := func(format string, args ...any) {
		violations = append(violations, fmt.Errorf(format, args...))
	}
	if !slices.Equal(document.RiskOrder, riskorder.Tokens()) {
		fail("invariant 15: embedded risk order diverges from riskorder.Tokens()")
	}
	for _, token := range document.DeniedEffectActions {
		if !slices.Contains(document.EffectActions, token) {
			fail("invariant 25: denied_effect_actions token %q is outside effect_actions", token)
		}
	}
	seenIDs := map[string]bool{}
	for index := range document.Entries {
		entry := &document.Entries[index]
		if seenIDs[entry.OperationType] {
			fail("invariant 1: duplicate operation ID %q", entry.OperationType)
		}
		seenIDs[entry.OperationType] = true
		validateEntry(document, entry, fail)
	}
	validateRecoveryGraph(document, fail)
	if len(violations) != 0 {
		return errors.Join(violations...)
	}
	return nil
}

func validateEntry(document *Document, entry *Entry, fail func(string, ...any)) {
	id := entry.OperationType
	vocabulary := setOf(document.MutationFamilies...)
	for token := range setOf(document.EffectActions...) {
		vocabulary[token] = struct{}{}
	}
	for token := range sideEffectTokens {
		vocabulary[token] = struct{}{}
	}
	if member(vocabulary, id) {
		fail("invariant 24: operation ID %q collides with a mutation or side-effect vocabulary token", id)
	}
	if !member(operationClasses, entry.OperationClass) {
		fail("invariant 2: entry %q operation class %q is unknown", id, entry.OperationClass)
	}
	if entry.RecipeVisible && entry.OperationClass != OperationClassExperiment {
		fail("invariant 2: entry %q is recipe-visible but not an experiment", id)
	}
	if entry.RecipeVisible && !slices.Contains(riskorder.Tokens(), entry.Risk) {
		fail("invariant 2: recipe-visible entry %q lacks an O1 risk token", id)
	}
	if entry.OperationClass != OperationClassExperiment {
		if entry.RecipeVisible {
			fail("invariant 3: non-experiment entry %q is recipe-visible", id)
		}
		if entry.Risk != "" {
			fail("invariant 3: non-experiment entry %q carries experiment risk %q", id, entry.Risk)
		}
	}
	if len(entry.Description) == 0 || !printableASCII.MatchString(entry.Description) {
		fail("description: entry %q description is not printable ASCII of 1..512 characters", id)
	}
	if !member(targetKinds, entry.Target.Kind) {
		fail("invariant 17: entry %q target kind %q is unknown", id, entry.Target.Kind)
	}
	if entry.Target.Kind == TargetCluster {
		fail("invariant 23: entry %q declares a cluster target", id)
	}
	if entry.RecipeVisible && entry.Target.Kind == TargetNone {
		fail("invariant 18: recipe-visible entry %q uses target kind none", id)
	}
	if (entry.Target.Kind == TargetWorkload) != (len(entry.Target.WorkloadKinds) > 0) {
		fail("invariant 17: entry %q workload kinds mismatch target kind", id)
	}
	if len(entry.Target.WorkloadKinds) > 8 {
		fail("invariant 17: entry %q declares more than 8 workload kinds", id)
	}
	for _, kind := range entry.Target.WorkloadKinds {
		if !pascalKind.MatchString(kind) {
			fail("invariant 17: entry %q workload kind %q is not exact PascalCase", id, kind)
		}
	}
	if entry.Risk == "mutate_preexisting" {
		fail("invariant 20: entry %q declares risk mutate_preexisting", id)
	}
	validateExecution(entry, fail)
	validateVerbs(entry, fail)
	validateSideEffectsAndCleanup(entry, fail)
	validateParameters(entry, fail)
	validateOutput(entry, fail)
	validateMutationAuthority(entry, fail)
	validateCostsAndMappings(document, entry, fail)
	validateNetwork(entry, fail)
}

func validateExecution(entry *Entry, fail func(string, ...any)) {
	id := entry.OperationType
	if !member(executionModes, entry.Execution.Mode) {
		fail("invariant 12: entry %q execution mode %q is unknown", id, entry.Execution.Mode)
	}
	if entry.Execution.Mode == ExecutionControllerDirect {
		if entry.Execution.RunnerClass != "none" {
			fail("invariant 12: controller-direct entry %q declares runner class %q", id, entry.Execution.RunnerClass)
		}
		if entry.Execution.KubernetesAPI {
			fail("invariant 12: controller-direct entry %q declares runner API access", id)
		}
	}
	if entry.Execution.Mode == ExecutionRunnerJob {
		fail("invariant 35: entry %q declares runner_job execution, rejected in executable registry v1", id)
		if entry.Execution.RunnerClass == "none" || !runnerClassToken.MatchString(entry.Execution.RunnerClass) {
			fail("invariant 12: runner entry %q runner class %q is malformed", id, entry.Execution.RunnerClass)
		}
	}
	if !member(ambiguousAttempts, entry.Idempotency.AmbiguousAttempt) {
		fail("invariant 12: entry %q ambiguous-attempt token %q is unknown", id, entry.Idempotency.AmbiguousAttempt)
	}
	if entry.Idempotency.KeyFormat != "operation-invocation/v1" {
		fail("invariant 12: entry %q idempotency key format %q diverges", id, entry.Idempotency.KeyFormat)
	}
	if entry.TimeoutSeconds < 1 || entry.TimeoutSeconds > 3600 {
		fail("invariant 5: entry %q timeout %d is outside 1..3600", id, entry.TimeoutSeconds)
	}
}

func validateVerbs(entry *Entry, fail func(string, ...any)) {
	id := entry.OperationType
	if len(entry.Verbs) > 16 {
		fail("invariant 13: entry %q declares more than 16 verb rows", id)
	}
	seenRows := map[string]bool{}
	for _, row := range entry.Verbs {
		if row.APIGroup != "core" && (len(row.APIGroup) > 128 || !dnsSubdomainGroup.MatchString(row.APIGroup)) {
			fail("invariant 13: entry %q verb row api group %q is malformed", id, row.APIGroup)
		}
		if !resourceToken.MatchString(row.Resource) {
			fail("invariant 13: entry %q verb row resource %q is malformed", id, row.Resource)
		}
		if row.Subresource != "" && !resourceToken.MatchString(row.Subresource) {
			fail("invariant 13: entry %q verb row subresource %q is malformed", id, row.Subresource)
		}
		key := strings.Join([]string{row.APIGroup, row.Resource, row.Subresource, row.Scope, strings.Join(row.Verbs, ",")}, "/")
		if seenRows[key] {
			fail("invariant 1: entry %q duplicate verb row %q", id, key)
		}
		seenRows[key] = true
		if len(row.Verbs) == 0 || len(row.Verbs) > 8 || !slices.IsSorted(row.Verbs) {
			fail("invariant 13: entry %q verb row %s verbs are not a sorted distinct subset", id, key)
		}
		for index, verb := range row.Verbs {
			if !member(verbVocabulary, verb) {
				fail("invariant 13: entry %q verb %q is outside the closed vocabulary", id, verb)
			}
			if index > 0 && row.Verbs[index-1] == verb {
				fail("invariant 13: entry %q duplicate verb %q in one row", id, verb)
			}
		}
		scope, known := resourceScopes[[2]string{row.APIGroup, row.Resource}]
		if !known {
			fail("scope: entry %q resource %s/%s is outside the constructor-scoped table", id, row.APIGroup, row.Resource)
		} else if row.Scope != scope {
			fail("scope: entry %q resource %s/%s declares scope %q but the table requires %q", id, row.APIGroup, row.Resource, row.Scope, scope)
		}
		for _, verb := range row.Verbs {
			if verb == "deletecollection" {
				fail("invariant 13: entry %q declares deletecollection on %s/%s", id, row.APIGroup, row.Resource)
			}
			if row.Resource == "secrets" {
				fail("invariant 13: entry %q declares secret verb %s", id, verb)
			}
			if row.Resource == "pods" && row.Subresource == "exec" {
				fail("invariant 13: entry %q declares pods/exec", id)
			}
			if row.Resource == "serviceaccounts" && row.Subresource == "token" {
				fail("invariant 13: entry %q declares serviceaccounts/token", id)
			}
			if member(mutationVerbs, verb) {
				switch {
				case row.APIGroup == "core" && row.Resource == "nodes":
					fail("invariant 13: entry %q declares node mutation", id)
				case row.APIGroup == "rbac.authorization.k8s.io" && (row.Resource == "clusterroles" || row.Resource == "clusterrolebindings"):
					fail("invariant 13: entry %q declares cluster-RBAC mutation", id)
				case row.APIGroup == "admissionregistration.k8s.io":
					fail("invariant 13: entry %q declares webhook-configuration mutation", id)
				case row.APIGroup == "apiextensions.k8s.io" && row.Resource == "customresourcedefinitions":
					fail("invariant 13: entry %q declares CRD mutation", id)
				}
			}
		}
	}
}

func sideEffectSet(entry *Entry) map[string]struct{} {
	return setOf(entry.SideEffects...)
}

func hasPersistentSideEffect(entry *Entry) bool {
	for token := range sideEffectSet(entry) {
		if member(persistentSideEffects, token) {
			return true
		}
	}
	return false
}

func validateSideEffectsAndCleanup(entry *Entry, fail func(string, ...any)) {
	id := entry.OperationType
	effects := sideEffectSet(entry)
	for token := range effects {
		if !member(sideEffectTokens, token) {
			fail("invariant 24: entry %q side effect %q is outside the closed vocabulary", id, token)
		}
	}
	if member(effects, SideEffectPreexistingObjectPatch) {
		fail("invariant 20: entry %q declares preexisting_object_patch", id)
	}
	if len(entry.SideEffects) != len(effects) {
		fail("invariant 1: entry %q duplicate side-effect token", id)
	}
	if member(effects, SideEffectPreexistingObjectPatch) && entry.Observation.ObjectAdoption != "preconditioned_target" {
		fail("invariant 10: entry %q preexisting patch without preconditioned_target adoption", id)
	}
	ownedCreateOrDelete := member(effects, SideEffectRunOwnedObjectCreate) || member(effects, SideEffectRunOwnedObjectDelete)
	if ownedCreateOrDelete && entry.Observation.ObjectAdoption != "exact_labels_and_uid" {
		fail("invariant 9: entry %q run-owned object side effect without exact_labels_and_uid adoption", id)
	}
	if member(effects, SideEffectProbeProcessExecution) || member(effects, SideEffectNetworkTraffic) {
		if entry.Execution.Mode != ExecutionRunnerJob || !member(effects, SideEffectRunOwnedObjectCreate) {
			fail("invariant 32: entry %q probe or network side effect without runner_job run-owned object creation", id)
		}
	}
	if !member(adoptionModes, entry.Observation.ObjectAdoption) {
		fail("invariant 9: entry %q object adoption %q is unknown", id, entry.Observation.ObjectAdoption)
	}
	if member(effects, SideEffectRunOwnedObjectCreate) && len(entry.Observation.OwnedObjectKinds) == 0 {
		fail("invariant 21: entry %q run_owned_object_create declares no owned object kinds", id)
	}
	if len(entry.Observation.OwnedObjectKinds) > 8 {
		fail("invariant 21: entry %q declares more than 8 owned object kinds", id)
	}
	seenKinds := map[string]bool{}
	for _, kind := range entry.Observation.OwnedObjectKinds {
		if kind.APIGroup == "validation.kimera.dev" || kind.APIGroup == "evidence.kimera.dev" {
			fail("invariant 21: entry %q declares evidence infrastructure %s/%s as an owned object kind", id, kind.APIGroup, kind.Resource)
		}
		if !apiVersionShape.MatchString(kind.Version) {
			fail("invariant 21: entry %q owned kind version %q is malformed", id, kind.Version)
		}
		if !pascalKind.MatchString(kind.Kind) {
			fail("invariant 21: entry %q owned kind %q is not exact PascalCase", id, kind.Kind)
		}
		if kind.APIGroup != "core" && !dnsSubdomainGroup.MatchString(kind.APIGroup) {
			fail("invariant 21: entry %q owned kind api group %q is malformed", id, kind.APIGroup)
		}
		if !resourceToken.MatchString(kind.Resource) {
			fail("invariant 21: entry %q owned kind resource %q is malformed", id, kind.Resource)
		}
		key := strings.Join([]string{kind.APIGroup, kind.Version, kind.Kind, kind.Resource, kind.Scope}, "/")
		if seenKinds[key] {
			fail("invariant 1: entry %q duplicate owned object kind %q", id, key)
		}
		seenKinds[key] = true
		scope, known := resourceScopes[[2]string{kind.APIGroup, kind.Resource}]
		if !known {
			fail("scope: entry %q owned kind resource %s/%s is outside the constructor-scoped table", id, kind.APIGroup, kind.Resource)
		} else if kind.Scope != scope {
			fail("scope: entry %q owned kind %s/%s declares scope %q but the table requires %q", id, kind.APIGroup, kind.Resource, kind.Scope, scope)
		}
	}
	validateCleanup(entry, effects, fail)
}

func validateCleanup(entry *Entry, effects map[string]struct{}, fail func(string, ...any)) {
	id := entry.OperationType
	cleanup := entry.Cleanup
	if !member(cleanupStrategies, cleanup.Strategy) || !member(cleanupImplementations, cleanup.Implementation) || !member(cleanupVerifiers, cleanup.Verifier) {
		fail("cleanup cross-field: entry %q cleanup tokens are outside the closed vocabulary", id)
		return
	}
	consistent := false
	switch cleanup.Strategy {
	case "none":
		consistent = cleanup.Implementation == "none" && cleanup.Verifier == "not_required"
	case "delete_owned":
		consistent = (cleanup.Implementation == "same_handler" || cleanup.Implementation == "recovery_operation") && cleanup.Verifier == "owned_objects_absent"
	case "rollback":
		consistent = (cleanup.Implementation == "same_handler" || cleanup.Implementation == "recovery_operation") && cleanup.Verifier == "preexisting_state_restored"
	case "manual_recovery":
		consistent = cleanup.Implementation == "manual_procedure" && cleanup.Verifier == "manual_evidence"
	}
	if !consistent {
		fail("cleanup cross-field: entry %q strategy %q implementation %q verifier %q disagree", id, cleanup.Strategy, cleanup.Implementation, cleanup.Verifier)
	}
	if cleanup.Implementation == "recovery_operation" && cleanup.RecoveryOperation == "" {
		fail("cleanup cross-field: entry %q recovery_operation implementation without a reference", id)
	}
	if cleanup.Implementation != "recovery_operation" && cleanup.RecoveryOperation != "" {
		fail("cleanup cross-field: entry %q recovery reference without recovery_operation implementation", id)
	}
	persistent := hasPersistentSideEffect(entry)
	if !persistent && cleanup.Strategy != "none" {
		fail("invariant 33: entry %q with no persistent target-object mutation side effect carries cleanup strategy %q", id, cleanup.Strategy)
	}
	if entry.OperationClass == OperationClassExperiment && persistent && cleanup.Strategy == "none" {
		fail("invariant 16: experiment entry %q persistent side effect with cleanup strategy none", id)
	}
	if entry.OperationClass == OperationClassExperiment {
		ownedCreateOrDelete := member(effects, SideEffectRunOwnedObjectCreate) || member(effects, SideEffectRunOwnedObjectDelete)
		if ownedCreateOrDelete && cleanup.Strategy != "delete_owned" && cleanup.Strategy != "manual_recovery" {
			fail("invariant 16: entry %q run-owned object side effect requires delete_owned or manual_recovery cleanup", id)
		}
		if member(effects, SideEffectPreexistingObjectPatch) && cleanup.Strategy != "rollback" && cleanup.Strategy != "manual_recovery" {
			fail("invariant 16: entry %q preexisting patch requires rollback or manual_recovery cleanup", id)
		}
	}
}

func validateParameters(entry *Entry, fail func(string, ...any)) {
	id := entry.OperationType
	if len(entry.Input.Parameters) > 32 {
		fail("invariant 28: entry %q declares more than 32 parameters", id)
	}
	seen := map[string]bool{}
	for _, spec := range entry.Input.Parameters {
		if seen[spec.Name] {
			fail("invariant 1: entry %q duplicate parameter %q", id, spec.Name)
		}
		seen[spec.Name] = true
		for _, bound := range []*int64{spec.Min, spec.Max} {
			if bound != nil && (*bound < MinSafeInteger || *bound > MaxSafeInteger) {
				fail("invariant 27: entry %q parameter %q integer bound outside the RFC 8785 safe interval", id, spec.Name)
			}
		}
		if err := ValidateParameterSpec(spec); err != nil {
			fail("invariant 28: entry %q %v", id, err)
		}
	}
}

func validateOutput(entry *Entry, fail func(string, ...any)) {
	id := entry.OperationType
	if entry.OutputLimit.MaxBytes < 1 || entry.OutputLimit.MaxBytes > 16384 {
		fail("invariant 19: entry %q output max_bytes %d is outside 1..16384", id, entry.OutputLimit.MaxBytes)
	}
	if entry.OutputLimit.MaxAssertions < 1 || entry.OutputLimit.MaxAssertions > 32 {
		fail("invariant 5: entry %q output max_assertions %d is outside 1..32", id, entry.OutputLimit.MaxAssertions)
	}
	if entry.OutputLimit.MaxEvidenceRefs < 1 || entry.OutputLimit.MaxEvidenceRefs > 64 {
		fail("invariant 5: entry %q output max_evidence_refs %d is outside 1..64", id, entry.OutputLimit.MaxEvidenceRefs)
	}
	if len(entry.Output.Facts) > 32 || len(entry.Output.Assertions) > 32 {
		fail("invariant 1: entry %q declares more than 32 facts or assertions", id)
	}
	facts := map[string]FactSpec{}
	for _, fact := range entry.Output.Facts {
		if !lowerSnake.MatchString(fact.Key) {
			fail("invariant 1: entry %q fact key %q is not lower snake case", id, fact.Key)
		}
		if facts[fact.Key].Key != "" {
			fail("invariant 1: entry %q duplicate fact key %q", id, fact.Key)
		}
		facts[fact.Key] = fact
		if !member(factTypes, fact.Type) {
			fail("invariant 26: entry %q fact %q declares type %q; no general string type exists", id, fact.Key, fact.Type)
		}
		if !member(factProvenances, fact.Provenance) {
			fail("invariant 26: entry %q fact %q provenance %q is outside the closed vocabulary", id, fact.Key, fact.Provenance)
		}
		setType := fact.Type == "token_set" || fact.Type == "permission_check_set"
		tokenType := fact.Type == "token" || fact.Type == "token_set"
		if tokenType && len(fact.Values) == 0 {
			fail("invariant 30: entry %q fact %q of type %s lacks declared values", id, fact.Key, fact.Type)
		}
		if !tokenType && fact.Values != nil {
			fail("invariant 30: entry %q fact %q of type %s declares forbidden values", id, fact.Key, fact.Type)
		}
		if len(fact.Values) > 64 || !slices.IsSorted(fact.Values) {
			fail("invariant 30: entry %q fact %q values violate cardinality or ordering", id, fact.Key)
		}
		for index, value := range fact.Values {
			if !tokenShape.MatchString(value) {
				fail("invariant 30: entry %q fact %q value %q is malformed", id, fact.Key, value)
			}
			if index > 0 && fact.Values[index-1] == value {
				fail("invariant 30: entry %q fact %q duplicate value %q", id, fact.Key, value)
			}
		}
		if fact.MaxItems != nil {
			if !setType {
				fail("invariant 30: entry %q fact %q max_items on a non-set type", id, fact.Key)
			}
			if *fact.MaxItems < 1 || *fact.MaxItems > 64 {
				fail("invariant 30: entry %q fact %q max_items outside 1..64", id, fact.Key)
			}
		}
	}
	seenAssertions := map[string]bool{}
	for _, assertion := range entry.Output.Assertions {
		if !lowerSnake.MatchString(assertion.ID) {
			fail("invariant 1: entry %q assertion ID %q is not lower snake case", id, assertion.ID)
		}
		if seenAssertions[assertion.ID] {
			fail("invariant 1: entry %q duplicate assertion ID %q", id, assertion.ID)
		}
		seenAssertions[assertion.ID] = true
		fact, declared := facts[assertion.FactKey]
		if !declared {
			fail("invariant 4: entry %q assertion %q references undeclared fact %q", id, assertion.ID, assertion.FactKey)
			continue
		}
		if err := operationassert.ValidateComparator(fact.Type, assertion.Comparator, assertion.Want); err != nil {
			fail("invariant 4: entry %q assertion %q comparator: %v", id, assertion.ID, err)
		}
	}
}

func validateMutationAuthority(entry *Entry, fail func(string, ...any)) {
	id := entry.OperationType
	effects := sideEffectSet(entry)
	persistent := hasPersistentSideEffect(entry)
	measurementOnly := entry.MutationCost == 0 && entry.CleanupCost == 0 && !persistent
	reviewToken := member(effects, SideEffectNonpersistingAPIReview)
	dryRunToken := member(effects, SideEffectAdmissionDryRunRequest)
	if measurementOnly {
		reviewCovered := false
		dryRunCovered := false
		for _, row := range entry.Verbs {
			for _, verb := range row.Verbs {
				if !member(mutationVerbs, verb) {
					continue
				}
				isReviewRow := row.APIGroup == "authorization.k8s.io" && row.Resource == "selfsubjectaccessreviews" && row.Scope == "cluster"
				switch {
				case verb != "create":
					fail("invariant 34: measurement-only entry %q declares mutation verb %s on %s/%s", id, verb, row.APIGroup, row.Resource)
				case isReviewRow:
					if !reviewToken {
						fail("invariant 34: entry %q SSAR create row without nonpersisting_api_review", id)
					}
					reviewCovered = true
				default:
					if !dryRunToken {
						fail("invariant 34: entry %q non-review create on %s/%s without admission_dry_run_request", id, row.APIGroup, row.Resource)
					}
					dryRunCovered = true
				}
			}
		}
		if reviewToken && !reviewCovered {
			fail("invariant 34: entry %q nonpersisting_api_review token covers no SSAR create row", id)
		}
		if dryRunToken && !dryRunCovered {
			fail("invariant 34: entry %q admission_dry_run_request token covers no non-review create row", id)
		}
		if (reviewToken || dryRunToken) && entry.Risk != "read_only" && entry.OperationClass == OperationClassExperiment {
			fail("invariant 34: measurement-token entry %q declares risk %q above read_only", id, entry.Risk)
		}
		if (reviewToken || dryRunToken) && (len(entry.MutationMapping.Families) != 0 || len(entry.MutationMapping.EffectActions) != 0) {
			fail("invariant 34: measurement-token entry %q declares nonempty mutation mappings", id)
		}
		return
	}
	// Mutation-causing entry shape.
	if entry.Risk == "read_only" || entry.Risk == "" {
		fail("invariant 34: mutation-causing entry %q requires risk above read_only", id)
	}
	if len(entry.MutationMapping.Families) == 0 || len(entry.MutationMapping.EffectActions) == 0 {
		fail("invariant 7: mutation-causing entry %q requires nonempty mutation mappings", id)
	}
	if entry.Execution.Mode != ExecutionRunnerJob {
		fail("invariant 8: persistent mutation entry %q requires runner_job execution", id)
	}
}

func validateCostsAndMappings(document *Document, entry *Entry, fail func(string, ...any)) {
	id := entry.OperationType
	if entry.MutationCost < 0 || entry.MutationCost > 16 || entry.CleanupCost < 0 || entry.CleanupCost > 16 {
		fail("invariant 6: entry %q costs outside 0..16", id)
	}
	persistent := hasPersistentSideEffect(entry)
	if (entry.MutationCost == 0) == persistent {
		fail("invariant 6: entry %q mutation cost %d contradicts persistent side-effect presence", id, entry.MutationCost)
	}
	automaticCleanup := entry.Cleanup.Strategy == "delete_owned" || entry.Cleanup.Strategy == "rollback"
	if (entry.CleanupCost != 0) != automaticCleanup {
		fail("invariant 6: entry %q cleanup cost %d contradicts cleanup implementation", id, entry.CleanupCost)
	}
	if entry.Risk == "read_only" {
		if entry.MutationCost != 0 || entry.CleanupCost != 0 || len(entry.MutationMapping.Families) != 0 || len(entry.MutationMapping.EffectActions) != 0 || persistent {
			fail("invariant 29: read_only entry %q carries mutation authority metadata", id)
		}
	}
	if (entry.MutationCost != 0 || persistent) && entry.Risk == "read_only" {
		fail("invariant 29: mutation-causing entry %q declares read_only", id)
	}
	for _, family := range entry.MutationMapping.Families {
		if !slices.Contains(document.MutationFamilies, family) {
			fail("invariant 25: entry %q mutation family %q is outside the authoritative vocabulary", id, family)
		}
	}
	for _, action := range entry.MutationMapping.EffectActions {
		if !slices.Contains(document.EffectActions, action) {
			fail("invariant 25: entry %q effect action %q is outside the authoritative vocabulary", id, action)
		}
		if slices.Contains(document.DeniedEffectActions, action) {
			fail("invariant 25: entry %q effect action %q is a denied action", id, action)
		}
		if action == "delete_collection" {
			fail("invariant 7: entry %q maps delete_collection", id)
		}
	}
}

func validateNetwork(entry *Entry, fail func(string, ...any)) {
	id := entry.OperationType
	if !member(networkEgressModes, entry.Network.Egress) {
		fail("invariant 11: entry %q network egress %q is unknown", id, entry.Network.Egress)
	}
	effects := sideEffectSet(entry)
	if member(effects, SideEffectNetworkTraffic) != (entry.Network.Egress != "none") {
		fail("invariant 11: entry %q network_traffic side effect and egress disagree", id)
	}
	if entry.Network.Egress != "none" {
		fail("invariant 11: entry %q declares non-none egress, rejected in executable registry v1", id)
	}
}

func validateRecoveryGraph(document *Document, fail func(string, ...any)) {
	for index := range document.Entries {
		entry := &document.Entries[index]
		if entry.Cleanup.RecoveryOperation == "" {
			continue
		}
		visited := map[string]bool{entry.OperationType: true}
		current := entry.Cleanup.RecoveryOperation
		for {
			if visited[current] {
				fail("invariant 31: recovery reference cycle through %q", current)
				break
			}
			visited[current] = true
			target, found := document.LookupOperation(current)
			if !found {
				fail("invariant 31: entry %q recovery reference %q is unregistered", entry.OperationType, current)
				break
			}
			if target.OperationClass != OperationClassRecovery {
				fail("invariant 31: recovery reference %q does not name a recovery-class entry", current)
				break
			}
			if target.Cleanup.RecoveryOperation == "" {
				break
			}
			current = target.Cleanup.RecoveryOperation
		}
	}
}
