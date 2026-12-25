package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

// ValidationRecipeSpec embeds the recipe document as structural content. The camelCase keys map
// one-to-one onto the snake_case recipe document vocabulary: preconditions, target_selector,
// trusted_operation, expected_signals, evidence_requirements, required_capabilities,
// wall_clock_seconds. Digest reconstruction re-serializes the spec fields into the document
// shape with the version-domain string inside the hashed content, sorting every set-valued
// array by ascending ASCII byte value; no digest is stored inside the document.
//
// The whole spec is immutable after creation (seed D3): delete and recreate is the only
// mutation path, and run-side digest pinning closes that residual. The rule attaches at spec
// rather than the object root so rejections carry structured field attribution.
//
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
// +kubebuilder:validation:XValidation:rule="!has(self.observationWindow) || (duration(self.observationWindow) > duration('0s') && duration(self.observationWindow) <= duration('24h'))",message="observationWindow must be a positive duration of at most 24 hours"
type ValidationRecipeSpec struct {
	// version is the recipe document version-domain string, not the CRD apiVersion.
	// +kubebuilder:validation:Enum=`validation-recipe/v1`;`validation-recipe/v2`
	Version string `json:"version"`

	// preconditions state what must already be true. Closed observational vocabulary shared by
	// both version domains.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	// +kubebuilder:validation:items:Enum=namespace_exists;workload_present
	Preconditions []string `json:"preconditions"`

	// targetSelector declares the eligible namespaces.
	TargetSelector RecipeTargetSelector `json:"targetSelector"`

	// risk is a lowercase snake-case risk token. v1 pins it to read_only; the exact mutation
	// risk vocabulary and ordering are owned by the TICKET registry, not this schema.
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9_]{0,63}$`
	// +kubebuilder:validation:MaxLength=64
	Risk string `json:"risk"`

	// trustedOperation is the v1 single-operation declaration, exactly assess_namespace in v1
	// and forbidden in v2, where the operations list is the only declaration mechanism.
	// +optional
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9_]{0,63}$`
	// +kubebuilder:validation:MaxLength=64
	TrustedOperation string `json:"trustedOperation,omitempty"`

	// expectedSignals state what an observer should report. Closed observational vocabulary.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	// +kubebuilder:validation:items:Enum=namespace_assessed;workload_observed
	ExpectedSignals []string `json:"expectedSignals"`

	// evidenceRequirements request evidence reference kinds. Closed observational vocabulary.
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=2
	// +kubebuilder:validation:items:Enum=observation_reference;bundle_reference
	EvidenceRequirements []string `json:"evidenceRequirements"`

	// cleanup is the cleanup strategy token: exactly none in v1, a lowercase snake-case token in
	// v2 whose exact vocabulary is owned by the TICKET registry.
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9_]{0,63}$`
	// +kubebuilder:validation:MaxLength=64
	Cleanup string `json:"cleanup"`

	// requiredCapabilities names the provider evidence kinds needed. Closed observational
	// vocabulary; may be empty.
	// +listType=set
	// +kubebuilder:validation:MinItems=0
	// +kubebuilder:validation:MaxItems=6
	// +kubebuilder:validation:items:Enum=entity_topology;vulnerability_findings;runtime_events;logs;traces;problems
	RequiredCapabilities []string `json:"requiredCapabilities"`

	// operations is the v2 mutation declaration list. Forbidden in v1, required non-empty in v2.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	Operations []RecipeOperation `json:"operations,omitempty"`

	// budgets declares the ceiling the run overrides may only lower. Forbidden in v1, required
	// in v2.
	// +optional
	Budgets *RecipeBudgets `json:"budgets,omitempty"`

	// observationWindow is the recipe-owned evidence-completeness window for runs of this
	// recipe, serialized as a duration string. Absent means the operator-configured
	// ObservationWindow default applies. The spec-level CEL rule is the wire validation
	// because metav1.Duration carries no CRD format marker: positive and at most 24 hours.
	// +optional
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:MaxLength=64
	ObservationWindow *metav1.Duration `json:"observationWindow,omitempty"`
}

// RecipeTargetSelector declares the eligible namespaces for a recipe.
type RecipeTargetSelector struct {
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	Namespaces []string `json:"namespaces"`
}

// RecipeOperation is one mutation-domain operation entry. Type vocabulary and per-type
// parameter semantics are owned by the TICKET registry; this schema validates shape and
// bounds only, and the reconciler denies unknown operation IDs fail-closed before any side
// effect.
type RecipeOperation struct {
	// type is the operation type token.
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9_]{0,63}$`
	// +kubebuilder:validation:MaxLength=64
	Type string `json:"type"`

	// parameters is the per-type flat parameter list, present but possibly empty. Entries are
	// bounded name/value pairs (amendment A2.4): nested-open JSON cannot satisfy the
	// bounded-extension-field requirement, and the TICKET registry owns typed decoding of
	// values fail-closed.
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=32
	Parameters []apicommon.Parameter `json:"parameters"`
}

// RecipeBudgets declares the ceilings a run's budget overrides may only lower.
type RecipeBudgets struct {
	// operations is the maximum operation count.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=128
	Operations int32 `json:"operations"`
	// mutations is the maximum mutation count.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=128
	Mutations int32 `json:"mutations"`
	// wallClockSeconds is the maximum wall-clock runtime.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=86400
	WallClockSeconds int32 `json:"wallClockSeconds"`
	// concurrency is the maximum parallel operation count.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=16
	Concurrency int32 `json:"concurrency"`
}

// ValidationRecipeStatus carries the uniform minimal lifecycle status.
type ValidationRecipeStatus struct {
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []apicommon.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=vrcp

// ValidationRecipe is cluster-scoped platform-controlled content declaring mutation capability.
type ValidationRecipe struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +kubebuilder:validation:XValidation:rule="self.version != 'validation-recipe/v1' || (self.risk == 'read_only' && has(self.trustedOperation) && self.trustedOperation == 'assess_namespace' && self.cleanup == 'none' && !has(self.operations) && !has(self.budgets))",message="validation-recipe/v1 requires risk read_only, trustedOperation assess_namespace, cleanup none, and forbids operations and budgets"
	// +kubebuilder:validation:XValidation:rule="self.version != 'validation-recipe/v2' || (!has(self.trustedOperation) && has(self.operations) && has(self.budgets))",message="validation-recipe/v2 requires operations and budgets and forbids trustedOperation"
	Spec   ValidationRecipeSpec   `json:"spec"`
	Status ValidationRecipeStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ValidationRecipeList is the list form of ValidationRecipe.
type ValidationRecipeList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ValidationRecipe `json:"items"`
}
