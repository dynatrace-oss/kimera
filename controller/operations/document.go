// Package operations validates the immutable typed-operation registry document.
package operations

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
)

//go:embed registry.v1.json
var embeddedRegistry []byte

var lowerSnake = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Document is the typed immutable registry document.
type Document struct {
	Version             string
	Revision            int
	RiskOrder           []string
	AssertionResults    []string
	MutationFamilies    []string
	EffectActions       []string
	DeniedEffectActions []string
	Entries             []Entry
}

// Entry is one operation registry entry.
type Entry struct {
	OperationType   string
	OperationClass  string
	RecipeVisible   bool
	Description     string
	Target          TargetSpec
	Execution       ExecutionSpec
	Input           InputSpec
	Verbs           []VerbRow
	Risk            string
	SideEffects     []string
	Idempotency     IdempotencySpec
	Observation     ObservationSpec
	TimeoutSeconds  int
	OutputLimit     OutputLimit
	Cleanup         CleanupSpec
	MutationCost    int
	CleanupCost     int
	MutationMapping MutationMapping
	Network         NetworkSpec
	Output          OutputSpec
}

type TargetSpec struct {
	Kind          string
	WorkloadKinds []string
}

type ExecutionSpec struct {
	Mode          string
	RunnerClass   string
	KubernetesAPI bool
}

type InputSpec struct {
	Parameters []ParameterSpec
}

type ParameterSpec struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Required   bool     `json:"required"`
	Values     []string `json:"values,omitempty"`
	Min        *int64   `json:"min,omitempty"`
	Max        *int64   `json:"max,omitempty"`
	MinItems   *int     `json:"min_items,omitempty"`
	MaxItems   *int     `json:"max_items,omitempty"`
	ExactItems []string `json:"exact_items,omitempty"`
	MaxLength  *int     `json:"max_length,omitempty"`
}

type VerbRow struct {
	APIGroup    string
	Resource    string
	Subresource string
	Scope       string
	Verbs       []string
}

type IdempotencySpec struct {
	KeyFormat        string
	AmbiguousAttempt string
}

type ObservationSpec struct {
	ObjectAdoption   string
	OwnedObjectKinds []OwnedObjectKind
}

type OwnedObjectKind struct {
	APIGroup string
	Version  string
	Kind     string
	Resource string
	Scope    string
}

type OutputLimit struct {
	MaxBytes        int
	MaxAssertions   int
	MaxEvidenceRefs int
}

type CleanupSpec struct {
	Strategy          string
	Implementation    string
	Verifier          string
	RecoveryOperation string
}

type MutationMapping struct {
	Families      []string
	EffectActions []string
}

type NetworkSpec struct {
	Egress string
}

type OutputSpec struct {
	Facts      []FactSpec
	Assertions []AssertionSpec
}

type FactSpec struct {
	Key        string
	Type       string
	Provenance string
	Values     []string
	MaxItems   *int
}

type AssertionSpec struct {
	ID         string
	FactKey    string
	Comparator string
	Want       jsontext.Value
}

type rawDocument struct {
	Version             string     `json:"version"`
	Revision            *int       `json:"revision"`
	RiskOrder           []string   `json:"risk_order"`
	AssertionResults    []string   `json:"assertion_results"`
	MutationFamilies    []string   `json:"mutation_families"`
	EffectActions       []string   `json:"effect_actions"`
	DeniedEffectActions []string   `json:"denied_effect_actions"`
	Entries             []rawEntry `json:"entries"`
}

type rawEntry struct {
	OperationType   string              `json:"operation_type"`
	OperationClass  string              `json:"operation_class"`
	RecipeVisible   *bool               `json:"recipe_visible"`
	Description     string              `json:"description"`
	Target          *rawTarget          `json:"target"`
	Execution       *rawExecution       `json:"execution"`
	Input           *rawInput           `json:"input"`
	Verbs           []rawVerbRow        `json:"verbs"`
	Risk            string              `json:"risk"`
	SideEffects     []string            `json:"side_effects"`
	Idempotency     *rawIdempotency     `json:"idempotency"`
	Observation     *rawObservation     `json:"observation"`
	TimeoutSeconds  *int                `json:"timeout_seconds"`
	OutputLimit     *rawOutputLimit     `json:"output_limit"`
	Cleanup         *rawCleanup         `json:"cleanup"`
	MutationCost    *int                `json:"mutation_cost"`
	CleanupCost     *int                `json:"cleanup_cost"`
	MutationMapping *rawMutationMapping `json:"mutation_mapping"`
	Network         *rawNetwork         `json:"network"`
	Output          *rawOutput          `json:"output"`
}

type rawTarget struct {
	Kind          string   `json:"kind"`
	WorkloadKinds []string `json:"workload_kinds"`
}

type rawExecution struct {
	Mode          string `json:"mode"`
	RunnerClass   string `json:"runner_class"`
	KubernetesAPI *bool  `json:"kubernetes_api"`
}

type rawInput struct {
	Parameters []rawParameterSpec `json:"parameters"`
}

type rawParameterSpec struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Required   *bool    `json:"required"`
	Values     []string `json:"values"`
	Min        *int64   `json:"min"`
	Max        *int64   `json:"max"`
	MinItems   *int     `json:"min_items"`
	MaxItems   *int     `json:"max_items"`
	ExactItems []string `json:"exact_items"`
	MaxLength  *int     `json:"max_length"`
}

type rawVerbRow struct {
	APIGroup    string   `json:"api_group"`
	Resource    string   `json:"resource"`
	Subresource string   `json:"subresource"`
	Scope       string   `json:"scope"`
	Verbs       []string `json:"verbs"`
}

type rawIdempotency struct {
	KeyFormat        string `json:"key_format"`
	AmbiguousAttempt string `json:"ambiguous_attempt"`
}

type rawObservation struct {
	ObjectAdoption   string               `json:"object_adoption"`
	OwnedObjectKinds []rawOwnedObjectKind `json:"owned_object_kinds"`
}

type rawOwnedObjectKind struct {
	APIGroup string `json:"api_group"`
	Version  string `json:"version"`
	Kind     string `json:"kind"`
	Resource string `json:"resource"`
	Scope    string `json:"scope"`
}

type rawOutputLimit struct {
	MaxBytes        *int `json:"max_bytes"`
	MaxAssertions   *int `json:"max_assertions"`
	MaxEvidenceRefs *int `json:"max_evidence_refs"`
}

type rawCleanup struct {
	Strategy          string `json:"strategy"`
	Implementation    string `json:"implementation"`
	Verifier          string `json:"verifier"`
	RecoveryOperation string `json:"recovery_operation"`
}

type rawMutationMapping struct {
	Families      []string `json:"families"`
	EffectActions []string `json:"effect_actions"`
}

type rawNetwork struct {
	Egress string `json:"egress"`
}

type rawOutput struct {
	Facts      []rawFactSpec      `json:"facts"`
	Assertions []rawAssertionSpec `json:"assertions"`
}

type rawFactSpec struct {
	Key        string   `json:"key"`
	Type       string   `json:"type"`
	Provenance string   `json:"provenance"`
	Values     []string `json:"values"`
	MaxItems   *int     `json:"max_items"`
}

type rawAssertionSpec struct {
	ID         string         `json:"id"`
	FactKey    string         `json:"fact_key"`
	Comparator string         `json:"comparator"`
	Want       jsontext.Value `json:"want"`
}

// EmbeddedDocumentBytes returns a copy of the authoritative embedded registry bytes.
func EmbeddedDocumentBytes() []byte {
	return append([]byte(nil), embeddedRegistry...)
}

// EmbeddedDocumentSHA256 returns the lowercase hexadecimal byte hash of the embedded document.
func EmbeddedDocumentSHA256() string {
	sum := sha256.Sum256(embeddedRegistry)
	return hex.EncodeToString(sum[:])
}

// LoadEmbedded parses the authoritative embedded registry document.
func LoadEmbedded() (*Document, error) {
	document, err := ParseDocument(embeddedRegistry)
	if err != nil {
		return nil, fmt.Errorf("load embedded operation registry: %w", err)
	}
	if err := ValidateRegistry(document); err != nil {
		return nil, fmt.Errorf("embedded operation registry violates its invariants: %w", err)
	}
	return document, nil
}

// ParseDocument strictly parses one registry document and validates required document shape.
func ParseDocument(data []byte) (*Document, error) {
	if err := rejectNullJSON(data); err != nil {
		return nil, err
	}
	var raw rawDocument
	if err := json.Unmarshal(data, &raw, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("decode operation registry: %w", errors.Join(ErrInvalid, err))
	}
	if raw.Version == "" || raw.Revision == nil || raw.RiskOrder == nil || raw.AssertionResults == nil ||
		raw.MutationFamilies == nil || raw.EffectActions == nil || raw.DeniedEffectActions == nil || raw.Entries == nil {
		return nil, fmt.Errorf("operation registry missing required top-level member: %w", ErrInvalid)
	}
	if raw.Version != RegistryVersion {
		return nil, fmt.Errorf("unsupported operation registry version %q: %w", raw.Version, ErrSkew)
	}
	if *raw.Revision != RegistryRevision {
		return nil, fmt.Errorf("unsupported operation registry revision %d: %w", *raw.Revision, ErrSkew)
	}
	document := &Document{
		Version:             raw.Version,
		Revision:            *raw.Revision,
		RiskOrder:           append([]string(nil), raw.RiskOrder...),
		AssertionResults:    append([]string(nil), raw.AssertionResults...),
		MutationFamilies:    append([]string(nil), raw.MutationFamilies...),
		EffectActions:       append([]string(nil), raw.EffectActions...),
		DeniedEffectActions: append([]string(nil), raw.DeniedEffectActions...),
	}
	seen := make(map[string]struct{}, len(raw.Entries))
	for index := range raw.Entries {
		entry, err := convertEntry(raw.Entries[index])
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", index, err)
		}
		if !lowerSnake.MatchString(entry.OperationType) {
			return nil, fmt.Errorf("entry %d operation type %q is not lower snake case: %w", index, entry.OperationType, ErrInvalid)
		}
		if _, exists := seen[entry.OperationType]; exists {
			return nil, fmt.Errorf("duplicate operation type %q: %w", entry.OperationType, ErrInvalid)
		}
		seen[entry.OperationType] = struct{}{}
		document.Entries = append(document.Entries, entry)
	}
	return document, nil
}

func rejectNullJSON(data []byte) error {
	decoder := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	for {
		token, err := decoder.ReadToken()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("scan operation registry JSON: %w", errors.Join(ErrInvalid, err))
		}
		if token.Kind() == jsontext.KindNull {
			return fmt.Errorf("operation registry rejects JSON null: %w", ErrInvalid)
		}
	}
}

func convertEntry(raw rawEntry) (Entry, error) {
	if raw.RecipeVisible == nil || raw.Target == nil || raw.Execution == nil || raw.Input == nil ||
		raw.Verbs == nil || raw.SideEffects == nil || raw.Idempotency == nil || raw.Observation == nil ||
		raw.TimeoutSeconds == nil || raw.OutputLimit == nil || raw.Cleanup == nil || raw.MutationCost == nil ||
		raw.CleanupCost == nil || raw.MutationMapping == nil || raw.Network == nil || raw.Output == nil {
		return Entry{}, fmt.Errorf("entry missing required member: %w", ErrInvalid)
	}
	if raw.Target.WorkloadKinds == nil || raw.Input.Parameters == nil || raw.Observation.OwnedObjectKinds == nil ||
		raw.MutationMapping.Families == nil || raw.MutationMapping.EffectActions == nil ||
		raw.Output.Facts == nil || raw.Output.Assertions == nil {
		return Entry{}, fmt.Errorf("entry missing required array member: %w", ErrInvalid)
	}
	if raw.Execution.KubernetesAPI == nil || raw.OutputLimit.MaxBytes == nil ||
		raw.OutputLimit.MaxAssertions == nil || raw.OutputLimit.MaxEvidenceRefs == nil {
		return Entry{}, fmt.Errorf("entry missing required scalar member: %w", ErrInvalid)
	}
	entry := Entry{
		OperationType:  raw.OperationType,
		OperationClass: raw.OperationClass,
		RecipeVisible:  *raw.RecipeVisible,
		Description:    raw.Description,
		Target: TargetSpec{
			Kind:          raw.Target.Kind,
			WorkloadKinds: append([]string(nil), raw.Target.WorkloadKinds...),
		},
		Execution: ExecutionSpec{
			Mode:          raw.Execution.Mode,
			RunnerClass:   raw.Execution.RunnerClass,
			KubernetesAPI: *raw.Execution.KubernetesAPI,
		},
		Risk:        raw.Risk,
		SideEffects: append([]string(nil), raw.SideEffects...),
		Idempotency: IdempotencySpec{
			KeyFormat:        raw.Idempotency.KeyFormat,
			AmbiguousAttempt: raw.Idempotency.AmbiguousAttempt,
		},
		Observation:    ObservationSpec{ObjectAdoption: raw.Observation.ObjectAdoption},
		TimeoutSeconds: *raw.TimeoutSeconds,
		OutputLimit: OutputLimit{
			MaxBytes:        *raw.OutputLimit.MaxBytes,
			MaxAssertions:   *raw.OutputLimit.MaxAssertions,
			MaxEvidenceRefs: *raw.OutputLimit.MaxEvidenceRefs,
		},
		Cleanup: CleanupSpec{
			Strategy:          raw.Cleanup.Strategy,
			Implementation:    raw.Cleanup.Implementation,
			Verifier:          raw.Cleanup.Verifier,
			RecoveryOperation: raw.Cleanup.RecoveryOperation,
		},
		MutationCost: *raw.MutationCost,
		CleanupCost:  *raw.CleanupCost,
		MutationMapping: MutationMapping{
			Families:      append([]string(nil), raw.MutationMapping.Families...),
			EffectActions: append([]string(nil), raw.MutationMapping.EffectActions...),
		},
		Network: NetworkSpec{Egress: raw.Network.Egress},
	}
	for index := range raw.Input.Parameters {
		parameter, err := convertParameter(raw.Input.Parameters[index])
		if err != nil {
			return Entry{}, fmt.Errorf("parameter %d: %w", index, err)
		}
		entry.Input.Parameters = append(entry.Input.Parameters, parameter)
	}
	for index, verb := range raw.Verbs {
		if verb.Verbs == nil {
			return Entry{}, fmt.Errorf("verb row %d missing verbs: %w", index, ErrInvalid)
		}
		entry.Verbs = append(entry.Verbs, VerbRow{
			APIGroup:    verb.APIGroup,
			Resource:    verb.Resource,
			Subresource: verb.Subresource,
			Scope:       verb.Scope,
			Verbs:       append([]string(nil), verb.Verbs...),
		})
	}
	for index, kind := range raw.Observation.OwnedObjectKinds {
		if kind.APIGroup == "" || kind.Version == "" || kind.Kind == "" || kind.Resource == "" || kind.Scope == "" {
			return Entry{}, fmt.Errorf("owned object kind %d missing required member: %w", index, ErrInvalid)
		}
		entry.Observation.OwnedObjectKinds = append(entry.Observation.OwnedObjectKinds, OwnedObjectKind(kind))
	}
	for index := range raw.Output.Facts {
		fact, err := convertFact(raw.Output.Facts[index])
		if err != nil {
			return Entry{}, fmt.Errorf("fact %d: %w", index, err)
		}
		entry.Output.Facts = append(entry.Output.Facts, fact)
	}
	for index := range raw.Output.Assertions {
		assertion, err := convertAssertion(raw.Output.Assertions[index])
		if err != nil {
			return Entry{}, fmt.Errorf("assertion %d: %w", index, err)
		}
		entry.Output.Assertions = append(entry.Output.Assertions, assertion)
	}
	return entry, nil
}

func convertParameter(raw rawParameterSpec) (ParameterSpec, error) {
	if raw.Required == nil {
		return ParameterSpec{}, fmt.Errorf("missing required boolean: %w", ErrInvalid)
	}
	return ParameterSpec{
		Name:       raw.Name,
		Type:       raw.Type,
		Required:   *raw.Required,
		Values:     cloneOptional(raw.Values),
		Min:        cloneInt64Pointer(raw.Min),
		Max:        cloneInt64Pointer(raw.Max),
		MinItems:   cloneIntPointer(raw.MinItems),
		MaxItems:   cloneIntPointer(raw.MaxItems),
		ExactItems: cloneOptional(raw.ExactItems),
		MaxLength:  cloneIntPointer(raw.MaxLength),
	}, nil
}

func convertFact(raw rawFactSpec) (FactSpec, error) {
	if raw.Key == "" || raw.Type == "" || raw.Provenance == "" {
		return FactSpec{}, fmt.Errorf("missing required member: %w", ErrInvalid)
	}
	return FactSpec{
		Key:        raw.Key,
		Type:       raw.Type,
		Provenance: raw.Provenance,
		Values:     cloneOptional(raw.Values),
		MaxItems:   cloneIntPointer(raw.MaxItems),
	}, nil
}

func convertAssertion(raw rawAssertionSpec) (AssertionSpec, error) {
	if raw.ID == "" || raw.FactKey == "" || raw.Comparator == "" || len(raw.Want) == 0 {
		return AssertionSpec{}, fmt.Errorf("missing required member: %w", ErrInvalid)
	}
	return AssertionSpec{
		ID:         raw.ID,
		FactKey:    raw.FactKey,
		Comparator: raw.Comparator,
		Want:       append(jsontext.Value(nil), raw.Want...),
	}, nil
}

func cloneOptional(values []string) []string {
	if values == nil {
		return nil
	}
	return append([]string(nil), values...)
}

func cloneIntPointer(value *int) *int {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneInt64Pointer(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
