package operations

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

var (
	evidenceReference = regexp.MustCompile(`^(k8s|probe|provider|fact):[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,246}$`)
	hexDigest64       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	outputSemver      = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

// FactInput is handler-produced typed evidence. It deliberately carries no assertion result.
type FactInput struct {
	Key          string
	State        operationassert.FactState
	Value        any
	Source       string
	EvidenceRefs []string
}

// OutputFact is one serialized fact in a validated output document.
type OutputFact struct {
	Key          string         `json:"key"`
	State        string         `json:"state"`
	Type         string         `json:"type"`
	Value        jsontext.Value `json:"value,omitempty"`
	Source       string         `json:"source"`
	EvidenceRefs []string       `json:"evidence_refs"`
}

// OutputAssertion is one serialized evaluated assertion.
type OutputAssertion struct {
	ID      string `json:"id"`
	Result  string `json:"result"`
	FactKey string `json:"fact_key"`
	Reason  string `json:"reason"`
}

// OutputDocument is the canonical operation-output/v1 document shape.
type OutputDocument struct {
	Version          string            `json:"version"`
	RegistryVersion  string            `json:"registry_version"`
	RegistryRevision int               `json:"registry_revision"`
	OperationType    string            `json:"operation_type"`
	InvocationDigest string            `json:"invocation_digest"`
	Facts            []OutputFact      `json:"facts"`
	Assertions       []OutputAssertion `json:"assertions"`
}

// BuiltOutput is one validated output plus its canonical bytes and digest.
type BuiltOutput struct {
	Document  OutputDocument
	Canonical []byte
	Digest    string
}

type outputWire struct {
	Version          string               `json:"version"`
	RegistryVersion  string               `json:"registry_version"`
	RegistryRevision *int                 `json:"registry_revision"`
	OperationType    string               `json:"operation_type"`
	InvocationDigest string               `json:"invocation_digest"`
	Facts            []rawOutputFact      `json:"facts"`
	Assertions       []rawOutputAssertion `json:"assertions"`
}

type rawOutputFact struct {
	Key          string         `json:"key"`
	State        string         `json:"state"`
	Type         string         `json:"type"`
	Value        jsontext.Value `json:"value"`
	Source       string         `json:"source"`
	EvidenceRefs []string       `json:"evidence_refs"`
}

type rawOutputAssertion struct {
	ID      string `json:"id"`
	Result  string `json:"result"`
	FactKey string `json:"fact_key"`
	Reason  string `json:"reason"`
}

type validatedFact struct {
	input FactInput
	spec  FactSpec
	raw   jsontext.Value
}

// BuildOutput validates handler facts, recomputes assertions and constructs canonical output.
func BuildOutput(entry Entry, invocationDigest string, inputs []FactInput) (*BuiltOutput, error) {
	if !hexDigest64.MatchString(invocationDigest) {
		return nil, fmt.Errorf("invocation digest is malformed: %w", ErrInvalid)
	}
	validated, err := validateFactInputs(entry, inputs)
	if err != nil {
		return nil, err
	}
	factWire := make([]OutputFact, 0, len(validated))
	engineFacts := map[string]operationassert.Fact{}
	for _, fact := range validated {
		out := OutputFact{
			Key:          fact.spec.Key,
			State:        string(fact.input.State),
			Type:         fact.spec.Type,
			Source:       fact.input.Source,
			EvidenceRefs: append([]string(nil), fact.input.EvidenceRefs...),
		}
		if out.EvidenceRefs == nil {
			out.EvidenceRefs = []string{}
		}
		if fact.input.State == operationassert.FactObserved {
			out.Value = append(jsontext.Value(nil), fact.raw...)
		}
		factWire = append(factWire, out)
		engineFacts[fact.spec.Key] = operationassert.Fact{State: fact.input.State, Type: fact.spec.Type, Value: fact.input.Value}
	}
	assertionSpecs := make([]operationassert.Spec, 0, len(entry.Output.Assertions))
	for _, spec := range entry.Output.Assertions {
		assertionSpecs = append(assertionSpecs, operationassert.Spec{ID: spec.ID, FactKey: spec.FactKey, Comparator: spec.Comparator, Want: spec.Want})
	}
	evaluations := operationassert.EvaluateAll(assertionSpecs, engineFacts)
	assertionWire := make([]OutputAssertion, 0, len(evaluations))
	for _, evaluation := range evaluations {
		assertionWire = append(assertionWire, OutputAssertion{
			ID:      evaluation.ID(),
			Result:  string(evaluation.Result()),
			FactKey: evaluation.FactKey(),
			Reason:  string(evaluation.Reason()),
		})
	}
	if len(assertionWire) > entry.OutputLimit.MaxAssertions {
		return nil, fmt.Errorf("assertion count exceeds output limit: %w", ErrLimit)
	}
	document := OutputDocument{
		Version:          "operation-output/v1",
		RegistryVersion:  RegistryVersion,
		RegistryRevision: RegistryRevision,
		OperationType:    entry.OperationType,
		InvocationDigest: invocationDigest,
		Facts:            factWire,
		Assertions:       assertionWire,
	}
	canonical, err := canonicalJSON(document)
	if err != nil {
		return nil, fmt.Errorf("construct canonical operation output: %w", err)
	}
	if len(canonical) > entry.OutputLimit.MaxBytes {
		return nil, fmt.Errorf("canonical operation output exceeds max_bytes: %w", ErrLimit)
	}
	sum := sha256.Sum256(canonical)
	return &BuiltOutput{Document: document, Canonical: canonical, Digest: hex.EncodeToString(sum[:])}, nil
}

// ValidateOutputDocument strictly validates a supplied document and recomputes every assertion.
func ValidateOutputDocument(entry Entry, invocationDigest string, data []byte) (*BuiltOutput, error) {
	if err := rejectNullJSON(data); err != nil {
		return nil, err
	}
	var raw outputWire
	if err := json.Unmarshal(data, &raw, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("decode operation output: %w", errors.Join(ErrInvalid, err))
	}
	if raw.Version == "" || raw.RegistryVersion == "" || raw.RegistryRevision == nil || raw.OperationType == "" ||
		raw.InvocationDigest == "" || raw.Facts == nil || raw.Assertions == nil {
		return nil, fmt.Errorf("operation output missing required member: %w", ErrInvalid)
	}
	if raw.Version != "operation-output/v1" || raw.RegistryVersion != RegistryVersion {
		return nil, fmt.Errorf("operation output version mismatch: %w", ErrSkew)
	}
	if *raw.RegistryRevision <= 0 {
		return nil, fmt.Errorf("operation output registry revision is not positive: %w", ErrInvalid)
	}
	if *raw.RegistryRevision > RegistryRevision {
		return nil, fmt.Errorf("operation output registry revision is newer than embedded registry: %w", ErrSkew)
	}
	if raw.OperationType != entry.OperationType {
		return nil, fmt.Errorf("operation output type mismatch: %w", ErrInvalid)
	}
	if !hexDigest64.MatchString(raw.InvocationDigest) || raw.InvocationDigest != invocationDigest {
		return nil, fmt.Errorf("operation output invocation digest mismatch: %w", ErrInvalid)
	}
	inputs := make([]FactInput, 0, len(raw.Facts))
	for index, fact := range raw.Facts {
		if fact.EvidenceRefs == nil {
			return nil, fmt.Errorf("fact %d missing evidence_refs: %w", index, ErrInvalid)
		}
		state := operationassert.FactState(fact.State)
		var value any
		if len(fact.Value) != 0 {
			spec, found := factSpec(entry, fact.Key)
			if !found {
				return nil, fmt.Errorf("fact %q is undeclared: %w", fact.Key, ErrInvalid)
			}
			decoded, err := decodeOutputFactValue(spec, fact.Value)
			if err != nil {
				return nil, err
			}
			value = decoded
		}
		inputs = append(inputs, FactInput{Key: fact.Key, State: state, Value: value, Source: fact.Source, EvidenceRefs: fact.EvidenceRefs})
	}
	rebuilt, err := BuildOutput(entry, invocationDigest, inputs)
	if err != nil {
		return nil, err
	}
	if len(raw.Facts) != len(rebuilt.Document.Facts) || len(raw.Assertions) != len(rebuilt.Document.Assertions) {
		return nil, fmt.Errorf("operation output fact or assertion set mismatch: %w", ErrInvalid)
	}
	for index := range raw.Facts {
		expected := rebuilt.Document.Facts[index]
		if raw.Facts[index].Key != expected.Key || raw.Facts[index].State != expected.State || raw.Facts[index].Type != expected.Type ||
			raw.Facts[index].Source != expected.Source || !slices.Equal(raw.Facts[index].EvidenceRefs, expected.EvidenceRefs) {
			return nil, fmt.Errorf("operation output fact serialization mismatch: %w", ErrInvalid)
		}
		if len(raw.Facts[index].Value) == 0 {
			if len(expected.Value) != 0 {
				return nil, fmt.Errorf("operation output fact value mismatch: %w", ErrInvalid)
			}
		} else {
			canonicalValue := jsontext.Value(append([]byte(nil), raw.Facts[index].Value...))
			if err := canonicalValue.Canonicalize(); err != nil {
				return nil, fmt.Errorf("canonicalize output fact value: %w", errors.Join(ErrInvalid, err))
			}
			if string(canonicalValue) != string(expected.Value) {
				return nil, fmt.Errorf("operation output fact value mismatch: %w", ErrInvalid)
			}
		}
	}
	for index := range raw.Assertions {
		expected := rebuilt.Document.Assertions[index]
		if raw.Assertions[index] != rawOutputAssertion(expected) {
			return nil, fmt.Errorf("operation output assertion recomputation mismatch: %w", ErrInvalid)
		}
	}
	canonical := jsontext.Value(append([]byte(nil), data...))
	if err := canonical.Canonicalize(); err != nil {
		return nil, fmt.Errorf("canonicalize operation output: %w", errors.Join(ErrInvalid, err))
	}
	if len(canonical) > entry.OutputLimit.MaxBytes {
		return nil, fmt.Errorf("canonical operation output exceeds max_bytes: %w", ErrLimit)
	}
	sum := sha256.Sum256(canonical)
	rebuilt.Canonical = append([]byte(nil), canonical...)
	rebuilt.Digest = hex.EncodeToString(sum[:])
	return rebuilt, nil
}

func factSpec(entry Entry, key string) (FactSpec, bool) {
	for _, spec := range entry.Output.Facts {
		if spec.Key == key {
			return spec, true
		}
	}
	return FactSpec{}, false
}

func validateFactInputs(entry Entry, inputs []FactInput) ([]validatedFact, error) {
	if len(inputs) != len(entry.Output.Facts) {
		return nil, fmt.Errorf("output fact set cardinality mismatch: %w", ErrInvalid)
	}
	specs := map[string]FactSpec{}
	for _, spec := range entry.Output.Facts {
		if _, exists := specs[spec.Key]; exists {
			return nil, fmt.Errorf("registry duplicate fact key %q: %w", spec.Key, ErrInvalid)
		}
		specs[spec.Key] = spec
	}
	seen := map[string]bool{}
	validated := make([]validatedFact, 0, len(inputs))
	totalRefs := 0
	for _, input := range inputs {
		spec, exists := specs[input.Key]
		if !exists {
			return nil, fmt.Errorf("undeclared output fact %q: %w", input.Key, ErrInvalid)
		}
		if seen[input.Key] {
			return nil, fmt.Errorf("duplicate output fact %q: %w", input.Key, ErrInvalid)
		}
		seen[input.Key] = true
		fact, err := validateFactInput(spec, input)
		if err != nil {
			return nil, err
		}
		totalRefs += len(input.EvidenceRefs)
		validated = append(validated, fact)
	}
	for key := range specs {
		if !seen[key] {
			return nil, fmt.Errorf("missing declared output fact %q: %w", key, ErrInvalid)
		}
	}
	if totalRefs > entry.OutputLimit.MaxEvidenceRefs {
		return nil, fmt.Errorf("evidence-reference count exceeds output limit: %w", ErrLimit)
	}
	slices.SortFunc(validated, func(left, right validatedFact) int {
		switch {
		case left.spec.Key < right.spec.Key:
			return -1
		case left.spec.Key > right.spec.Key:
			return 1
		default:
			return 0
		}
	})
	return validated, nil
}

func validateFactInput(spec FactSpec, input FactInput) (validatedFact, error) {
	switch input.State {
	case operationassert.FactObserved, operationassert.FactIndecisive, operationassert.FactUnavailable, operationassert.FactError:
	default:
		return validatedFact{}, fmt.Errorf("fact %q state is unknown: %w", input.Key, ErrInvalid)
	}
	if input.Source == "" || input.Source != spec.Provenance {
		return validatedFact{}, fmt.Errorf("fact %q provenance mismatch: %w", input.Key, ErrInvalid)
	}
	if len(input.EvidenceRefs) > 8 {
		return validatedFact{}, fmt.Errorf("fact %q carries too many evidence references: %w", input.Key, ErrLimit)
	}
	if input.State == operationassert.FactObserved && len(input.EvidenceRefs) == 0 {
		return validatedFact{}, fmt.Errorf("observed fact %q lacks evidence references: %w", input.Key, ErrInvalid)
	}
	if err := validateEvidenceRefs(input.EvidenceRefs); err != nil {
		return validatedFact{}, fmt.Errorf("fact %q evidence reference: %w", input.Key, err)
	}
	if input.State != operationassert.FactObserved && input.Value != nil {
		return validatedFact{}, fmt.Errorf("non-observed fact %q carries a value: %w", input.Key, ErrInvalid)
	}
	if input.State != operationassert.FactObserved {
		return validatedFact{input: input, spec: spec}, nil
	}
	if input.Value == nil {
		return validatedFact{}, fmt.Errorf("observed fact %q lacks a value: %w", input.Key, ErrInvalid)
	}
	if err := validateOutputValue(spec, input.Value); err != nil {
		return validatedFact{}, err
	}
	encoded, err := json.Marshal(input.Value)
	if err != nil {
		return validatedFact{}, fmt.Errorf("encode fact %q value: %w", input.Key, errors.Join(ErrInvalid, err))
	}
	canonical := jsontext.Value(append([]byte(nil), encoded...))
	if err := canonical.Canonicalize(); err != nil {
		return validatedFact{}, fmt.Errorf("canonicalize fact %q value: %w", input.Key, errors.Join(ErrInvalid, err))
	}
	return validatedFact{input: input, spec: spec, raw: append(jsontext.Value(nil), canonical...)}, nil
}

func validateEvidenceRefs(refs []string) error {
	if !slices.IsSorted(refs) {
		return fmt.Errorf("references are not sorted ascending ASCII: %w", ErrInvalid)
	}
	for index, ref := range refs {
		if index > 0 && refs[index-1] == ref {
			return fmt.Errorf("duplicate evidence reference: %w", ErrInvalid)
		}
		if len(ref) > 256 || !evidenceReference.MatchString(ref) {
			return fmt.Errorf("evidence reference is outside its grammar: %w", ErrInvalid)
		}
	}
	return nil
}

func validateOutputValue(spec FactSpec, value any) error {
	switch spec.Type {
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("fact %q value is not boolean: %w", spec.Key, ErrInvalid)
		}
	case "integer":
		typed, ok := value.(int64)
		if !ok || typed < MinSafeInteger || typed > MaxSafeInteger {
			return fmt.Errorf("fact %q value is not a safe integer: %w", spec.Key, ErrInvalid)
		}
	case "token":
		typed, ok := value.(string)
		if !ok || !slices.Contains(spec.Values, typed) {
			return fmt.Errorf("fact %q token value is outside declared values: %w", spec.Key, ErrInvalid)
		}
	case "token_set", "permission_check_set":
		typed, ok := value.([]string)
		if !ok {
			return fmt.Errorf("fact %q value is not a canonical set: %w", spec.Key, ErrInvalid)
		}
		maxItems := 64
		if spec.MaxItems != nil {
			maxItems = *spec.MaxItems
		}
		if len(typed) > maxItems || !slices.IsSorted(typed) {
			return fmt.Errorf("fact %q set violates cardinality or canonical ordering: %w", spec.Key, ErrInvalid)
		}
		for index, item := range typed {
			if index > 0 && typed[index-1] == item {
				return fmt.Errorf("fact %q set contains duplicates: %w", spec.Key, ErrInvalid)
			}
			if spec.Type == "token_set" && !slices.Contains(spec.Values, item) {
				return fmt.Errorf("fact %q token set item is outside declared values: %w", spec.Key, ErrInvalid)
			}
			if spec.Type == "permission_check_set" && (len(item) > 406 || !permissionItem.MatchString(item)) {
				return fmt.Errorf("fact %q permission item is malformed: %w", spec.Key, ErrInvalid)
			}
		}
	case "semver":
		typed, ok := value.(string)
		if !ok || !validOutputSemver(typed) {
			return fmt.Errorf("fact %q value is not strict semver: %w", spec.Key, ErrInvalid)
		}
	default:
		return fmt.Errorf("fact %q declares unsupported output type %q: %w", spec.Key, spec.Type, ErrInvalid)
	}
	return nil
}

func decodeOutputFactValue(spec FactSpec, raw jsontext.Value) (any, error) {
	var value any
	switch spec.Type {
	case "boolean":
		var typed bool
		if err := json.Unmarshal(raw, &typed); err == nil {
			value = typed
		} else {
			return nil, fmt.Errorf("decode boolean fact %q: %w", spec.Key, errors.Join(ErrInvalid, err))
		}
	case "integer":
		var typed int64
		if err := json.Unmarshal(raw, &typed); err == nil {
			value = typed
		} else {
			return nil, fmt.Errorf("decode integer fact %q: %w", spec.Key, errors.Join(ErrInvalid, err))
		}
	case "token", "semver":
		var typed string
		if err := json.Unmarshal(raw, &typed); err == nil {
			value = typed
		} else {
			return nil, fmt.Errorf("decode string fact %q: %w", spec.Key, errors.Join(ErrInvalid, err))
		}
	case "token_set", "permission_check_set":
		var typed []string
		if err := json.Unmarshal(raw, &typed); err == nil && typed != nil {
			value = typed
		} else {
			return nil, fmt.Errorf("decode set fact %q: %w", spec.Key, errors.Join(ErrInvalid, err))
		}
	default:
		return nil, fmt.Errorf("fact %q declares unsupported output type %q: %w", spec.Key, spec.Type, ErrInvalid)
	}
	if err := validateOutputValue(spec, value); err != nil {
		return nil, err
	}
	return value, nil
}

func validOutputSemver(value string) bool {
	if len(value) > 64 || !outputSemver.MatchString(value) {
		return false
	}
	for _, component := range strings.Split(value, ".") {
		parsed, err := strconv.ParseInt(component, 10, 64)
		if err != nil || parsed > MaxSafeInteger {
			return false
		}
	}
	return true
}

// OutputResultHandle is the immutable receipt handle for one validated output digest.
func OutputResultHandle(digest string) string {
	return "opout-sha256:" + digest
}
