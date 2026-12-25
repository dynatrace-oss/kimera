package assert

import (
	"encoding/json/jsontext"
	"slices"
)

// Spec is the assertion metadata needed by the evaluator. Want is the raw typed JSON value.
type Spec struct {
	ID         string
	FactKey    string
	Comparator string
	Want       jsontext.Value
}

// Fact is the typed evidence input to evaluation. Output construction validates provenance
// and evidence references before this layer runs.
type Fact struct {
	State FactState
	Type  string
	Value any
}

// Evaluate evaluates one assertion. Malformed input fails closed to ERROR; no catch-all PASS exists.
func Evaluate(spec Spec, facts map[string]Fact) Evaluation {
	fact, exists := facts[spec.FactKey]
	if !exists {
		return newEvaluation(spec.ID, spec.FactKey, ResultError, ReasonFactError)
	}
	switch fact.State {
	case FactError:
		return newEvaluation(spec.ID, spec.FactKey, ResultError, ReasonFactError)
	case FactUnavailable:
		return newEvaluation(spec.ID, spec.FactKey, ResultUnavailable, ReasonFactUnavailable)
	case FactIndecisive:
		return newEvaluation(spec.ID, spec.FactKey, ResultInconclusive, ReasonFactIndecisive)
	case FactObserved:
	default:
		return newEvaluation(spec.ID, spec.FactKey, ResultError, ReasonFactError)
	}
	want, err := decodeWant(fact.Type, spec.Comparator, spec.Want)
	if err != nil {
		return newEvaluation(spec.ID, spec.FactKey, ResultError, ReasonFactError)
	}
	comparison, err := compareValues(fact.Type, spec.Comparator, fact.Value, want)
	if err != nil {
		return newEvaluation(spec.ID, spec.FactKey, ResultError, ReasonFactError)
	}
	if comparison {
		return newEvaluation(spec.ID, spec.FactKey, ResultPass, ReasonComparisonTrue)
	}
	return newEvaluation(spec.ID, spec.FactKey, ResultFail, ReasonComparisonFalse)
}

// EvaluateAll evaluates specifications in ascending assertion-ID order.
func EvaluateAll(specs []Spec, facts map[string]Fact) []Evaluation {
	ordered := append([]Spec(nil), specs...)
	slices.SortFunc(ordered, func(left, right Spec) int {
		switch {
		case left.ID < right.ID:
			return -1
		case left.ID > right.ID:
			return 1
		default:
			return 0
		}
	})
	out := make([]Evaluation, 0, len(ordered))
	for _, spec := range ordered {
		out = append(out, Evaluate(spec, facts))
	}
	return out
}

func compareValues(factType, comparator string, value, want any) (bool, error) {
	if !compatibleComparator(factType, comparator) {
		return false, errIncompatible()
	}
	switch comparator {
	case "equals", "not_equals":
		equal, err := scalarEqual(factType, value, want)
		if err != nil {
			return false, err
		}
		if comparator == "not_equals" {
			return !equal, nil
		}
		return equal, nil
	case "at_least", "at_most":
		left, leftOK := value.(int64)
		right, rightOK := want.(int64)
		if !leftOK || !rightOK {
			return false, errIncompatible()
		}
		if comparator == "at_least" {
			return left >= right, nil
		}
		return left <= right, nil
	case "set_equals", "contains_all":
		left, leftOK := value.([]string)
		right, rightOK := want.([]string)
		if !leftOK || !rightOK {
			return false, errIncompatible()
		}
		if comparator == "set_equals" {
			return slices.Equal(left, right), nil
		}
		for _, item := range right {
			if !slices.Contains(left, item) {
				return false, nil
			}
		}
		return true, nil
	case "semver_less_than":
		left, leftOK := value.(string)
		right, rightOK := want.(string)
		if !leftOK || !rightOK {
			return false, errIncompatible()
		}
		comparison, err := compareSemver(left, right)
		return comparison < 0, err
	default:
		return false, errIncompatible()
	}
}

func scalarEqual(factType string, value, want any) (bool, error) {
	switch factType {
	case "boolean":
		left, leftOK := value.(bool)
		right, rightOK := want.(bool)
		if !leftOK || !rightOK {
			return false, errIncompatible()
		}
		return left == right, nil
	case "integer":
		left, leftOK := value.(int64)
		right, rightOK := want.(int64)
		if !leftOK || !rightOK {
			return false, errIncompatible()
		}
		return left == right, nil
	case "token", "semver":
		left, leftOK := value.(string)
		right, rightOK := want.(string)
		if !leftOK || !rightOK {
			return false, errIncompatible()
		}
		return left == right, nil
	default:
		return false, errIncompatible()
	}
}

type incompatibleError struct{}

func (incompatibleError) Error() string { return "incompatible assertion comparison" }
func errIncompatible() error            { return incompatibleError{} }
