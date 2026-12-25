package assert_test

import (
	"encoding/json/jsontext"
	"testing"

	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

func want(raw string) jsontext.Value { return jsontext.Value(raw) }

func evaluate(t *testing.T, spec operationassert.Spec, fact operationassert.Fact) operationassert.Evaluation {
	t.Helper()
	return operationassert.Evaluate(spec, map[string]operationassert.Fact{spec.FactKey: fact})
}

func TestExhaustiveEvaluationTable(t *testing.T) {
	spec := operationassert.Spec{ID: "a", FactKey: "fact", Comparator: "equals", Want: want("true")}
	cases := []struct {
		name       string
		fact       operationassert.Fact
		wantResult operationassert.Result
		wantReason operationassert.Reason
	}{
		{"pass", operationassert.Fact{State: operationassert.FactObserved, Type: "boolean", Value: true}, operationassert.ResultPass, operationassert.ReasonComparisonTrue},
		{"fail", operationassert.Fact{State: operationassert.FactObserved, Type: "boolean", Value: false}, operationassert.ResultFail, operationassert.ReasonComparisonFalse},
		{"indecisive", operationassert.Fact{State: operationassert.FactIndecisive, Type: "boolean"}, operationassert.ResultInconclusive, operationassert.ReasonFactIndecisive},
		{"unavailable", operationassert.Fact{State: operationassert.FactUnavailable, Type: "boolean"}, operationassert.ResultUnavailable, operationassert.ReasonFactUnavailable},
		{"error", operationassert.Fact{State: operationassert.FactError, Type: "boolean"}, operationassert.ResultError, operationassert.ReasonFactError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluate(t, spec, tc.fact)
			if got.Result() != tc.wantResult || got.Reason() != tc.wantReason {
				t.Fatalf("evaluation = %s/%s, want %s/%s", got.Result(), got.Reason(), tc.wantResult, tc.wantReason)
			}
		})
	}
}

func TestComparatorMatrix(t *testing.T) {
	cases := []struct {
		name       string
		comparator string
		factType   string
		value      any
		want       string
		pass       bool
	}{
		{"integer-equals", "equals", "integer", int64(2), "2", true},
		{"integer-not-equals", "not_equals", "integer", int64(2), "3", true},
		{"at-least-true", "at_least", "integer", int64(3), "2", true},
		{"at-least-false", "at_least", "integer", int64(1), "2", false},
		{"at-most-true", "at_most", "integer", int64(2), "2", true},
		{"at-most-false", "at_most", "integer", int64(3), "2", false},
		{"token-equals", "equals", "token", "admitted", `"admitted"`, true},
		{"semver-equals", "equals", "semver", "1.2.3", `"1.2.3"`, true},
		{"semver-less-true", "semver_less_than", "semver", "1.2.3", `"1.3.0"`, true},
		{"semver-less-false", "semver_less_than", "semver", "1.3.0", `"1.2.3"`, false},
		{"set-equals", "set_equals", "token_set", []string{"a", "b"}, `["a","b"]`, true},
		{"set-equals-empty", "set_equals", "permission_check_set", []string{}, `[]`, true},
		{"contains-all", "contains_all", "token_set", []string{"a", "b", "c"}, `["a","c"]`, true},
		{"contains-all-false", "contains_all", "token_set", []string{"a"}, `["a","c"]`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := operationassert.Spec{ID: "a", FactKey: "fact", Comparator: tc.comparator, Want: want(tc.want)}
			got := evaluate(t, spec, operationassert.Fact{State: operationassert.FactObserved, Type: tc.factType, Value: tc.value})
			wantResult := operationassert.ResultFail
			if tc.pass {
				wantResult = operationassert.ResultPass
			}
			if got.Result() != wantResult {
				t.Fatalf("result = %s, want %s", got.Result(), wantResult)
			}
		})
	}
}

func TestNeverPassOnMalformedEvaluationInput(t *testing.T) {
	cases := []struct {
		name string
		spec operationassert.Spec
		fact operationassert.Fact
	}{
		{"unknown-comparator", operationassert.Spec{ID: "a", FactKey: "fact", Comparator: "regex", Want: want("true")}, operationassert.Fact{State: operationassert.FactObserved, Type: "boolean", Value: true}},
		{"type-mismatch", operationassert.Spec{ID: "a", FactKey: "fact", Comparator: "equals", Want: want("true")}, operationassert.Fact{State: operationassert.FactObserved, Type: "integer", Value: int64(1)}},
		{"wrong-value-type", operationassert.Spec{ID: "a", FactKey: "fact", Comparator: "equals", Want: want("true")}, operationassert.Fact{State: operationassert.FactObserved, Type: "boolean", Value: "true"}},
		{"malformed-want", operationassert.Spec{ID: "a", FactKey: "fact", Comparator: "equals", Want: want(`"true"`)}, operationassert.Fact{State: operationassert.FactObserved, Type: "boolean", Value: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluate(t, tc.spec, tc.fact)
			if got.Result() == operationassert.ResultPass {
				t.Fatal("malformed evaluation input produced PASS")
			}
		})
	}
	missing := operationassert.Evaluate(operationassert.Spec{ID: "a", FactKey: "missing", Comparator: "equals", Want: want("true")}, nil)
	if missing.Result() == operationassert.ResultPass {
		t.Fatal("missing fact produced PASS")
	}
}

func TestValidateComparator(t *testing.T) {
	if err := operationassert.ValidateComparator("integer", "at_least", want("1")); err != nil {
		t.Fatalf("valid comparator: %v", err)
	}
	for _, tc := range []struct {
		factType   string
		comparator string
		want       string
	}{
		{"integer", "equals", `"1"`},
		{"boolean", "at_least", "1"},
		{"token_set", "contains_all", `[]`},
		{"token", "set_equals", `["a"]`},
		{"semver", "semver_less_than", `"1.2"`},
	} {
		if err := operationassert.ValidateComparator(tc.factType, tc.comparator, want(tc.want)); err == nil {
			t.Fatalf("invalid comparator accepted: %s/%s/%s", tc.factType, tc.comparator, tc.want)
		}
	}
}
