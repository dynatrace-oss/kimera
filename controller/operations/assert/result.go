// Package assert evaluates typed facts against closed registry comparators.
package assert

// Result is the complete assertion-result vocabulary.
type Result string

const (
	ResultPass         Result = "PASS"
	ResultFail         Result = "FAIL"
	ResultInconclusive Result = "INCONCLUSIVE"
	ResultUnavailable  Result = "UNAVAILABLE"
	ResultError        Result = "ERROR"
)

// FactState is the complete evidence-state vocabulary.
type FactState string

const (
	FactObserved    FactState = "observed"
	FactIndecisive  FactState = "indecisive"
	FactUnavailable FactState = "unavailable"
	FactError       FactState = "error"
)

// Reason is the static assertion-reason vocabulary.
type Reason string

const (
	ReasonComparisonTrue  Reason = "comparison_true"
	ReasonComparisonFalse Reason = "comparison_false"
	ReasonFactIndecisive  Reason = "fact_indecisive"
	ReasonFactUnavailable Reason = "fact_unavailable"
	ReasonFactError       Reason = "fact_error"
)

// Evaluation is an engine-constructed assertion evaluation. Its fields are private so code
// outside this package cannot construct arbitrary assertion results.
type Evaluation struct {
	id      string
	result  Result
	factKey string
	reason  Reason
}

func (e Evaluation) ID() string      { return e.id }
func (e Evaluation) Result() Result  { return e.result }
func (e Evaluation) FactKey() string { return e.factKey }
func (e Evaluation) Reason() Reason  { return e.reason }

func newEvaluation(id, factKey string, result Result, reason Reason) Evaluation {
	return Evaluation{id: id, result: result, factKey: factKey, reason: reason}
}
