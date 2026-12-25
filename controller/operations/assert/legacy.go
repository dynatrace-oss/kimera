package assert

import "fmt"

type LegacyPolarity string

const (
	LegacyPassPositive LegacyPolarity = "pass_positive"
	LegacyPassNegative LegacyPolarity = "pass_negative"
)

type LegacyVerdict string

const (
	LegacyPass    LegacyVerdict = "PASS"
	LegacyFail    LegacyVerdict = "FAIL"
	LegacyError   LegacyVerdict = "ERROR"
	LegacySkipped LegacyVerdict = "SKIPPED"
)

type LegacySkipCause string

const (
	LegacySkipNone              LegacySkipCause = "none"
	LegacySkipMissingCapability LegacySkipCause = "missing_capability"
	LegacySkipIndecisiveData    LegacySkipCause = "indecisive_data"
	LegacySkipExecutionFailure  LegacySkipCause = "execution_failure"
	LegacySkipOutOfScope        LegacySkipCause = "out_of_scope"
	LegacySkipUnknown           LegacySkipCause = "unknown"
)

// LegacyVerdictFactInput is the discriminated adapter input. Raw legacy strings never enter it.
type LegacyVerdictFactInput struct {
	FactKey      string
	Polarity     LegacyPolarity
	Verdict      LegacyVerdict
	SkipCause    LegacySkipCause
	EvidenceRefs []string
}

// LegacyFact is the fact-state projection of a legacy verdict.
type LegacyFact struct {
	FactKey      string
	State        FactState
	Type         string
	Value        any
	EvidenceRefs []string
}

type LegacyVerdictAdapter struct{}

func NewLegacyVerdictAdapter(factType string) (LegacyVerdictAdapter, error) {
	if factType != "boolean" {
		return LegacyVerdictAdapter{}, fmt.Errorf("legacy verdict target fact type %q is not boolean", factType)
	}
	return LegacyVerdictAdapter{}, nil
}

// Adapt maps a legacy verdict to fact state and typed boolean value, never directly to a result.
func (LegacyVerdictAdapter) Adapt(input LegacyVerdictFactInput) (LegacyFact, bool, error) {
	fact := LegacyFact{FactKey: input.FactKey, Type: "boolean", EvidenceRefs: append([]string(nil), input.EvidenceRefs...)}
	if input.Polarity != LegacyPassPositive && input.Polarity != LegacyPassNegative {
		return LegacyFact{}, false, fmt.Errorf("unknown legacy verdict polarity %q", input.Polarity)
	}
	if input.Verdict != LegacySkipped && input.SkipCause != LegacySkipNone {
		return LegacyFact{}, false, fmt.Errorf("non-skipped verdict carries skip cause %q", input.SkipCause)
	}
	switch input.Verdict {
	case LegacyPass, LegacyFail:
		value := input.Verdict == LegacyPass
		if input.Polarity == LegacyPassNegative {
			value = !value
		}
		fact.State = FactObserved
		fact.Value = value
		return fact, true, nil
	case LegacyError:
		fact.State = FactError
		return fact, true, nil
	case LegacySkipped:
		switch input.SkipCause {
		case LegacySkipMissingCapability, LegacySkipUnknown:
			fact.State = FactUnavailable
			return fact, true, nil
		case LegacySkipIndecisiveData:
			fact.State = FactIndecisive
			return fact, true, nil
		case LegacySkipExecutionFailure:
			fact.State = FactError
			return fact, true, nil
		case LegacySkipOutOfScope:
			return LegacyFact{}, false, nil
		default:
			fact.State = FactUnavailable
			return fact, true, nil
		}
	default:
		return LegacyFact{}, false, fmt.Errorf("unknown legacy verdict %q", input.Verdict)
	}
}

type ProviderAssertion string

const (
	ProviderPresent     ProviderAssertion = "PRESENT"
	ProviderAbsent      ProviderAssertion = "ABSENT"
	ProviderNotObserved ProviderAssertion = "NOT_OBSERVED"
	ProviderUnknown     ProviderAssertion = "UNKNOWN"
)

type ProviderCoverage string

const (
	CoverageComplete    ProviderCoverage = "COMPLETE"
	CoveragePartial     ProviderCoverage = "PARTIAL"
	CoverageUnavailable ProviderCoverage = "UNAVAILABLE"
)

// ObservationTriple is the exact provider question identity.
type ObservationTriple struct {
	Subject string
	Scope   string
	Window  string
}

type ProviderObservationInput struct {
	FactKey           string
	Assertion         ProviderAssertion
	Coverage          ProviderCoverage
	AcquisitionFailed bool
	Requested         ObservationTriple
	Answered          ObservationTriple
	EvidenceRefs      []string
}

// AdaptProviderObservation maps provider observation data to fact state. Triple equality is
// required before a negative-presence observation can become observed evidence.
func AdaptProviderObservation(input ProviderObservationInput) (LegacyFact, error) {
	fact := LegacyFact{FactKey: input.FactKey, Type: "boolean", EvidenceRefs: append([]string(nil), input.EvidenceRefs...)}
	switch {
	case input.AcquisitionFailed:
		fact.State = FactError
		return fact, nil
	case input.Coverage == CoverageUnavailable:
		fact.State = FactUnavailable
		return fact, nil
	case input.Assertion == ProviderUnknown:
		fact.State = FactIndecisive
		return fact, nil
	case input.Coverage == CoveragePartial:
		fact.State = FactIndecisive
		return fact, nil
	case input.Coverage != CoverageComplete:
		fact.State = FactError
		return fact, nil
	}
	if input.Requested != input.Answered {
		fact.State = FactIndecisive
		return fact, nil
	}
	switch input.Assertion {
	case ProviderPresent:
		fact.State = FactObserved
		fact.Value = true
	case ProviderAbsent, ProviderNotObserved:
		fact.State = FactObserved
		fact.Value = false
	default:
		fact.State = FactIndecisive
	}
	return fact, nil
}
