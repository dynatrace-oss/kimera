package assert_test

import (
	"testing"

	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

func legacyInput(verdict operationassert.LegacyVerdict, cause operationassert.LegacySkipCause) operationassert.LegacyVerdictFactInput {
	return operationassert.LegacyVerdictFactInput{
		FactKey:      "fact",
		Polarity:     operationassert.LegacyPassPositive,
		Verdict:      verdict,
		SkipCause:    cause,
		EvidenceRefs: []string{"fact:derived/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
	}
}

func TestLegacyVerdictMapping(t *testing.T) {
	adapter, err := operationassert.NewLegacyVerdictAdapter("boolean")
	if err != nil {
		t.Fatal(err)
	}
	pass, emitted, err := adapter.Adapt(legacyInput(operationassert.LegacyPass, operationassert.LegacySkipNone))
	if err != nil || !emitted || pass.State != operationassert.FactObserved || pass.Value != true {
		t.Fatalf("pass mapping = %#v/%v/%v", pass, emitted, err)
	}
	fail, emitted, err := adapter.Adapt(legacyInput(operationassert.LegacyFail, operationassert.LegacySkipNone))
	if err != nil || !emitted || fail.Value != false {
		t.Fatalf("fail mapping = %#v/%v/%v", fail, emitted, err)
	}
	invertedInput := legacyInput(operationassert.LegacyPass, operationassert.LegacySkipNone)
	invertedInput.Polarity = operationassert.LegacyPassNegative
	inverted, emitted, err := adapter.Adapt(invertedInput)
	if err != nil || !emitted || inverted.Value != false {
		t.Fatalf("inverted mapping = %#v/%v/%v", inverted, emitted, err)
	}
	cases := []struct {
		cause operationassert.LegacySkipCause
		state operationassert.FactState
	}{
		{operationassert.LegacySkipMissingCapability, operationassert.FactUnavailable},
		{operationassert.LegacySkipIndecisiveData, operationassert.FactIndecisive},
		{operationassert.LegacySkipExecutionFailure, operationassert.FactError},
		{operationassert.LegacySkipUnknown, operationassert.FactUnavailable},
	}
	for _, tc := range cases {
		fact, emitted, err := adapter.Adapt(legacyInput(operationassert.LegacySkipped, tc.cause))
		if err != nil || !emitted || fact.State != tc.state {
			t.Fatalf("%s mapping = %#v/%v/%v", tc.cause, fact, emitted, err)
		}
		if fact.State == operationassert.FactObserved {
			t.Fatalf("%s became observed", tc.cause)
		}
	}
	outOfScope, emitted, err := adapter.Adapt(legacyInput(operationassert.LegacySkipped, operationassert.LegacySkipOutOfScope))
	if err != nil || emitted || outOfScope.State == operationassert.FactObserved {
		t.Fatalf("out-of-scope emitted fact: %#v/%v/%v", outOfScope, emitted, err)
	}
	if _, err := operationassert.NewLegacyVerdictAdapter("integer"); err == nil {
		t.Fatal("non-boolean legacy target accepted")
	}
}

func TestProviderObservationMapping(t *testing.T) {
	triple := operationassert.ObservationTriple{Subject: "subject", Scope: "scope", Window: "1h"}
	base := operationassert.ProviderObservationInput{
		FactKey:      "fact",
		Requested:    triple,
		Answered:     triple,
		EvidenceRefs: []string{"provider:example/observation"},
	}
	base.Assertion = operationassert.ProviderNotObserved
	base.Coverage = operationassert.CoverageComplete
	fact, err := operationassert.AdaptProviderObservation(base)
	if err != nil || fact.State != operationassert.FactObserved || fact.Value != false {
		t.Fatalf("complete negative observation = %#v/%v", fact, err)
	}
	mismatched := base
	mismatched.Answered.Window = "2h"
	fact, err = operationassert.AdaptProviderObservation(mismatched)
	if err != nil || fact.State != operationassert.FactIndecisive {
		t.Fatalf("triple mismatch = %#v/%v", fact, err)
	}
	partial := base
	partial.Coverage = operationassert.CoveragePartial
	fact, err = operationassert.AdaptProviderObservation(partial)
	if err != nil || fact.State != operationassert.FactIndecisive {
		t.Fatalf("partial coverage = %#v/%v", fact, err)
	}
	unavailable := base
	unavailable.Coverage = operationassert.CoverageUnavailable
	fact, err = operationassert.AdaptProviderObservation(unavailable)
	if err != nil || fact.State != operationassert.FactUnavailable {
		t.Fatalf("unavailable coverage = %#v/%v", fact, err)
	}
	transport := base
	transport.AcquisitionFailed = true
	fact, err = operationassert.AdaptProviderObservation(transport)
	if err != nil || fact.State != operationassert.FactError {
		t.Fatalf("transport failure = %#v/%v", fact, err)
	}
}
