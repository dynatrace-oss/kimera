package settle

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func completePinEvidence() Evidence {
	e := bundle("1.30", 0)
	for index := range e.Trials {
		e.Trials[index].TrialID = fmt.Sprintf("m-s%02d-a1", e.Trials[index].Slot)
	}
	e.InvalidTrials, e.CensoredTrials = 0, 0
	return e
}

func TestCompletenessEquations(t *testing.T) {
	valid := completePinEvidence()
	if err := valid.Complete(); err != nil {
		t.Fatalf("complete evidence rejected: %v", err)
	}
	uncensoredBoundary := completePinEvidence()
	uncensoredBoundary.Trials[0].PinInput = 120 * time.Second
	if err := uncensoredBoundary.Complete(); err != nil {
		t.Fatalf("120s uncensored boundary rejected: %v", err)
	}
	censoredBoundary := completePinEvidence()
	censoredBoundary.Trials[0].Censored = true
	censoredBoundary.Trials[0].PinInput = 150 * time.Second
	censoredBoundary.CensoredTrials = 1
	if err := censoredBoundary.Complete(); err != nil {
		t.Fatalf("150s censored boundary rejected: %v", err)
	}
	retry := completePinEvidence()
	lower := retry.Trials[0]
	lower.Valid = false
	retry.Trials[0].TrialID = "m-s00-a2"
	retry.Trials = append([]TrialRecord{lower}, retry.Trials...)
	retry.InvalidTrials = 1
	if err := retry.Complete(); err != nil {
		t.Fatalf("lower-invalid retry rejected: %v", err)
	}

	mutations := map[string]func(*Evidence){
		"uppercase prefix": func(e *Evidence) { e.Trials[0].TrialID = "M-s00-a1" },
		"empty prefix":     func(e *Evidence) { e.Trials[0].TrialID = "-s00-a1" },
		"hyphen end":       func(e *Evidence) { e.Trials[0].TrialID = "m--s00-a1" },
		"long identifier": func(e *Evidence) {
			e.Trials[0].TrialID = strings.Repeat("m", 57) + "-s00-a1"
		},
		"slot mismatch":      func(e *Evidence) { e.Trials[0].TrialID = "m-s01-a1" },
		"unpadded low slot":  func(e *Evidence) { e.Trials[0].TrialID = "m-s0-a1" },
		"padded attempt":     func(e *Evidence) { e.Trials[0].TrialID = "m-s00-a01" },
		"attempt gap":        func(e *Evidence) { e.Trials[0].TrialID = "m-s00-a2" },
		"censored short":     func(e *Evidence) { e.Trials[0].Censored, e.Trials[0].PinInput = true, 149*time.Second },
		"uncensored late":    func(e *Evidence) { e.Trials[0].PinInput = 120*time.Second + time.Nanosecond },
		"negative pin input": func(e *Evidence) { e.Trials[0].PinInput = -time.Nanosecond },
		"invalid count":      func(e *Evidence) { e.InvalidTrials = 1 },
		"censored count":     func(e *Evidence) { e.CensoredTrials = 1 },
		"shape order":        func(e *Evidence) { e.Shapes[0], e.Shapes[1] = e.Shapes[1], e.Shapes[0] },
		"trial order": func(e *Evidence) {
			e.Trials[0], e.Trials[1] = e.Trials[1], e.Trials[0]
		},
		"duplicate slot attempt": func(e *Evidence) {
			duplicate := e.Trials[0]
			e.Trials = append(e.Trials[:1], append([]TrialRecord{duplicate}, e.Trials[1:]...)...)
		},
		"two valid attempts": func(e *Evidence) {
			second := e.Trials[0]
			second.TrialID = "m-s00-a2"
			e.Trials = append(e.Trials[:1], append([]TrialRecord{second}, e.Trials[1:]...)...)
		},
		"final attempt invalid": func(e *Evidence) {
			second := e.Trials[0]
			second.TrialID = "m-s00-a2"
			second.Valid = false
			e.Trials = append(e.Trials[:1], append([]TrialRecord{second}, e.Trials[1:]...)...)
			e.InvalidTrials = 1
		},
	}
	for name, mutate := range mutations {
		e := completePinEvidence()
		mutate(&e)
		if err := e.Complete(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
