package settle

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
)

func shapes(n int) []string {
	out := []string{}
	for i := 1; i <= n; i++ {
		out = append(out, shapeName("W", i))
	}
	return out
}

func TestScheduleMinimums(t *testing.T) {
	for _, n := range []int{15, 17, 18, 19, 4} {
		slots, err := Schedule(shapes(n))
		if err != nil {
			t.Fatal(err)
		}
		quiet, noisy := map[string]int{}, map[string]int{}
		for _, slot := range slots {
			for _, shape := range slot.Shapes {
				if slot.Noisy {
					noisy[shape]++
				} else {
					quiet[shape]++
				}
			}
		}
		for _, shape := range shapes(n) {
			if quiet[shape] < 2 || noisy[shape] < 2 || quiet[shape]+noisy[shape] < 4 {
				t.Errorf("n=%d %s quiet=%d noisy=%d", n, shape, quiet[shape], noisy[shape])
			}
		}
		if n == 15 && len(slots) != 20 || n == 17 && len(slots) != 24 || n == 19 && len(slots) != 26 {
			t.Errorf("n=%d slots=%d", n, len(slots))
		}
	}
}

func TestWindowArithmetic(t *testing.T) {
	at := func(s float64) int64 { return t0 + int64(s*float64(time.Second)) }
	cases := []struct {
		name       string
		seen       []int64
		watchesEnd bool
		now        int64
		done       bool
		censored   bool
		input      time.Duration
	}{
		{"before floor", nil, true, at(89), false, false, 0},
		{"empty tail", []int64{at(-1)}, true, at(90), true, false, 0},
		{"quiet extension pending", []int64{at(80)}, true, at(95), false, false, 80 * time.Second},
		{"quiet extension done", []int64{at(80)}, true, at(110), true, false, 80 * time.Second},
		{"late event cannot get quiet period", []int64{at(121)}, true, at(150), true, true, 150 * time.Second},
		{"event at 120 is uncensored", []int64{at(120)}, true, at(150), true, false, 120 * time.Second},
		{"missing watch completion", []int64{at(1)}, false, at(150), true, true, 150 * time.Second},
	}
	for _, c := range cases {
		s := Sampler{T0: t0}
		for _, seen := range c.seen {
			s.Observe(seen)
		}
		if got := s.Done(c.now); got != c.done {
			t.Errorf("%s done=%v", c.name, got)
		}
		if !c.done {
			continue
		}
		censored, input := s.Close(c.watchesEnd)
		if censored != c.censored || input != c.input {
			t.Errorf("%s censored=%v input=%v", c.name, censored, input)
		}
	}
}

func trialPrefix(minor string) string { return "m" + strings.ReplaceAll(minor, ".", "") }

func bundle(minor string, worst time.Duration) Evidence {
	slots, _ := Schedule(shapes(17))
	modules := ModuleResolutions{ClientGo: map[string]any{"module": "client-go"}, ControllerRuntime: map[string]any{"module": "controller-runtime"}, APIServer: map[string]any{"module": "apiserver"}}
	e := Evidence{Minor: minor, Shapes: shapes(17), Modules: modules, Digests: Digests{
		AdmissionInventory: "a", ControllerWriteInventory: "w", AdmissionLiveInventory: "live-" + minor,
		ClientGoContent: "cg", ClientGoWriteSurface: "surface", ControllerRuntimeContent: "cr", APIServerContent: "api", SettleMeasurementOracle: "oracle",
	}}
	for _, slot := range slots {
		judgement := Judgement{Reasons: []string{}, Coverage: map[string]*ShapeCoverage{}, Delays: map[string][]int64{}, HTTPStatuses: map[int64]int{}}
		env := ChildEnvRecord{ChildEnvKeys: []string{}, KubeFeatureEnvKeys: []string{}}
		health := auditcompare.HealthVerdict{Healthy: true, Failures: []string{}}
		e.Trials = append(e.Trials, TrialRecord{TrialID: fmt.Sprintf("%s-s%02d-a1", trialPrefix(minor), slot.Index), Slot: slot.Index, Noisy: slot.Noisy, Assigned: slot.Shapes, Valid: true, PinInput: worst, AdmissionLiveDigest: "live-" + minor, Judgement: judgement, Env: env, Health: health})
	}
	return e
}

func TestSelectPin(t *testing.T) {
	pin, err := SelectPin(bundle("1.30", 10*time.Second), bundle("1.35", 100*time.Second+time.Millisecond), 0)
	if err != nil || pin != 201*time.Second {
		t.Fatalf("%v %v", pin, err)
	}
	if pin, err = SelectPin(bundle("1.30", 0), bundle("1.35", 0), 0); err != nil || pin != 90*time.Second {
		t.Fatalf("floor %v %v", pin, err)
	}
	if pin, err = SelectPin(bundle("1.30", 0), bundle("1.35", 0), 300*time.Second); err != nil || pin != 300*time.Second {
		t.Fatalf("never lowers %v %v", pin, err)
	}
	mutations := map[string]func(*Evidence){
		"smoke":            func(e *Evidence) { e.Smoke = true },
		"fatal":            func(e *Evidence) { e.Fatal = "admission-activation-loss" },
		"missing slot":     func(e *Evidence) { e.Trials = e.Trials[1:] },
		"invalid slot":     func(e *Evidence) { e.Trials[0].Valid = false },
		"live digest":      func(e *Evidence) { e.Trials[0].AdmissionLiveDigest = "other" },
		"write digest":     func(e *Evidence) { e.Digests.ControllerWriteInventory = "other" },
		"admission digest": func(e *Evidence) { e.Digests.AdmissionInventory = "other" },
		"empty digest":     func(e *Evidence) { e.Digests.ControllerWriteInventory = "" },
		"surface digest":   func(e *Evidence) { e.Digests.ClientGoWriteSurface = "other" },
		"missing modules":  func(e *Evidence) { e.Modules = ModuleResolutions{} },
		"changed modules":  func(e *Evidence) { e.Modules.ClientGo = map[string]any{"module": "other"} },
		"same minor":       func(e *Evidence) { e.Minor = "1.30" },
		"invalid cap": func(e *Evidence) {
			trials := []TrialRecord{}
			for index, final := range e.Trials {
				if index >= 3 {
					trials = append(trials, final)
					continue
				}
				lower := final
				lower.TrialID = fmt.Sprintf("%s-s%02d-a1", trialPrefix(e.Minor), lower.Slot)
				lower.Valid = false
				final.TrialID = fmt.Sprintf("%s-s%02d-a2", trialPrefix(e.Minor), final.Slot)
				trials = append(trials, lower, final)
			}
			e.Trials, e.InvalidTrials = trials, 3
		},
	}
	for name, mutate := range mutations {
		e := bundle("1.35", 0)
		mutate(&e)
		if _, err := SelectPin(bundle("1.30", 0), e, 0); err == nil {
			t.Errorf("%s pinned", name)
		}
	}
}
