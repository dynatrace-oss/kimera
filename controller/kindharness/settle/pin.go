package settle

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
)

// MaxInvalidTrials is the rerunnable protocol-invalid budget of one minor.
const MaxInvalidTrials = 2

// Digests binds the evidence to the measured admission and write surface.
type Digests struct {
	AdmissionInventory       string `json:"admissionInventoryDigest"`
	ControllerWriteInventory string `json:"controllerWriteInventoryDigest"`
	AdmissionLiveInventory   string `json:"admissionLiveInventoryDigest"`
	ClientGoContent          string `json:"clientGoModuleContentDigest"`
	ClientGoWriteSurface     string `json:"clientGoWriteSurfaceDigest"`
	ControllerRuntimeContent string `json:"controllerRuntimeModuleContentDigest"`
	APIServerContent         string `json:"apiServerModuleContentDigest"`
	SettleMeasurementOracle  string `json:"settleMeasurementOracleDigest"`
}

// Tree is the inventory-bound part that both minors and the tree under test must share.
func (d Digests) Tree() Digests {
	d.AdmissionLiveInventory = ""
	return d
}

// ModuleResolutions holds the canonical resolution objects of the inventory.
type ModuleResolutions struct {
	ClientGo          any `json:"clientGo"`
	ControllerRuntime any `json:"controllerRuntime"`
	APIServer         any `json:"apiServer"`
}

func (m ModuleResolutions) complete() bool {
	return m.ClientGo != nil && m.ControllerRuntime != nil && m.APIServer != nil
}

// SameModuleResolutions compares resolution objects by canonical semantic JSON value.
func SameModuleResolutions(first, second ModuleResolutions) (bool, error) {
	return CanonicalJSONEqual(first, second)
}

type trialID struct {
	prefix        string
	slot, attempt int
}

var trialIDPattern = regexp.MustCompile(`^([a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?)-s([0-9]{2,})-a([0-9]+)$`)

func parseTrialID(value string) (trialID, error) {
	if len(value) > 63 {
		return trialID{}, fmt.Errorf("trial identifier %q exceeds 63 characters", value)
	}
	match := trialIDPattern.FindStringSubmatch(value)
	if match == nil {
		return trialID{}, fmt.Errorf("trial identifier %q does not match <prefix>-s<slot>-a<attempt>", value)
	}
	slot, err := strconv.Atoi(match[2])
	if err != nil {
		return trialID{}, fmt.Errorf("trial identifier %q slot: %w", value, err)
	}
	wantSlot := strconv.Itoa(slot)
	if slot < 100 {
		wantSlot = fmt.Sprintf("%02d", slot)
	}
	if match[2] != wantSlot {
		return trialID{}, fmt.Errorf("trial identifier %q has padded slot %q", value, match[2])
	}
	attempt, err := strconv.Atoi(match[3])
	if err != nil || attempt < 1 || strconv.Itoa(attempt) != match[3] {
		return trialID{}, fmt.Errorf("trial identifier %q has invalid attempt %q", value, match[3])
	}
	return trialID{prefix: match[1], slot: slot, attempt: attempt}, nil
}

func censored(e Evidence) int {
	count := 0
	for _, trial := range e.Trials {
		if trial.Censored {
			count++
		}
	}
	return count
}

// Evidence is <minor>/evidence.json.
type Evidence struct {
	Minor   string   `json:"kubernetesMinor"`
	Smoke   bool     `json:"smoke"`
	Fatal   string   `json:"measurementFatal,omitempty"`
	Cluster string   `json:"cluster"`
	Shapes  []string `json:"shapes"`
	Digests Digests  `json:"digests"`
	// Modules holds the canonical module-resolution objects of the inventory.
	Modules        ModuleResolutions `json:"moduleResolutions"`
	Schedule       []Slot            `json:"coverageSchedule"`
	Trials         []TrialRecord     `json:"trials"`
	InvalidTrials  int               `json:"protocolInvalidTrials"`
	CensoredTrials int               `json:"rightCensoredTrials"`
	// Host, workers and identity are recorded platform evidence, not pin inputs.
	Platform      Platform                       `json:"platform"`
	Workers       []Worker                       `json:"workerInventory"`
	InactiveReads []string                       `json:"inactiveSupplementalReads"`
	Reference     auditcompare.APIServerIdentity `json:"apiserverReference"`
}

// Invalid counts protocol-invalid trials.
func (e Evidence) Invalid() int {
	count := 0
	for _, trial := range e.Trials {
		if !trial.Valid {
			count++
		}
	}
	return count
}

// ValidSlot returns the valid trial of one slot.
func (e Evidence) ValidSlot(slot int) (TrialRecord, bool) {
	for _, trial := range e.Trials {
		if trial.Valid && trial.Slot == slot {
			return trial, true
		}
	}
	return TrialRecord{}, false
}

// Complete verifies that the evidence of one minor may contribute to a pin.
func (e Evidence) Complete() error {
	invalid := e.Invalid()
	switch {
	case e.Smoke:
		return errors.New("smoke run evidence never pins")
	case e.Fatal != "":
		return fmt.Errorf("measurement-fatal: %s", e.Fatal)
	case invalid > MaxInvalidTrials:
		return fmt.Errorf("%d protocol-invalid trials exceed %d", invalid, MaxInvalidTrials)
	case e.InvalidTrials != invalid:
		return fmt.Errorf("protocolInvalidTrials=%d, recomputed %d", e.InvalidTrials, invalid)
	case e.CensoredTrials != censored(e):
		return fmt.Errorf("rightCensoredTrials=%d, recomputed %d", e.CensoredTrials, censored(e))
	case e.Digests.AdmissionInventory == "" || e.Digests.ControllerWriteInventory == "" || e.Digests.AdmissionLiveInventory == "" ||
		e.Digests.ClientGoContent == "" || e.Digests.ClientGoWriteSurface == "" || e.Digests.ControllerRuntimeContent == "" || e.Digests.APIServerContent == "" ||
		e.Digests.SettleMeasurementOracle == "":
		return errors.New("inventory digest missing")
	case !e.Modules.complete():
		return errors.New("module resolutions missing")
	}
	slots, err := Schedule(e.Shapes)
	if err != nil {
		return err
	}
	if !slices.IsSorted(e.Shapes) {
		return errors.New("write shapes are not in canonical order")
	}
	seenShapes := map[string]bool{}
	for _, shape := range e.Shapes {
		if seenShapes[shape] {
			return fmt.Errorf("duplicate write shape %s", shape)
		}
		seenShapes[shape] = true
	}
	attempts := map[int]map[int]TrialRecord{}
	validCount := map[int]int{}
	seenIDs := map[string]bool{}
	previousSlot, previousAttempt := -1, -1
	for index, trial := range e.Trials {
		parts, err := parseTrialID(trial.TrialID)
		if err != nil {
			return fmt.Errorf("trial %d: %w", index, err)
		}
		if trial.Slot < 0 || trial.Slot >= len(slots) {
			return fmt.Errorf("trial %s uses out-of-range slot %d", trial.TrialID, trial.Slot)
		}
		if parts.slot != trial.Slot {
			return fmt.Errorf("trial %s names slot %d but records slot %d", trial.TrialID, parts.slot, trial.Slot)
		}
		if seenIDs[trial.TrialID] {
			return fmt.Errorf("duplicate trial identifier %s", trial.TrialID)
		}
		seenIDs[trial.TrialID] = true
		if index > 0 && (previousSlot > trial.Slot || previousSlot == trial.Slot && previousAttempt >= parts.attempt) {
			return fmt.Errorf("trial %s is out of ascending slot-attempt order", trial.TrialID)
		}
		previousSlot, previousAttempt = trial.Slot, parts.attempt
		if attempts[trial.Slot] == nil {
			attempts[trial.Slot] = map[int]TrialRecord{}
		}
		if _, exists := attempts[trial.Slot][parts.attempt]; exists {
			return fmt.Errorf("slot %d attempt %d is duplicated", trial.Slot, parts.attempt)
		}
		attempts[trial.Slot][parts.attempt] = trial
		slot := slots[trial.Slot]
		if trial.Noisy != slot.Noisy || !slices.Equal(trial.Assigned, slot.Shapes) {
			return fmt.Errorf("trial %s does not match the coverage schedule", trial.TrialID)
		}
		if trial.Censored {
			if trial.PinInput != SampleCap {
				return fmt.Errorf("trial %s is right-censored with pin input %s, not %s", trial.TrialID, trial.PinInput, SampleCap)
			}
		} else if trial.PinInput < 0 || trial.PinInput > SampleCap-QuietPeriod {
			return fmt.Errorf("trial %s uncensored pin input %s outside 0..%s", trial.TrialID, trial.PinInput, SampleCap-QuietPeriod)
		}
		if trial.Valid {
			validCount[trial.Slot]++
		}
	}
	quiet, noisy := map[string]int{}, map[string]int{}
	for _, slot := range slots {
		if validCount[slot.Index] != 1 {
			return fmt.Errorf("slot %d has %d protocol-valid trials", slot.Index, validCount[slot.Index])
		}
		slotAttempts := attempts[slot.Index]
		maxAttempt := 0
		for attempt := range slotAttempts {
			maxAttempt = max(maxAttempt, attempt)
		}
		for attempt := 1; attempt <= maxAttempt; attempt++ {
			record, ok := slotAttempts[attempt]
			if !ok {
				return fmt.Errorf("slot %d attempt %d missing", slot.Index, attempt)
			}
			if attempt == maxAttempt && !record.Valid {
				return fmt.Errorf("slot %d final attempt %d is protocol-invalid", slot.Index, attempt)
			}
			if attempt < maxAttempt && record.Valid {
				return fmt.Errorf("slot %d lower attempt %d is protocol-valid", slot.Index, attempt)
			}
		}
		for _, trial := range slotAttempts {
			if !trial.Valid {
				continue
			}
			if trial.AdmissionLiveDigest != e.Digests.AdmissionLiveInventory {
				return fmt.Errorf("slot %d measured another live admission surface", slot.Index)
			}
			for _, shape := range trial.Assigned {
				if trial.Noisy {
					noisy[shape]++
				} else {
					quiet[shape]++
				}
			}
		}
	}
	for _, shape := range e.Shapes {
		if quiet[shape] < 2 || noisy[shape] < 2 {
			return fmt.Errorf("shape %s coverage quiet=%d noisy=%d", shape, quiet[shape], noisy[shape])
		}
	}
	return nil
}

// SelectPin returns max(existing, 90s, ceil(2 x worst trial input)) in whole seconds.
func SelectPin(first, second Evidence, existing time.Duration) (time.Duration, error) {
	for _, e := range []Evidence{first, second} {
		if err := e.Complete(); err != nil {
			return 0, fmt.Errorf("minor %s: %w", e.Minor, err)
		}
	}
	minors := map[string]bool{first.Minor: true, second.Minor: true}
	if len(minors) != 2 || !minors["1.30"] || !minors["1.35"] {
		return 0, fmt.Errorf("minors are %s and %s, not exactly 1.30 and 1.35", first.Minor, second.Minor)
	}
	seenTrialIDs := map[string]bool{}
	for _, trial := range append(slices.Clone(first.Trials), second.Trials...) {
		if seenTrialIDs[trial.TrialID] {
			return 0, fmt.Errorf("trial identifier %s repeats across minors", trial.TrialID)
		}
		seenTrialIDs[trial.TrialID] = true
	}
	if first.Digests.Tree() != second.Digests.Tree() || !slices.Equal(first.Shapes, second.Shapes) {
		return 0, errors.New("inventory digests differ between minors")
	}
	modulesEqual, err := SameModuleResolutions(first.Modules, second.Modules)
	if err != nil {
		return 0, err
	}
	if !modulesEqual {
		return 0, errors.New("module resolutions differ between minors")
	}
	var worst time.Duration
	for _, trial := range append(slices.Clone(first.Trials), second.Trials...) {
		if trial.Valid {
			worst = max(worst, trial.PinInput)
		}
	}
	candidate := (2*worst + time.Second - 1) / time.Second * time.Second
	return max(existing, SettleFloor, candidate), nil
}
