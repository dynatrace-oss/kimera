package settle

import (
	"fmt"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// Keys of kindharness/config/pins.yaml owned by the settle measurement.
const (
	KeySettle         = "auditPostTerminationSettle"
	KeySettleEvidence = "auditPostTerminationSettleEvidence"
	KeySettleDigests  = "auditPostTerminationSettleDigests"
)

// PinEntry is the committed settle pin.
type PinEntry struct {
	Settle   string            `json:"auditPostTerminationSettle,omitempty"`
	Evidence string            `json:"auditPostTerminationSettleEvidence,omitempty"`
	Digests  map[string]string `json:"auditPostTerminationSettleDigests,omitempty"`
}

// ReadPin returns the committed pin; an absent pin is zero.
func ReadPin(pins []byte) (PinEntry, time.Duration, error) {
	var entry PinEntry
	if err := yaml.Unmarshal(pins, &entry); err != nil {
		return entry, 0, fmt.Errorf("parse pins: %w", err)
	}
	if entry.Settle == "" {
		return entry, 0, nil
	}
	value, err := parseCanonicalSeconds(entry.Settle)
	if err != nil {
		return entry, 0, fmt.Errorf("parse %s: %w", KeySettle, err)
	}
	return entry, value, nil
}

// UpdatePins replaces the settle keys and leaves every other line untouched.
func UpdatePins(pins []byte, entry PinEntry) ([]byte, error) {
	kept, skipping := []string{}, false
	for _, line := range strings.Split(strings.TrimRight(string(pins), "\n"), "\n") {
		key, _, _ := strings.Cut(line, ":")
		if skipping && strings.HasPrefix(line, " ") {
			continue
		}
		skipping = key == KeySettleDigests
		if key == KeySettle || key == KeySettleEvidence || skipping {
			continue
		}
		kept = append(kept, line)
	}
	block, err := yaml.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("encode pin: %w", err)
	}
	return append([]byte(strings.Join(kept, "\n")+"\n"), block...), nil
}
