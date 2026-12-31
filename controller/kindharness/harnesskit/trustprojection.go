package harnesskit

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
)

// ErrTrustProjectionInputAbsent fails every trust-projection gate until the reviewed product input exists.
var ErrTrustProjectionInputAbsent = errors.New("reviewed trust projection input absent")

var trustSequenceShape = regexp.MustCompile(`^[1-9][0-9]*$`)

// trustProjectionFiles and trustProjectionEnvKeys are sorted; the validator compares them exactly.
var (
	trustProjectionFiles   = []string{"probe-destinations.json", "probe-release.json", "probe-release.pub"}
	trustProjectionEnvKeys = []string{"KIMERA_PROBE_LOCK_SHA256", "KIMERA_PROBE_RELEASE_KEY_SHA256", "KIMERA_PROBE_RELEASE_SEQUENCE"}
)

// TrustProjectionInput holds projected files by name and the release pin environment keys.
type TrustProjectionInput struct {
	Files map[string][]byte
	Env   map[string]string
}

// ValidateTrustProjectionShape validates shape only; it is not product-input acceptance.
func ValidateTrustProjectionShape(input TrustProjectionInput) error {
	if err := validateTrustProjectionFiles(input.Files); err != nil {
		return err
	}
	return validateTrustProjectionEnv(input.Env)
}

// ValidateTrustProjectionInput is the fail-closed trust-projection gate.
func ValidateTrustProjectionInput(input TrustProjectionInput) error {
	if err := ValidateTrustProjectionShape(input); err != nil {
		return err
	}
	return fmt.Errorf("%w: no product input is accepted before mutation", ErrTrustProjectionInputAbsent)
}

func validateTrustProjectionFiles(files map[string][]byte) error {
	names := slices.Sorted(maps.Keys(files))
	if !slices.Equal(names, trustProjectionFiles) {
		return fmt.Errorf("trust projection files %v do not equal %v", names, trustProjectionFiles)
	}
	for _, name := range names {
		if len(files[name]) == 0 {
			return fmt.Errorf("trust projection file %q is empty", name)
		}
	}
	return nil
}

func validateTrustProjectionEnv(env map[string]string) error {
	keys := slices.Sorted(maps.Keys(env))
	if !slices.Equal(keys, trustProjectionEnvKeys) {
		return fmt.Errorf("trust projection env keys %v do not equal %v", keys, trustProjectionEnvKeys)
	}
	if !isLowerSHA256Hex(env["KIMERA_PROBE_RELEASE_KEY_SHA256"]) {
		return errors.New("KIMERA_PROBE_RELEASE_KEY_SHA256 is not 64 lowercase hex")
	}
	if !isLowerSHA256Hex(env["KIMERA_PROBE_LOCK_SHA256"]) {
		return errors.New("KIMERA_PROBE_LOCK_SHA256 is not 64 lowercase hex")
	}
	if !trustSequenceShape.MatchString(env["KIMERA_PROBE_RELEASE_SEQUENCE"]) {
		return fmt.Errorf("KIMERA_PROBE_RELEASE_SEQUENCE %q is not a positive integer without leading zero",
			env["KIMERA_PROBE_RELEASE_SEQUENCE"])
	}
	return nil
}
