package settle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const requiredKindVersion = "v0.33.0"

var requiredNodeImages = map[string]string{
	"1.30": "kindest/node:v1.30.4@sha256:976ea815844d5fa93be213437e3ff5754cd599b040946b5cca43ca45c2047114",
	"1.35": "kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0",
}

var (
	bundleReferencePattern  = regexp.MustCompile(`^controller/kindharness/config/evidence/settle-evidence-[0-9a-f]{12}\.json$`)
	canonicalSecondsPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)s$`)
)

func digestBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func parseCanonicalSeconds(value string) (time.Duration, error) {
	if !canonicalSecondsPattern.MatchString(value) {
		return 0, fmt.Errorf("duration %q is not canonical whole seconds", value)
	}
	seconds, err := strconv.ParseInt(strings.TrimSuffix(value, "s"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse duration %q: %w", value, err)
	}
	if seconds > math.MaxInt64/int64(time.Second) {
		return 0, fmt.Errorf("duration %q overflows nanoseconds", value)
	}
	return time.Duration(seconds) * time.Second, nil
}

func validatePinEntry(entry PinEntry) (time.Duration, error) {
	value, err := parseCanonicalSeconds(entry.Settle)
	if err != nil {
		return 0, err
	}
	if !bundleReferencePattern.MatchString(entry.Evidence) {
		return 0, fmt.Errorf("evidence reference %q is malformed", entry.Evidence)
	}
	required := []string{
		"admissionInventoryDigest", "controllerWriteInventoryDigest", "clientGoModuleContentDigest", "clientGoWriteSurfaceDigest",
		"controllerRuntimeModuleContentDigest", "apiServerModuleContentDigest", "settleMeasurementOracleDigest",
	}
	if len(entry.Digests) != len(required) {
		return 0, fmt.Errorf("pin digest count = %d, want %d", len(entry.Digests), len(required))
	}
	for _, key := range required {
		value, ok := entry.Digests[key]
		if !ok {
			return 0, fmt.Errorf("pin digest %s is missing", key)
		}
		if !validSHA256Hex(value) {
			return 0, fmt.Errorf("pin digest %s is malformed", key)
		}
	}
	return value, nil
}

func loadBundleBytes(root, reference string) (Bundle, string, error) {
	if !bundleReferencePattern.MatchString(reference) {
		return Bundle{}, "", fmt.Errorf("evidence reference %q is malformed", reference)
	}
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(reference)))
	if err != nil {
		return Bundle{}, "", fmt.Errorf("pin evidence unavailable: %w", err)
	}
	if reference != BundleDir+"/"+BundleName(raw) {
		return Bundle{}, "", fmt.Errorf("pin evidence %s does not match its content", reference)
	}
	var bundle Bundle
	if err := DecodeStrictJSON(raw, &bundle); err != nil {
		return Bundle{}, "", fmt.Errorf("decode pin evidence: %w", err)
	}
	return bundle, digestBytes(raw), nil
}

func verifyMinorHashes(minor string, summary MinorSummary) error {
	hashes := map[string]string{
		"rawEvidenceSHA256":                    summary.RawSHA256,
		"rawEvidenceManifestSHA256":            summary.RawManifestSHA256,
		"rawEvidenceFileSetSHA256":             summary.RawFileSetSHA256,
		"admissionInventoryDigest":             summary.Digests.AdmissionInventory,
		"controllerWriteInventoryDigest":       summary.Digests.ControllerWriteInventory,
		"admissionLiveInventoryDigest":         summary.Digests.AdmissionLiveInventory,
		"clientGoModuleContentDigest":          summary.Digests.ClientGoContent,
		"clientGoWriteSurfaceDigest":           summary.Digests.ClientGoWriteSurface,
		"controllerRuntimeModuleContentDigest": summary.Digests.ControllerRuntimeContent,
		"apiServerModuleContentDigest":         summary.Digests.APIServerContent,
		"settleMeasurementOracleDigest":        summary.Digests.SettleMeasurementOracle,
	}
	for name, value := range hashes {
		if !validSHA256Hex(value) {
			return fmt.Errorf("minor %s hash %s is malformed", minor, name)
		}
	}
	return nil
}

func verifyPlatform(minor string, platform ReducedPlatform) error {
	switch {
	case platform.OS != "linux":
		return fmt.Errorf("minor %s hostOS %q", minor, platform.OS)
	case platform.Arch != "amd64":
		return fmt.Errorf("minor %s hostArch %q", minor, platform.Arch)
	case platform.RuntimeClass != "linux":
		return fmt.Errorf("minor %s runtimeClass %q", minor, platform.RuntimeClass)
	case platform.Rootless:
		return fmt.Errorf("minor %s rootless is true", minor)
	case platform.DockerVersion == "":
		return fmt.Errorf("minor %s dockerServerVersion is empty", minor)
	case platform.KindVersion != requiredKindVersion:
		return fmt.Errorf("minor %s kindVersion %q", minor, platform.KindVersion)
	case platform.NodeImage != requiredNodeImages[minor]:
		return fmt.Errorf("minor %s nodeImage does not match the independent pin", minor)
	}
	return nil
}

type bundleLoader func(root, reference string) (Bundle, string, error)

func verifyProvenance(root string, bundle Bundle, previous time.Duration, tree Evidence, seen map[string]bool, load bundleLoader) error {
	switch bundle.PreviousEvidence.Transition {
	case TransitionRebaselineZero:
		if previous != 0 || bundle.Previous != "0s" || bundle.PreviousEvidence.EvidenceReference != "" || bundle.PreviousEvidence.EvidenceSHA256 != "" {
			return fmt.Errorf("zero rebaseline provenance is malformed")
		}
		return nil
	case TransitionCarriedVerified:
		provenance := bundle.PreviousEvidence
		if !bundleReferencePattern.MatchString(provenance.EvidenceReference) {
			return fmt.Errorf("previous evidence reference %q is malformed", provenance.EvidenceReference)
		}
		if !validSHA256Hex(provenance.EvidenceSHA256) {
			return fmt.Errorf("previous evidence SHA256 is malformed")
		}
		ancestor, ancestorSHA256, err := load(root, provenance.EvidenceReference)
		if err != nil {
			return err
		}
		if provenance.EvidenceSHA256 != ancestorSHA256 {
			return fmt.Errorf("previous evidence SHA256 does not match the referenced bytes")
		}
		if _, err := parseCanonicalSeconds(ancestor.Selected); err != nil {
			return err
		}
		if bundle.Previous != ancestor.Selected {
			return fmt.Errorf("previousPin %s does not equal ancestor selected %s", bundle.Previous, ancestor.Selected)
		}
		if seen[ancestorSHA256] {
			return fmt.Errorf("cyclic settle evidence provenance")
		}
		seen[ancestorSHA256] = true
		_, err = verifyBundleWithLoader(root, ancestor, tree, seen, load)
		return err
	default:
		return fmt.Errorf("previous evidence transition %q", bundle.PreviousEvidence.Transition)
	}
}

func verifyBundleWithLoader(root string, bundle Bundle, tree Evidence, seen map[string]bool, load bundleLoader) (time.Duration, error) {
	if bundle.SchemaVersion != BundleSchemaVersion {
		return 0, fmt.Errorf("bundle schema %q", bundle.SchemaVersion)
	}
	selected, err := parseCanonicalSeconds(bundle.Selected)
	if err != nil {
		return 0, err
	}
	previous, err := parseCanonicalSeconds(bundle.Previous)
	if err != nil {
		return 0, err
	}
	_, has130 := bundle.Minors["1.30"]
	_, has135 := bundle.Minors["1.35"]
	if len(bundle.Minors) != 2 || !has130 || !has135 {
		return 0, fmt.Errorf("bundle minors do not cover exactly 1.30 and 1.35")
	}
	evidences := map[string]Evidence{}
	for _, minor := range []string{"1.30", "1.35"} {
		summary, ok := bundle.Minors[minor]
		if !ok {
			return 0, fmt.Errorf("bundle minor %s is missing", minor)
		}
		if err := verifyMinorHashes(minor, summary); err != nil {
			return 0, err
		}
		if err := verifyPlatform(minor, summary.Platform); err != nil {
			return 0, err
		}
		evidence := summary.evidence(minor)
		if err := evidence.Complete(); err != nil {
			return 0, fmt.Errorf("minor %s: %w", minor, err)
		}
		if summary.Digests.Tree() != tree.Digests.Tree() {
			return 0, fmt.Errorf("minor %s tree digests differ", minor)
		}
		modulesEqual, err := SameModuleResolutions(summary.Modules, tree.Modules)
		if err != nil {
			return 0, err
		}
		if !modulesEqual {
			return 0, fmt.Errorf("minor %s module resolutions differ", minor)
		}
		if !slices.Equal(summary.Shapes, tree.Shapes) {
			return 0, fmt.Errorf("minor %s shapes differ from the current plan", minor)
		}
		if !slices.Equal(summary.InactiveReads, tree.InactiveReads) {
			return 0, fmt.Errorf("minor %s inactive supplemental reads differ", minor)
		}
		evidences[minor] = evidence
	}
	if !slices.Equal(evidences["1.30"].Shapes, evidences["1.35"].Shapes) {
		return 0, fmt.Errorf("minor shape lists differ")
	}
	if !slices.Equal(evidences["1.30"].InactiveReads, evidences["1.35"].InactiveReads) {
		return 0, fmt.Errorf("minor inactive supplemental reads differ")
	}
	seenTrialIDs := map[string]bool{}
	for _, evidence := range evidences {
		for _, trial := range evidence.Trials {
			if seenTrialIDs[trial.TrialID] {
				return 0, fmt.Errorf("trial identifier %s repeats across minors", trial.TrialID)
			}
			seenTrialIDs[trial.TrialID] = true
		}
	}
	recomputed, err := SelectPin(evidences["1.30"], evidences["1.35"], previous)
	if err != nil {
		return 0, err
	}
	if recomputed != selected || canonicalWholeSeconds(selected) != bundle.Selected {
		return 0, fmt.Errorf("bundle selects %s, recorded %s", recomputed, bundle.Selected)
	}
	if err := verifyProvenance(root, bundle, previous, tree, seen, load); err != nil {
		return 0, err
	}
	return selected, nil
}

func verifyBundle(root string, bundle Bundle, tree Evidence, seen map[string]bool) (time.Duration, error) {
	return verifyBundleWithLoader(root, bundle, tree, seen, loadBundleBytes)
}

// VerifyPin recomputes a committed pin from tracked inputs only; it never inspects cluster or raw evidence state.
func VerifyPin(root string, entry PinEntry, tree Evidence) (time.Duration, error) {
	pin, err := validatePinEntry(entry)
	if err != nil {
		return 0, err
	}
	bundle, bundleSHA256, err := loadBundleBytes(root, entry.Evidence)
	if err != nil {
		return 0, err
	}
	if bundle.Selected != entry.Settle {
		return 0, fmt.Errorf("pins.yaml selects %s, bundle selects %s", entry.Settle, bundle.Selected)
	}
	if !maps.Equal(entry.Digests, tree.Digests.Tree().Pins()) {
		return 0, fmt.Errorf("pin digests %v do not match the tree %v", entry.Digests, tree.Digests.Tree().Pins())
	}
	seen := map[string]bool{bundleSHA256: true}
	selected, err := verifyBundle(root, bundle, tree, seen)
	if err != nil {
		return 0, err
	}
	if selected != pin {
		return 0, fmt.Errorf("evidence selects %s, pins.yaml says %s", selected, pin)
	}
	return pin, nil
}
