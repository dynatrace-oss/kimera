package settle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"
)

const (
	// BundleSchemaVersion is the tracked settle-evidence schema.
	BundleSchemaVersion = "kimera-kindharness/settle-evidence/v2"
	// TransitionCarriedVerified marks a verified previous bundle carry.
	TransitionCarriedVerified = "carried-verified"
	// TransitionRebaselineZero marks a zero carry because no current-tree-valid prior bundle exists.
	TransitionRebaselineZero = "schema-v2-rebaseline-zero"
)

// PreviousEvidence is the exact provenance object of a schema-v2 bundle.
type PreviousEvidence struct {
	Transition        string `json:"transition"`
	EvidenceReference string `json:"evidenceReference"`
	EvidenceSHA256    string `json:"evidenceSHA256"`
}

// Bundle is the tracked evidence a pin is recomputed from.
type Bundle struct {
	SchemaVersion    string                  `json:"schemaVersion"`
	Selected         string                  `json:"selected"`
	Previous         string                  `json:"previousPin"`
	PreviousEvidence PreviousEvidence        `json:"previousEvidence"`
	Minors           map[string]MinorSummary `json:"minors"`
}

// TrialSummary holds the trial fields that decide completeness and the pin.
type TrialSummary struct {
	TrialID             string        `json:"trialId"`
	Slot                int           `json:"slot"`
	Noisy               bool          `json:"noisy"`
	Assigned            []string      `json:"assignedShapes"`
	Valid               bool          `json:"protocolValid"`
	Censored            bool          `json:"rightCensored"`
	PinInput            time.Duration `json:"pinInputNanos"`
	AdmissionLiveDigest string        `json:"admissionLiveInventoryDigest"`
}

// ReducedPlatform is the exact platform object retained in a schema-v2 bundle.
type ReducedPlatform struct {
	OS            string `json:"hostOS"`
	Arch          string `json:"hostArch"`
	DockerVersion string `json:"dockerServerVersion"`
	Rootless      bool   `json:"rootless"`
	RuntimeClass  string `json:"runtimeClass"`
	NodeImage     string `json:"nodeImage"`
	KindVersion   string `json:"kindVersion"`
}

func reducePlatform(platform Platform) ReducedPlatform {
	return ReducedPlatform{OS: platform.OS, Arch: platform.Arch, DockerVersion: platform.DockerVersion, Rootless: platform.Rootless,
		RuntimeClass: platform.RuntimeClass, NodeImage: platform.NodeImage, KindVersion: platform.KindVersion}
}

// MinorSummary is one minor's evidence without host identifiers or journals.
type MinorSummary struct {
	RawSHA256         string            `json:"rawEvidenceSHA256"`
	RawManifestSHA256 string            `json:"rawEvidenceManifestSHA256"`
	RawFileSetSHA256  string            `json:"rawEvidenceFileSetSHA256"`
	Platform          ReducedPlatform   `json:"platform"`
	Digests           Digests           `json:"digests"`
	Modules           ModuleResolutions `json:"moduleResolutions"`
	Shapes            []string          `json:"shapes"`
	Trials            []TrialSummary    `json:"trials"`
	InvalidTrials     int               `json:"protocolInvalidTrials"`
	CensoredTrials    int               `json:"rightCensoredTrials"`
	InactiveReads     []string          `json:"inactiveSupplementalReads"`
}

// Summarize reduces raw evidence to its tracked form.
func Summarize(e Evidence, rawSHA256, manifestSHA256, fileSetSHA256 string) MinorSummary {
	m := MinorSummary{RawSHA256: rawSHA256, RawManifestSHA256: manifestSHA256, RawFileSetSHA256: fileSetSHA256,
		Platform: reducePlatform(e.Platform), Digests: e.Digests, Modules: e.Modules, Shapes: e.Shapes,
		InvalidTrials: e.InvalidTrials, CensoredTrials: e.CensoredTrials, InactiveReads: slices.Clone(e.InactiveReads)}
	for _, t := range e.Trials {
		m.Trials = append(m.Trials, TrialSummary{
			TrialID: t.TrialID, Slot: t.Slot, Noisy: t.Noisy, Assigned: t.Assigned, Valid: t.Valid,
			Censored: t.Censored, PinInput: t.PinInput, AdmissionLiveDigest: t.AdmissionLiveDigest,
		})
	}
	return m
}

// evidence restores what Complete and SelectPin read; smoke and fatal runs are never summarized.
func (m MinorSummary) evidence(minor string) Evidence {
	e := Evidence{Minor: minor, Digests: m.Digests, Modules: m.Modules, Shapes: m.Shapes,
		InvalidTrials: m.InvalidTrials, CensoredTrials: m.CensoredTrials, InactiveReads: slices.Clone(m.InactiveReads)}
	for _, t := range m.Trials {
		e.Trials = append(e.Trials, TrialRecord{
			TrialID: t.TrialID, Slot: t.Slot, Noisy: t.Noisy, Assigned: t.Assigned, Valid: t.Valid,
			Censored: t.Censored, PinInput: t.PinInput, AdmissionLiveDigest: t.AdmissionLiveDigest,
		})
	}
	return e
}

// Pins renders the tree digests under their pins.yaml keys.
func (d Digests) Pins() map[string]string {
	return map[string]string{
		"admissionInventoryDigest": d.AdmissionInventory, "controllerWriteInventoryDigest": d.ControllerWriteInventory,
		"clientGoModuleContentDigest": d.ClientGoContent, "clientGoWriteSurfaceDigest": d.ClientGoWriteSurface,
		"controllerRuntimeModuleContentDigest": d.ControllerRuntimeContent, "apiServerModuleContentDigest": d.APIServerContent,
		"settleMeasurementOracleDigest": d.SettleMeasurementOracle,
	}
}

func canonicalWholeSeconds(value time.Duration) string {
	return fmt.Sprintf("%ds", int64(value/time.Second))
}

// NewBundle assembles the tracked evidence of a selected pin.
func NewBundle(selected, previous time.Duration, provenance PreviousEvidence, minors map[string]MinorSummary) Bundle {
	return Bundle{SchemaVersion: BundleSchemaVersion, Selected: canonicalWholeSeconds(selected), Previous: canonicalWholeSeconds(previous), PreviousEvidence: provenance, Minors: minors}
}

// BundleDir holds tracked evidence, relative to the repository root.
const BundleDir = "controller/kindharness/config/evidence"

// BundleName is content addressed, so an edited bundle no longer loads.
func BundleName(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "settle-evidence-" + hex.EncodeToString(sum[:])[:12] + ".json"
}

// LoadBundle reads the tracked evidence a pin names.
func LoadBundle(root, reference string) (Bundle, error) {
	bundle, _, err := loadBundleBytes(root, reference)
	return bundle, err
}
