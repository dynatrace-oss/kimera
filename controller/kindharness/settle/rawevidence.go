package settle

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// RawEvidenceManifestSchemaVersion is the per-minor raw-evidence manifest schema.
const RawEvidenceManifestSchemaVersion = "kimera-kindharness/settle-raw-evidence-manifest/v1"

// EvidenceManifestName is the fixed raw-evidence manifest filename.
const EvidenceManifestName = "evidence-manifest.json"

// RawEvidenceManifest is evidence-manifest.json in one per-minor evidence root.
type RawEvidenceManifest struct {
	SchemaVersion   string      `json:"schemaVersion"`
	KubernetesMinor string      `json:"kubernetesMinor"`
	FileSetSHA256   string      `json:"fileSetSHA256"`
	Files           []FileEntry `json:"files"`
}

func resolveEvidenceRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve evidence root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve evidence root: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat evidence root: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("evidence root %s is not a directory", resolved)
	}
	return resolved, nil
}

func scanEvidenceDirectory(root, relative string, entries *[]FileEntry) error {
	full := root
	if relative != "." {
		full = filepath.Join(root, filepath.FromSlash(relative))
	}
	children, err := os.ReadDir(full)
	if err != nil {
		return fmt.Errorf("scan evidence directory %s: %w", relative, err)
	}
	if len(children) == 0 {
		return fmt.Errorf("evidence directory %s is empty", relative)
	}
	for _, child := range children {
		childRelative := child.Name()
		if relative != "." {
			childRelative = relative + "/" + child.Name()
		}
		if relative == "." && childRelative == EvidenceManifestName {
			continue
		}
		if child.IsDir() {
			if err := scanEvidenceDirectory(root, childRelative, entries); err != nil {
				return err
			}
			continue
		}
		if !child.Type().IsRegular() {
			return fmt.Errorf("evidence input %s is not a regular file", childRelative)
		}
		entry, err := HashRegularFile(root, childRelative)
		if err != nil {
			return err
		}
		*entries = append(*entries, entry)
	}
	return nil
}

func scanEvidenceFiles(root string) ([]FileEntry, error) {
	entries := []FileEntry{}
	if err := scanEvidenceDirectory(root, ".", &entries); err != nil {
		return nil, err
	}
	return CanonicalFileEntries(entries)
}

// WriteEvidenceManifest hashes one evidence root, writes its manifest and byte-validates the result.
func WriteEvidenceManifest(root, minor string) (RawEvidenceManifest, error) {
	resolved, err := resolveEvidenceRoot(root)
	if err != nil {
		return RawEvidenceManifest{}, err
	}
	files, err := scanEvidenceFiles(resolved)
	if err != nil {
		return RawEvidenceManifest{}, err
	}
	digest, err := FileSetDigest(files)
	if err != nil {
		return RawEvidenceManifest{}, err
	}
	manifest := RawEvidenceManifest{SchemaVersion: RawEvidenceManifestSchemaVersion, KubernetesMinor: minor, FileSetSHA256: digest, Files: files}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return RawEvidenceManifest{}, fmt.Errorf("encode evidence manifest: %w", err)
	}
	if err := harnesskit.WriteFileAtomic(filepath.Join(resolved, EvidenceManifestName), encoded); err != nil {
		return RawEvidenceManifest{}, err
	}
	return validateEvidenceManifest(resolved, minor, false)
}

func validateEvidenceManifest(root, minor string, requireTrials bool) (RawEvidenceManifest, error) {
	resolved, err := resolveEvidenceRoot(root)
	if err != nil {
		return RawEvidenceManifest{}, err
	}
	manifestPath := filepath.Join(resolved, EvidenceManifestName)
	info, err := os.Lstat(manifestPath)
	if err != nil {
		return RawEvidenceManifest{}, fmt.Errorf("stat evidence manifest: %w", err)
	}
	if !info.Mode().IsRegular() {
		return RawEvidenceManifest{}, fmt.Errorf("evidence manifest is not a regular file")
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return RawEvidenceManifest{}, fmt.Errorf("read evidence manifest: %w", err)
	}
	var manifest RawEvidenceManifest
	if err := DecodeStrictJSON(raw, &manifest); err != nil {
		return RawEvidenceManifest{}, fmt.Errorf("decode evidence manifest: %w", err)
	}
	if manifest.SchemaVersion != RawEvidenceManifestSchemaVersion {
		return RawEvidenceManifest{}, fmt.Errorf("evidence manifest schema %q", manifest.SchemaVersion)
	}
	if manifest.KubernetesMinor != minor {
		return RawEvidenceManifest{}, fmt.Errorf("evidence manifest minor %q, want %q", manifest.KubernetesMinor, minor)
	}
	canonical, err := CanonicalFileEntries(manifest.Files)
	if err != nil {
		return RawEvidenceManifest{}, err
	}
	if !slices.Equal(canonical, manifest.Files) {
		return RawEvidenceManifest{}, fmt.Errorf("evidence manifest files are not in canonical order")
	}
	digest, err := FileSetDigest(manifest.Files)
	if err != nil {
		return RawEvidenceManifest{}, err
	}
	if manifest.FileSetSHA256 != digest {
		return RawEvidenceManifest{}, fmt.Errorf("evidence manifest file-set digest %s, recomputed %s", manifest.FileSetSHA256, digest)
	}
	scanned, err := scanEvidenceFiles(resolved)
	if err != nil {
		return RawEvidenceManifest{}, err
	}
	if !slices.Equal(scanned, manifest.Files) {
		return RawEvidenceManifest{}, fmt.Errorf("evidence manifest file set does not match the directory bytes")
	}
	if requireTrials {
		trials, err := os.Lstat(filepath.Join(resolved, "trials"))
		if err != nil {
			return RawEvidenceManifest{}, fmt.Errorf("stat trials directory: %w", err)
		}
		if !trials.IsDir() {
			return RawEvidenceManifest{}, fmt.Errorf("trials is not a directory")
		}
	}
	return manifest, nil
}

// ValidateEvidenceManifest performs fan-in byte verification of one evidence root.
func ValidateEvidenceManifest(root, minor string) (RawEvidenceManifest, error) {
	return validateEvidenceManifest(root, minor, true)
}
