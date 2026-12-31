package settle

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// FileEntry is one manifest file record in canonical file-set form.
type FileEntry struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"sizeBytes"`
}

// ValidateFileSetPath enforces the portable relative-path input contract.
func ValidateFileSetPath(value string) error {
	switch {
	case value == "":
		return fmt.Errorf("file-set path is empty")
	case !utf8.ValidString(value):
		return fmt.Errorf("file-set path %q is not valid UTF-8", value)
	case path.IsAbs(value):
		return fmt.Errorf("file-set path %q is absolute", value)
	case strings.ContainsRune(value, '\\'):
		return fmt.Errorf("file-set path %q contains a backslash", value)
	}
	for _, r := range value {
		if r <= 0x1f || r == 0x7f {
			return fmt.Errorf("file-set path %q contains a control character", value)
		}
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("file-set path %q contains an empty, dot or dot-dot segment", value)
		}
	}
	return nil
}

func validSHA256Hex(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// CanonicalFileEntries validates, deduplicates and byte-wise sorts file entries.
func CanonicalFileEntries(entries []FileEntry) ([]FileEntry, error) {
	out := slices.Clone(entries)
	seen := map[string]bool{}
	for _, entry := range out {
		if err := ValidateFileSetPath(entry.Path); err != nil {
			return nil, err
		}
		if seen[entry.Path] {
			return nil, fmt.Errorf("duplicate file-set path %q", entry.Path)
		}
		seen[entry.Path] = true
		if !validSHA256Hex(entry.SHA256) {
			return nil, fmt.Errorf("file-set path %q has malformed sha256 %q", entry.Path, entry.SHA256)
		}
		if entry.SizeBytes < 0 {
			return nil, fmt.Errorf("file-set path %q has negative size %d", entry.Path, entry.SizeBytes)
		}
	}
	slices.SortFunc(out, func(a, b FileEntry) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

// FileSetDigest hashes the canonical text encoding of a file set.
func FileSetDigest(entries []FileEntry) (string, error) {
	canonical, err := CanonicalFileEntries(entries)
	if err != nil {
		return "", err
	}
	var encoded bytes.Buffer
	for _, entry := range canonical {
		if _, err := fmt.Fprintf(&encoded, "%s %d %s\n", entry.SHA256, entry.SizeBytes, entry.Path); err != nil {
			return "", fmt.Errorf("encode file-set digest input: %w", err)
		}
	}
	sum := sha256.Sum256(encoded.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

// HashRegularFile reads one regular file below root into a file-set entry.
func HashRegularFile(root, relative string) (FileEntry, error) {
	if err := ValidateFileSetPath(relative); err != nil {
		return FileEntry{}, err
	}
	full := filepath.Join(root, filepath.FromSlash(relative))
	info, err := os.Lstat(full)
	if err != nil {
		return FileEntry{}, fmt.Errorf("stat file-set input %s: %w", relative, err)
	}
	if !info.Mode().IsRegular() {
		return FileEntry{}, fmt.Errorf("file-set input %s is not a regular file", relative)
	}
	file, err := os.Open(full)
	if err != nil {
		return FileEntry{}, fmt.Errorf("open file-set input %s: %w", relative, err)
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return FileEntry{}, fmt.Errorf("read file-set input %s: %w", relative, err)
	}
	return FileEntry{Path: relative, SHA256: hex.EncodeToString(hash.Sum(nil)), SizeBytes: size}, nil
}
