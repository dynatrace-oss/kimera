package harnesskit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Capture is the hash and mtime of one default-loading kubeconfig path; never its content.
type Capture struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	SHA256 string `json:"sha256,omitempty"`
	MTime  string `json:"mtime,omitempty"`
}

// KubeconfigEvidence is artifacts/kubeconfig-evidence.json.
type KubeconfigEvidence struct {
	Paths        []string  `json:"paths"`
	BeforeCreate []Capture `json:"beforeCreate"`
	AfterCreate  []Capture `json:"afterCreate,omitempty"`
	AfterDelete  []Capture `json:"afterDelete,omitempty"`
}

// KubeconfigPaths lists the HOME default and every KUBECONFIG entry as default loading does.
func KubeconfigPaths(home, list, cwd string) []string {
	paths := []string{}
	if home != "" {
		paths = append(paths, filepath.Join(home, ".kube", "config"))
	}
	for _, entry := range filepath.SplitList(list) {
		if entry == "" {
			continue
		}
		if !filepath.IsAbs(entry) {
			entry = filepath.Join(cwd, entry)
		}
		if !slices.Contains(paths, entry) {
			paths = append(paths, entry)
		}
	}
	return paths
}

// CaptureFiles hashes each path.
func CaptureFiles(paths []string) ([]Capture, error) {
	out := make([]Capture, 0, len(paths))
	for _, path := range paths {
		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			out = append(out, Capture{Path: path})
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stat kubeconfig: %w", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("hash kubeconfig: %w", err)
		}
		sum := sha256.Sum256(data)
		out = append(out, Capture{Path: path, Exists: true, SHA256: hex.EncodeToString(sum[:]), MTime: info.ModTime().UTC().Format("2006-01-02T15:04:05.000000000Z")})
	}
	return out, nil
}

// CompareCaptures fails on any change of existence, content or mtime.
func CompareCaptures(before, after []Capture) error {
	if slices.Equal(before, after) {
		return nil
	}
	changed := []string{}
	for i := range max(len(before), len(after)) {
		if i >= len(before) || i >= len(after) || before[i] != after[i] {
			changed = append(changed, fmt.Sprint(i))
		}
	}
	return fmt.Errorf("default kubeconfig paths changed at index %s", strings.Join(changed, ","))
}

// ChildEnv drops inherited cluster selection and pins the runtime kubeconfig and network.
func ChildEnv(env []string, kubeconfig, network string) []string {
	out := []string{}
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if key == "KUBECONFIG" || strings.HasPrefix(key, "KUBERNETES_") || strings.HasPrefix(key, "KIND_") {
			continue
		}
		out = append(out, entry)
	}
	return append(out, "KUBECONFIG="+kubeconfig, "KIND_EXPERIMENTAL_DOCKER_NETWORK="+network)
}
