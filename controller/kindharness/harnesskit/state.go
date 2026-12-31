// Package harnesskit holds the state, process and cluster plumbing shared by harnessctl
// and the kind suites.
package harnesskit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Phase keys of the state file.
const (
	PhaseNetworkCreated     = "network-created"
	PhaseClusterCreated     = "cluster-created"
	PhaseImagesLoaded       = "images-loaded"
	PhaseInstalled          = "installed"
	PhaseBehavioralComplete = "behavioral-complete"
	PhaseCaptureComplete    = "capture-complete"
	PhaseCleaned            = "cleaned"
)

// ClusterPrefix starts every harness cluster and network name.
const ClusterPrefix = "kimera-it-"

var clusterName = regexp.MustCompile(`^kimera-it-[0-9a-f]{8}$`)

// RuntimeBase is the runtime root below the repository root.
const RuntimeBase = "tmp/kind-harness-runtime"

// Image records one locally built image and its per-node digest reference.
type Image struct {
	Ref       string `json:"ref"`
	DigestRef string `json:"digestRef"`
	Digest    string `json:"digest"`
	Platform  string `json:"platform"`
}

// HarnessPod is one harness-started pod of the zero-registry-egress membership.
type HarnessPod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Role      string `json:"role"`
}

// TokenMetadata is the nonsecret record of the scaffolding token.
type TokenMetadata struct {
	ExpiresAt     string `json:"expiresAt"`
	SuiteDeadline string `json:"suiteDeadline"`
	SHA256        string `json:"sha256"`
}

// ActivationToken is the nonsecret record of an in-memory activation token.
type ActivationToken struct {
	Purpose   string `json:"purpose"`
	ExpiresAt string `json:"expiresAt"`
	SHA256    string `json:"sha256"`
}

// State is <runtime>/state.json, the reaper's and sweep's complete knowledge source.
type State struct {
	ClusterName                            string            `json:"clusterName"`
	KubernetesVersion                      string            `json:"kubernetesVersion"`
	KindVersion                            string            `json:"kindVersion"`
	NodeImage                              string            `json:"nodeImage"`
	UIDs                                   map[string]string `json:"uids,omitempty"`
	Images                                 map[string]Image  `json:"images,omitempty"`
	Phases                                 map[string]string `json:"phases"`
	InstallInventory                       json.RawMessage   `json:"installInventory,omitempty"`
	AdmissionInventory                     json.RawMessage   `json:"admissionInventory,omitempty"`
	AdmissionInventoryDigest               string            `json:"admissionInventoryDigest,omitempty"`
	ControllerWriteInventoryDigest         string            `json:"controllerWriteInventoryDigest,omitempty"`
	OperatorDeploymentCredentialProjection json.RawMessage   `json:"operatorDeploymentCredentialProjection,omitempty"`
	ClientGoModuleResolution               json.RawMessage   `json:"clientGoModuleResolution,omitempty"`
	ClientGoWriteSurfaceDigest             string            `json:"clientGoWriteSurfaceDigest,omitempty"`
	ControllerRuntimeModuleResolution      json.RawMessage   `json:"controllerRuntimeModuleResolution,omitempty"`
	ControllerRuntimeModuleContentDigest   string            `json:"controllerRuntimeModuleContentDigest,omitempty"`
	APIServerModuleResolution              json.RawMessage   `json:"apiServerModuleResolution,omitempty"`
	APIServerModuleContentDigest           string            `json:"apiServerModuleContentDigest,omitempty"`
	AdmissionLiveInventoryDigest           string            `json:"admissionLiveInventoryDigest,omitempty"`
	Discovery                              json.RawMessage   `json:"discovery,omitempty"`
	OperatorImage                          string            `json:"operatorImage,omitempty"`
	ControllerTokenMetadata                *TokenMetadata    `json:"controllerTokenMetadata,omitempty"`
	ActivationTokenMetadata                []ActivationToken `json:"activationTokenMetadata,omitempty"`
	HarnessPods                            []HarnessPod      `json:"harnessPods,omitempty"`
	AuditEvidenceWindowStart               string            `json:"auditEvidenceWindowStart,omitempty"`
	AuditHealth                            json.RawMessage   `json:"auditHealth,omitempty"`
}

// Mark sets a phase once; phase markers are monotonic.
func (s *State) Mark(phase string) {
	if s.Phases == nil {
		s.Phases = map[string]string{}
	}
	if _, ok := s.Phases[phase]; !ok {
		s.Phases[phase] = time.Now().UTC().Format(time.RFC3339)
	}
}

var snapshotKeys = []string{"clusterName", "kubernetesVersion", "kindVersion", "nodeImage", "uids", "images", "phases", "installInventory", "admissionInventory", "admissionInventoryDigest", "controllerWriteInventoryDigest", "operatorDeploymentCredentialProjection", "clientGoModuleResolution", "clientGoWriteSurfaceDigest", "controllerRuntimeModuleResolution", "controllerRuntimeModuleContentDigest", "apiServerModuleResolution", "apiServerModuleContentDigest", "admissionLiveInventoryDigest", "discovery", "operatorImage", "controllerTokenMetadata", "activationTokenMetadata", "harnessPods", "auditEvidenceWindowStart", "auditHealth"}

var droppedKeys = []string{}

var forbiddenKeys = []string{"token", "kubeconfig", "signingKey", "privateKey", "password"}

// Snapshot builds the allowlisted evidence projection of the state.
func Snapshot(state *State) ([]byte, error) {
	encoded, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("encode state: %w", err)
	}
	var full map[string]any
	if err := json.Unmarshal(encoded, &full); err != nil {
		return nil, fmt.Errorf("decode state: %w", err)
	}
	out := map[string]any{}
	for key, value := range full {
		if slices.Contains(droppedKeys, key) {
			continue
		}
		if !slices.Contains(snapshotKeys, key) {
			return nil, fmt.Errorf("unclassified state key %q", key)
		}
		out[key] = value
	}
	if key := credentialKey(out); key != "" {
		return nil, fmt.Errorf("credential-shaped key %q in state", key)
	}
	return json.MarshalIndent(out, "", "  ")
}

func credentialKey(value any) string {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if slices.Contains(forbiddenKeys, key) {
				return key
			}
			if found := credentialKey(child); found != "" {
				return found
			}
		}
	case []any:
		for _, child := range typed {
			if found := credentialKey(child); found != "" {
				return found
			}
		}
	}
	return ""
}

// Runtime is one cluster's runtime directory.
type Runtime struct{ Dir string }

// RuntimeFor returns the runtime directory of a cluster below the repository root.
func RuntimeFor(root, name string) Runtime {
	return Runtime{Dir: filepath.Join(root, RuntimeBase, name)}
}

// StatePath is the state file.
func (r Runtime) StatePath() string { return filepath.Join(r.Dir, "state.json") }

// Artifacts is the only tree CI uploads.
func (r Runtime) Artifacts() string { return filepath.Join(r.Dir, "artifacts") }

// Kubeconfig is the dedicated cluster-admin kubeconfig.
func (r Runtime) Kubeconfig() string { return filepath.Join(r.Dir, "kubeconfig") }

// Artifact returns a path below Artifacts.
func (r Runtime) Artifact(name ...string) string {
	return filepath.Join(append([]string{r.Artifacts()}, name...)...)
}

// LoadState decodes the state file and rejects unknown keys.
func (r Runtime) LoadState() (*State, error) {
	raw, err := os.ReadFile(r.StatePath())
	if err != nil {
		return nil, fmt.Errorf("read state: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	state := &State{}
	if err := decoder.Decode(state); err != nil {
		return nil, fmt.Errorf("decode state %s: %w", r.StatePath(), err)
	}
	if state.Phases == nil {
		state.Phases = map[string]string{}
	}
	return state, nil
}

// SaveState replaces the state file atomically.
func (r Runtime) SaveState(state *State) error {
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	return WriteFileAtomic(r.StatePath(), encoded)
}

// UpdateState applies one mutation under the runtime lock.
func (r Runtime) UpdateState(mutate func(*State) error) error {
	unlock, err := r.Lock("state")
	if err != nil {
		return err
	}
	defer unlock()
	state, err := r.LoadState()
	if err != nil {
		return err
	}
	if err := mutate(state); err != nil {
		return err
	}
	return r.SaveState(state)
}

// Lock takes an exclusive advisory lock scoped to this runtime.
func (r Runtime) Lock(name string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(r.Dir, "."+name+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock: %w", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		return nil, errors.Join(fmt.Errorf("lock %s: %w", name, err), file.Close())
	}
	return func() { _ = file.Close() }, nil // closing releases the lock
}

// WriteFileAtomic writes mode 0600 through temp, fsync, rename and directory fsync.
func WriteFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(temp.Name()))
		}
	}()
	_, writeErr := temp.Write(data)
	if err := errors.Join(writeErr, temp.Sync(), temp.Close()); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(temp.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	handle, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open state directory: %w", err)
	}
	if err := errors.Join(handle.Sync(), handle.Close()); err != nil {
		return fmt.Errorf("sync state directory: %w", err)
	}
	return nil
}

// ResolveCluster picks the flag, then CLUSTER, then the single live runtime.
func ResolveCluster(root, flag, env string) (string, error) {
	for _, explicit := range []string{flag, env} {
		if explicit == "" {
			continue
		}
		if !clusterName.MatchString(explicit) {
			return "", fmt.Errorf("cluster %q is not a harness cluster name", explicit)
		}
		return explicit, nil
	}
	entries, err := os.ReadDir(filepath.Join(root, RuntimeBase))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("list runtimes: %w", err)
	}
	live := []string{}
	for _, entry := range entries {
		if !clusterName.MatchString(entry.Name()) {
			continue
		}
		state, err := RuntimeFor(root, entry.Name()).LoadState()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if _, cleaned := state.Phases[PhaseCleaned]; !cleaned {
			live = append(live, state.ClusterName)
		}
	}
	switch len(live) {
	case 0:
		return "", errors.New("no live harness cluster")
	case 1:
		return live[0], nil
	}
	return "", fmt.Errorf("several live harness clusters %v: set CLUSTER", live)
}
