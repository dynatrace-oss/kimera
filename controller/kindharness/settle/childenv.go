package settle

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// ChildEnvRecord is the recorded probe-child environment; a valid one is two empty arrays.
type ChildEnvRecord struct {
	ChildEnvKeys       []string `json:"childEnvKeys"`
	KubeFeatureEnvKeys []string `json:"kubeFeatureEnvKeys"`
}

// PreflightEnv fails when the probe child holds any environment key.
func PreflightEnv(environ []string) (ChildEnvRecord, error) {
	record := ChildEnvRecord{ChildEnvKeys: []string{}, KubeFeatureEnvKeys: []string{}}
	for _, entry := range environ {
		key, _, _ := strings.Cut(entry, "=")
		record.ChildEnvKeys = append(record.ChildEnvKeys, key)
		if strings.HasPrefix(key, "KUBE_FEATURE_") {
			record.KubeFeatureEnvKeys = append(record.KubeFeatureEnvKeys, key)
		}
	}
	if len(record.ChildEnvKeys) != 0 {
		return record, fmt.Errorf("probe child environment is not empty: %v", record.ChildEnvKeys)
	}
	return record, nil
}

// ProbeCommand builds a child with an exactly empty, never inherited, environment.
func ProbeCommand(executable string, args ...string) *exec.Cmd {
	// The parent ends the child with SIGKILL itself, so no context cancels it.
	cmd := exec.CommandContext(context.Background(), executable, args...)
	cmd.Env = []string{}
	return cmd
}
