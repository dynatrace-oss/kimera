package harnesskit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// Alive reports whether a process exists.
func Alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// Reap waits for the supervising process to die and then runs the verified clean unless the
// runtime is already cleaned.
func Reap(ctx context.Context, rt Runtime, pid int, interval time.Duration, alive func(int) bool, clean func(context.Context) error) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for alive(pid) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	detected := time.Now().UTC()
	state, err := rt.LoadState()
	if err != nil {
		return err
	}
	if _, cleaned := state.Phases[PhaseCleaned]; cleaned {
		return nil
	}
	cleanErr := clean(ctx)
	evidence := map[string]any{"cluster": state.ClusterName, "supervisorPID": pid, "detectedAt": detected, "finishedAt": time.Now().UTC(), "error": ""}
	if cleanErr != nil {
		evidence["error"] = cleanErr.Error()
	}
	encoded, err := json.MarshalIndent(evidence, "", "  ")
	if err != nil {
		return fmt.Errorf("encode reaper evidence: %w", err)
	}
	if err := os.MkdirAll(rt.Artifacts(), 0o700); err != nil {
		return fmt.Errorf("create artifacts: %w", err)
	}
	return errors.Join(cleanErr, WriteFileAtomic(rt.Artifact("reaper-evidence.json"), encoded))
}
