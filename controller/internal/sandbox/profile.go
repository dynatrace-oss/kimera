// Package sandbox defines the execution profiles and egress destinations that runner jobs accept.
package sandbox

import (
	"errors"
	"path"
	"slices"
)

// ExecutorClass selects how a run reaches the cluster.
type ExecutorClass string

const (
	// ExecutorTypedAPI mutates or reads through typed Kubernetes API calls and runs no entrypoint.
	ExecutorTypedAPI ExecutorClass = "typed-api"
	// ExecutorFixedProbe runs a purpose-built probe image from a fixed entrypoint.
	ExecutorFixedProbe ExecutorClass = "fixed-probe"
)

// ProbeEntrypoint names a fixed entrypoint. Names resolve only through the closed table.
type ProbeEntrypoint string

// probeEntrypoints is the closed entrypoint table. New entries are added here only.
var probeEntrypoints = map[ProbeEntrypoint][]string{
	"probe":        {"/probe"},
	"kimera-probe": {"/kimera-probe"},
}

// Profile is the only execution description a runner job accepts.
type Profile struct {
	Class          ExecutorClass
	Entrypoint     ProbeEntrypoint
	WritablePaths  []string
	TimeoutSeconds int64
	NeedsToken     bool
}

// Argv returns the fixed entrypoint argv, or nil for an executor without one.
func (p Profile) Argv() []string {
	return slices.Clone(probeEntrypoints[p.Entrypoint])
}

// Validate reports whether the profile is a closed, bounded execution description.
func (p Profile) Validate() error {
	switch p.Class {
	case ExecutorTypedAPI:
		if p.Entrypoint != "" {
			return errors.New("sandbox profile: typed-api executor takes no entrypoint")
		}
	case ExecutorFixedProbe:
		if _, ok := probeEntrypoints[p.Entrypoint]; !ok {
			return errors.New("sandbox profile: entrypoint is not in the closed table")
		}
	default:
		return errors.New("sandbox profile: unknown executor class")
	}
	if p.TimeoutSeconds <= 0 {
		return errors.New("sandbox profile: timeout must be positive")
	}
	for _, dir := range p.WritablePaths {
		if !path.IsAbs(dir) || path.Clean(dir) == "/" {
			return errors.New("sandbox profile: writable path must be an absolute non-root path")
		}
	}
	return nil
}
