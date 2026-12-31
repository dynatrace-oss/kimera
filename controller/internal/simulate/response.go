// Package simulate reports what a bound operation plan would do before anyone approves it.
// It is pure: no clock, no I/O, no cluster access.
package simulate

import (
	"encoding/json"
	"fmt"

	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

// Response is the pre-approval report for one bound plan. Every slice is sorted and non-nil.
type Response struct {
	Verbs               []operations.VerbRow         `json:"verbs"`
	Targets             []operations.CanonicalTarget `json:"targets"`
	Namespaces          []string                     `json:"namespaces"`
	ObjectCount         int                          `json:"object_count"`
	MutationCount       int                          `json:"mutation_count"`
	RequiredPrivileges  []runplan.AccessRow          `json:"required_privileges"`
	ProviderQueries     []string                     `json:"provider_queries"`
	DurationSeconds     int                          `json:"duration_seconds"`
	CleanupMethods      []string                     `json:"cleanup_methods"`
	IrreversibleEffects []string                     `json:"irreversible_effects"`
	PlanDigest          string                       `json:"plan_digest"`
}

// Canonical returns deterministic JSON: the struct fixes field order and Simulate sorts every slice.
func (r Response) Canonical() ([]byte, error) {
	encoded, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("encode simulation response: %w", err)
	}
	return encoded, nil
}
