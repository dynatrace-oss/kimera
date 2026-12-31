package runplan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

// RenderedPlanDigest hashes the plan-step digests in slice order under a versioned domain.
// Each step digest already binds its ordinal, so reordering changes the result.
func RenderedPlanDigest(bound []BoundInvocation) (string, error) {
	if len(bound) == 0 {
		return "", fmt.Errorf("rendered plan digest: plan has no steps")
	}
	steps := make([]string, 0, len(bound))
	for _, invocation := range bound {
		if invocation.PlanStepDigest == "" {
			return "", fmt.Errorf("rendered plan digest: step %d lacks a plan-step digest", invocation.Ordinal)
		}
		steps = append(steps, invocation.PlanStepDigest)
	}
	encoded, err := json.Marshal(struct {
		Version string   `json:"version"`
		Steps   []string `json:"steps"`
	}{Version: "rendered-plan/v1", Steps: steps})
	if err != nil {
		return "", fmt.Errorf("encode rendered plan: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}
