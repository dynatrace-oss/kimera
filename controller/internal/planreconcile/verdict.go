// Package planreconcile holds the pure decision logic of the RemediationPlan lifecycle.
package planreconcile

import (
	v1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
)

// Observation is one reading of the target. An absent Health or Coverage key means the
// baseline was not observed, which counts as missing coverage.
type Observation struct {
	FindingPresent bool
	Health         map[v1alpha1.BaselineName]bool
	Coverage       map[v1alpha1.BaselineName]bool
}

// Verdict maps before and after observations to a RemediationResult. It returns the required
// baselines lacking coverage in either observation; before.FindingPresent is not read.
func Verdict(before, after Observation, required []string) (v1alpha1.RemediationResult, []string) {
	var missing []string
	regressed := false
	allHealthy := true
	for _, name := range required {
		b := v1alpha1.BaselineName(name)
		beforeHealthy, beforeSeen := read(before, b)
		afterHealthy, afterSeen := read(after, b)
		if !beforeSeen || !afterSeen {
			missing = append(missing, name)
			continue
		}
		if beforeHealthy && !afterHealthy {
			regressed = true
		}
		if !afterHealthy {
			allHealthy = false
		}
	}
	switch {
	case regressed:
		return v1alpha1.RemediationRegressed, nil
	case len(missing) > 0:
		return v1alpha1.RemediationInconclusive, missing
	case !allHealthy:
		// Unhealthy without regression cannot be attributed to the change: human review.
		return v1alpha1.RemediationNeedsReview, nil
	case after.FindingPresent:
		return v1alpha1.RemediationIneffective, nil
	default:
		return v1alpha1.RemediationVerified, nil
	}
}

// read reports the health of b and whether b is observed (health known and covered).
func read(o Observation, b v1alpha1.BaselineName) (healthy, seen bool) {
	healthy, seen = o.Health[b]
	return healthy, seen && o.Coverage[b]
}
