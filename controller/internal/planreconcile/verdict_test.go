package planreconcile

import (
	"slices"
	"testing"

	v1alpha1 "github.com/dynatrace-oss/kimera/controller/api/remediation/v1alpha1"
)

var allBaselines = []v1alpha1.BaselineName{
	v1alpha1.BaselineServiceHealth,
	v1alpha1.BaselineTopology,
	v1alpha1.BaselineReachability,
	v1alpha1.BaselineTelemetryCoverage,
	v1alpha1.BaselineKubernetesBaseline,
}

var requiredAll = []string{
	"service-health", "topology", "reachability", "telemetry-coverage", "kubernetes-baseline",
}

func healthMap(healthy bool) map[v1alpha1.BaselineName]bool {
	m := make(map[v1alpha1.BaselineName]bool, len(allBaselines))
	for _, b := range allBaselines {
		m[b] = healthy
	}
	return m
}

// observe builds an Observation where every baseline in health is covered.
func observe(finding bool, health map[v1alpha1.BaselineName]bool) Observation {
	cov := make(map[v1alpha1.BaselineName]bool, len(health))
	for b := range health {
		cov[b] = true
	}
	return Observation{FindingPresent: finding, Health: health, Coverage: cov}
}

func TestVerdictRegressionOutranksFindingGone(t *testing.T) {
	before := observe(true, healthMap(true))
	after := observe(false, healthMap(true))
	after.Health[v1alpha1.BaselineTopology] = false

	got, missing := Verdict(before, after, requiredAll)
	if got != v1alpha1.RemediationRegressed {
		t.Fatalf("verdict = %s, want %s", got, v1alpha1.RemediationRegressed)
	}
	if missing != nil {
		t.Fatalf("missing = %v, want nil", missing)
	}
}

func TestVerdictMissingCoverageIsInconclusive(t *testing.T) {
	tests := []struct {
		name  string
		after func(o *Observation)
		want  []string
	}{
		{
			name:  "coverage flag false",
			after: func(o *Observation) { o.Coverage[v1alpha1.BaselineReachability] = false },
			want:  []string{"reachability"},
		},
		{
			name:  "health unknown",
			after: func(o *Observation) { delete(o.Health, v1alpha1.BaselineTelemetryCoverage) },
			want:  []string{"telemetry-coverage"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := observe(true, healthMap(true))
			after := observe(false, healthMap(true))
			tt.after(&after)

			got, missing := Verdict(before, after, requiredAll)
			if got != v1alpha1.RemediationInconclusive {
				t.Fatalf("verdict = %s, want %s", got, v1alpha1.RemediationInconclusive)
			}
			if !slices.Equal(missing, tt.want) {
				t.Fatalf("missing = %v, want %v", missing, tt.want)
			}
		})
	}
}

func TestVerdictFalcoNotRequired(t *testing.T) {
	// No falco reading exists and falco is not a required baseline: verdict is still VERIFIED.
	before := observe(true, healthMap(true))
	after := observe(false, healthMap(true))

	got, missing := Verdict(before, after, requiredAll)
	if got != v1alpha1.RemediationVerified {
		t.Fatalf("verdict = %s, want %s", got, v1alpha1.RemediationVerified)
	}
	if missing != nil {
		t.Fatalf("missing = %v, want nil", missing)
	}
}

func TestVerdictTable(t *testing.T) {
	healthyBefore := observe(true, healthMap(true))

	unhealthyTopology := healthMap(true)
	unhealthyTopology[v1alpha1.BaselineTopology] = false

	tests := []struct {
		name   string
		before Observation
		after  Observation
		want   v1alpha1.RemediationResult
	}{
		{
			name:   "finding present with healthy baselines is ineffective",
			before: healthyBefore,
			after:  observe(true, healthMap(true)),
			want:   v1alpha1.RemediationIneffective,
		},
		{
			name:   "finding gone with healthy covered baselines is verified",
			before: healthyBefore,
			after:  observe(false, healthMap(true)),
			want:   v1alpha1.RemediationVerified,
		},
		{
			name:   "unhealthy without regression needs review",
			before: observe(false, unhealthyTopology),
			after:  observe(false, unhealthyTopology),
			want:   v1alpha1.RemediationNeedsReview,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := Verdict(tt.before, tt.after, requiredAll)
			if got != tt.want {
				t.Fatalf("verdict = %s, want %s", got, tt.want)
			}
		})
	}
}
