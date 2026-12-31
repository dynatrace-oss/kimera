package runplan

import (
	"fmt"
	"testing"
)

func plandigestFixture(count int) []BoundInvocation {
	bound := make([]BoundInvocation, 0, count)
	for i := range count {
		bound = append(bound, BoundInvocation{Ordinal: i, PlanStepDigest: fmt.Sprintf("step-%d", i)})
	}
	return bound
}

func TestRenderedPlanDigestChangesOnAnyStep(t *testing.T) {
	bound := plandigestFixture(3)
	base, err := RenderedPlanDigest(bound)
	if err != nil {
		t.Fatalf("RenderedPlanDigest: %v", err)
	}
	for i := range bound {
		mutated := plandigestFixture(3)
		mutated[i].PlanStepDigest = "altered"
		got, err := RenderedPlanDigest(mutated)
		if err != nil {
			t.Fatalf("RenderedPlanDigest with step %d altered: %v", i, err)
		}
		if got == base {
			t.Errorf("digest unchanged when step %d altered", i)
		}
	}
}

func TestRenderedPlanDigestOrderSensitive(t *testing.T) {
	bound := plandigestFixture(2)
	base, err := RenderedPlanDigest(bound)
	if err != nil {
		t.Fatalf("RenderedPlanDigest: %v", err)
	}
	swapped := []BoundInvocation{bound[1], bound[0]}
	got, err := RenderedPlanDigest(swapped)
	if err != nil {
		t.Fatalf("RenderedPlanDigest swapped: %v", err)
	}
	if got == base {
		t.Error("digest unchanged when step order swapped")
	}
}

func TestRenderedPlanDigestRejectsInvalidPlans(t *testing.T) {
	missingDigest := plandigestFixture(2)
	missingDigest[1].PlanStepDigest = ""
	tests := []struct {
		name  string
		bound []BoundInvocation
	}{
		{name: "empty plan", bound: nil},
		{name: "empty step digest", bound: missingDigest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := RenderedPlanDigest(tt.bound); err == nil {
				t.Error("expected error")
			}
		})
	}
}
