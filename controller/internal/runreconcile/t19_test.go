package runreconcile

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

// seedMRRRun prepares a ManualRecoveryRequired run whose interval gate is long past.
func seedMRRRun(t *testing.T, h *reconcileHarness, fact *validationv1alpha1.CleanupFailureFact) {
	t.Helper()
	h.run.Status.CleanupFailure = fact
	h.run.Status.Conditions = append(h.run.Status.Conditions, apicommon.Condition{
		Type:               ConditionCleanupVerified,
		Status:             apicommon.ConditionFalse,
		ObservedGeneration: h.run.Generation,
		LastTransitionTime: apicommon.Timestamp(metav1.NewTime(approvalTestNow.Add(-time.Hour)).Format(time.RFC3339)),
		Reason:             "CleanupProofRetryExhausted",
		Message:            "seeded",
	})
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
}

func unjournaledFact() *validationv1alpha1.CleanupFailureFact {
	return &validationv1alpha1.CleanupFailureFact{Class: "observation-undetermined", Reason: validationv1alpha1.CleanupFailureOperationOutputUnjournaled}
}

func retryExhaustedFact() *validationv1alpha1.CleanupFailureFact {
	return &validationv1alpha1.CleanupFailureFact{Class: "observation-undetermined", Reason: validationv1alpha1.CleanupFailureProofRetryExhausted}
}

func storedQuarantines(t *testing.T, h *reconcileHarness) []validationv1alpha1.TargetQuarantine {
	t.Helper()
	list := &validationv1alpha1.TargetQuarantineList{}
	if err := h.client.List(context.Background(), list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func TestT19UnjournaledReasonNeverResumes(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedMRRRun(t, h, unjournaledFact())
	for range 3 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("unjournaled run resumed automatically into %s", run.Status.Phase)
	}
	for _, condition := range run.Status.Conditions {
		if condition.Reason == recoveryResumedReason {
			t.Fatal("unjournaled run wrote the resume evidence")
		}
	}
}

func TestT19IntentReceiptNonemptyResultNeverResumes(t *testing.T) {
	// Rule 3 closes the first-passage freeze loophole: even when cleanupFailure froze an
	// ordinary uncertainty reason, the immutable nonempty intent result fails closed.
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedMRRRun(t, h, retryExhaustedFact())
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	h.run.Status.Receipts[0].Result = "operation-output-unjournaled"
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("token-bearing intent run resumed automatically into %s", run.Status.Phase)
	}
}

func TestT19IntentReceiptInconsistentNonemptyResultNeverResumes(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedMRRRun(t, h, retryExhaustedFact())
	seedReceipt(h, reconcilerOpUID1, operationDigestFor(t, h, "op_a"), validationv1alpha1.ReceiptStateIntentRecorded, "")
	h.run.Status.Receipts[0].Result = "opout-sha256:inconsistent-intent-evidence"
	if err := h.client.Status().Update(context.Background(), h.run); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("inconsistent nonempty intent result resumed into %s", run.Status.Phase)
	}
}

func TestT19OrdinaryStructuralReasonStillResumes(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedMRRRun(t, h, retryExhaustedFact())
	for range 2 {
		reconcileOnce(t, h)
	}
	run := storedRun(t, h)
	resumed := false
	for _, condition := range run.Status.Conditions {
		if condition.Reason == recoveryResumedReason {
			resumed = true
		}
	}
	if !resumed && run.Status.Phase == validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatal("ordinary structural reason lost the interval-gated T19 resume path")
	}
}

func TestT19IneligibleRunGetsNoTimedResumeRequeue(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedMRRRun(t, h, unjournaledFact())
	// The first pass may be consumed by the bounded upgrade migration; the evaluation pass
	// under test is the one after migration evidence is durable.
	reconcileOnce(t, h)
	result := reconcileOnce(t, h)
	if result.RequeueAfter != 0 || result.Requeue {
		t.Fatalf("ineligible unjournaled run received timed resume requeue %+v", result)
	}
}

func TestQuarantineRendersTypedCleanupFact(t *testing.T) {
	h := newReconcileHarness(t, validationv1alpha1.PhaseManualRecoveryRequired, "op_a")
	seedMRRRun(t, h, unjournaledFact())
	for range 2 {
		reconcileOnce(t, h)
	}
	quarantines := storedQuarantines(t, h)
	if len(quarantines) == 0 {
		t.Fatal("no quarantine objects assured")
	}
	for _, quarantine := range quarantines {
		if quarantine.Spec.FailureClass != "observation-undetermined" {
			t.Fatalf("quarantine class %q, want the typed fact class", quarantine.Spec.FailureClass)
		}
		want := "observation-undetermined/operation-output-unjournaled"
		if quarantine.Spec.Reason != want {
			t.Fatalf("quarantine reason %q, want %q", quarantine.Spec.Reason, want)
		}
	}
}

func TestQuarantineMissingFactFailsClosedStatic(t *testing.T) {
	// Migration backfills legacy-evidence-unmapped; the static fallback matters only when the
	// fact is absent at quarantine construction time. Pin the pure builder behavior.
	class, reason := quarantineFailureEvidence(&validationv1alpha1.ValidationRunStatus{})
	if class != validationv1alpha1.QuarantineFailureVerificationIncomplete {
		t.Fatalf("missing-fact class %q, want verification-incomplete", class)
	}
	if reason != "verification-incomplete/legacy-evidence-unmapped" {
		t.Fatalf("missing-fact reason %q, want the static fail-closed text", reason)
	}
}

func TestT19MissingCleanupFailureNeverResumes(t *testing.T) {
	// Rule 1 at the evaluation seam: a missing fact is ineligible. Through the full reconcile
	// the bounded upgrade migration backfills legacy-evidence-unmapped before evaluation, so
	// the integrated evidence is the pure scan behavior plus the migration test matrix.
	if recoveryResumeEligible(&validationv1alpha1.ValidationRunStatus{}) {
		t.Fatal("missing cleanup failure passed the T19 eligibility scan")
	}
}

func TestT19LegacyBackfilledRunRetainsResumePath(t *testing.T) {
	// Rule 4 positive control: a pre-upgrade run backfilled with legacy-evidence-unmapped keeps
	// the interval-gated T19 behavior because its failure class can never be output-channel.
	if !recoveryResumeEligible(&validationv1alpha1.ValidationRunStatus{
		CleanupFailure: &validationv1alpha1.CleanupFailureFact{Class: "verification-incomplete", Reason: validationv1alpha1.CleanupFailureLegacyEvidenceUnmapped},
	}) {
		t.Fatal("legacy-evidence-unmapped lost the interval-gated T19 resume path")
	}
}
