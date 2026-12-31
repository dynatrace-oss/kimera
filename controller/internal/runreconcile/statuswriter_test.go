package runreconcile

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/kubeerr"
	"github.com/dynatrace-oss/kimera/controller/permdeny"
)

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func testRun(name string) *validationv1alpha1.ValidationRun {
	return &validationv1alpha1.ValidationRun{
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  "kimera-system",
			UID:        types.UID("11111111-1111-4111-8111-111111111111"),
			Generation: 1,
		},
		Spec: validationv1alpha1.ValidationRunSpec{
			RecipeRef:    "recipe",
			RecipeDigest: strings.Repeat("a", 64),
			PlanDigest:   strings.Repeat("b", 64),
			Target: validationv1alpha1.RunTarget{Namespaces: []validationv1alpha1.NamespaceTarget{
				{Name: "unguard"},
			}},
			Deadline: "2026-01-02T00:00:00Z",
		},
	}
}

func TestStatusWriterPersistsMutation(t *testing.T) {
	scheme := testScheme(t)
	run := testRun("run")
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(run).WithStatusSubresource(&validationv1alpha1.ValidationRun{}).Build()
	writer := NewStatusWriter(base, base, StatusWriterOptions{MaxBytes: 4096, MaxConflicts: 3})
	key := client.ObjectKeyFromObject(run)
	err := writer.ApplyPatch(context.Background(), key, func(current *validationv1alpha1.ValidationRun) (RunStatusPatch, error) {
		return RunStatusPatch{Phase: validationv1alpha1.PhaseAccepted}, nil
	})
	if err != nil {
		t.Fatalf("update status: %v", err)
	}
	stored := &validationv1alpha1.ValidationRun{}
	if err := base.Get(context.Background(), key, stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.Phase != validationv1alpha1.PhaseAccepted || stored.Status.ObservedGeneration != 1 {
		t.Fatalf("stored status %+v", stored.Status)
	}
}

func TestStatusWriterConflictRetryUsesFreshReads(t *testing.T) {
	scheme := testScheme(t)
	run := testRun("run")
	run.Status.Receipts = []validationv1alpha1.OperationReceipt{{
		OperationID: "22222222-2222-4222-8222-222222222222",
		RunID:       "11111111-1111-4111-8111-111111111111",
		State:       validationv1alpha1.ReceiptStateApplied,
		Digest:      strings.Repeat("c", 64),
	}}
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(run).WithStatusSubresource(&validationv1alpha1.ValidationRun{}).Build()
	conflicts := 1
	updates := 0
	intercepted := interceptor.NewClient(base, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			updates++
			if conflicts > 0 {
				conflicts--
				return apierrors.NewConflict(schema.GroupResource{Group: "validation.kimera.dev", Resource: "validationruns"}, obj.GetName(), errors.New("injected conflict"))
			}
			return c.Status().Patch(ctx, obj, patch, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			t.Error("full-object status update is forbidden in the presence-aware writer")
			return c.Status().Update(ctx, obj, opts...)
		},
	})
	writer := NewStatusWriter(intercepted, intercepted, StatusWriterOptions{MaxBytes: 4096, MaxConflicts: 3})
	key := client.ObjectKeyFromObject(run)
	err := writer.ApplyPatch(context.Background(), key, func(current *validationv1alpha1.ValidationRun) (RunStatusPatch, error) {
		return RunStatusPatch{Receipts: []validationv1alpha1.OperationReceipt{{
			OperationID: "33333333-3333-4333-8333-333333333333",
			RunID:       "11111111-1111-4111-8111-111111111111",
			State:       validationv1alpha1.ReceiptStateIntentRecorded,
			Digest:      strings.Repeat("d", 64),
		}}}, nil
	})
	if err != nil {
		t.Fatalf("conflict update did not converge: %v", err)
	}
	if updates != 2 {
		t.Fatalf("got %d patch calls, want 2", updates)
	}
	stored := &validationv1alpha1.ValidationRun{}
	if err := base.Get(context.Background(), key, stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.Status.Receipts) != 2 {
		t.Fatalf("stale retry duplicated or dropped receipts: %+v", stored.Status.Receipts)
	}
	if stored.Status.Receipts[0].Digest != strings.Repeat("c", 64) {
		t.Fatalf("existing receipt evidence rewritten: %+v", stored.Status.Receipts[0])
	}
}

func TestStatusWriterByteGuardTripsBeforeWrite(t *testing.T) {
	scheme := testScheme(t)
	run := testRun("run")
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(run).WithStatusSubresource(&validationv1alpha1.ValidationRun{}).Build()
	updates := 0
	intercepted := interceptor.NewClient(base, interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			updates++
			return c.Status().Update(ctx, obj, opts...)
		},
	})
	writer := NewStatusWriter(intercepted, intercepted, StatusWriterOptions{MaxBytes: 128, MaxConflicts: 3})
	err := writer.ApplyPatch(context.Background(), client.ObjectKeyFromObject(run), func(current *validationv1alpha1.ValidationRun) (RunStatusPatch, error) {
		return RunStatusPatch{Phase: validationv1alpha1.PhaseAccepted, Receipts: []validationv1alpha1.OperationReceipt{{
			OperationID: "22222222-2222-4222-8222-222222222222",
			RunID:       "11111111-1111-4111-8111-111111111111",
			State:       validationv1alpha1.ReceiptStateApplied,
			Result:      strings.Repeat("x", 255),
		}}}, nil
	})
	if err == nil {
		t.Fatal("oversize status accepted")
	}
	if !errors.Is(err, ErrStatusTooLarge) {
		t.Fatalf("got %v, want ErrStatusTooLarge", err)
	}
	if updates != 0 {
		t.Fatalf("oversize status reached the API writer %d times", updates)
	}
}

func TestUpsertReceiptAdvancesWithoutRewritingEvidence(t *testing.T) {
	status := validationv1alpha1.ValidationRunStatus{}
	receipt := validationv1alpha1.OperationReceipt{
		OperationID: "22222222-2222-4222-8222-222222222222",
		RunID:       "11111111-1111-4111-8111-111111111111",
		State:       validationv1alpha1.ReceiptStateIntentRecorded,
		Digest:      strings.Repeat("d", 64),
	}
	if err := upsertReceipt(&status, receipt); err != nil {
		t.Fatal(err)
	}
	receipt.State = validationv1alpha1.ReceiptStateApplied
	receipt.TargetUID = "44444444-4444-4444-8444-444444444444"
	receipt.Result = "job/example"
	if err := upsertReceipt(&status, receipt); err != nil {
		t.Fatal(err)
	}
	if len(status.Receipts) != 1 {
		t.Fatalf("state advancement appended a duplicate receipt: %+v", status.Receipts)
	}
	got := status.Receipts[0]
	if got.State != validationv1alpha1.ReceiptStateApplied || got.Digest != strings.Repeat("d", 64) || got.TargetUID != receipt.TargetUID {
		t.Fatalf("receipt evidence not preserved through advancement: %+v", got)
	}
	correction := receipt
	correction.Digest = strings.Repeat("e", 64)
	if err := upsertReceipt(&status, correction); err != nil {
		t.Fatal(err)
	}
	if status.Receipts[0].Digest != strings.Repeat("d", 64) {
		t.Fatalf("recorded digest was rewritten: %+v", status.Receipts[0])
	}
}

func TestConditionClockShape(t *testing.T) {
	instant := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
	if got := conditionTimestamp(instant); len(got) > 32 || !strings.HasSuffix(got, "Z") {
		t.Fatalf("condition timestamp %q is outside the bounded wire shape", got)
	}
}

func TestStatusWriterForbiddenUpdateCarriesOperationContext(t *testing.T) {
	scheme := testScheme(t)
	run := testRun("run-status-forbidden")
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(run).WithStatusSubresource(&validationv1alpha1.ValidationRun{}).Build()
	forbidden := interceptor.NewClient(base, interceptor.Funcs{SubResourcePatch: func(ctx context.Context, underlying client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
		return apierrors.NewForbidden(schema.GroupResource{Group: validationv1alpha1.Group, Resource: "validationruns/status"}, obj.GetName(), errors.New("denied"))
	}})
	writer := NewStatusWriter(base, forbidden, StatusWriterOptions{MaxBytes: 4096, MaxConflicts: 1})
	err := writer.ApplyPatch(context.Background(), client.ObjectKeyFromObject(run), func(current *validationv1alpha1.ValidationRun) (RunStatusPatch, error) {
		return RunStatusPatch{Phase: validationv1alpha1.PhaseAccepted}, nil
	})
	if err == nil {
		t.Fatal("forbidden status update succeeded")
	}
	operation, ok := kubeerr.OperationOf(err)
	if !ok {
		t.Fatalf("status update error lacks caller operation context: %v", err)
	}
	if operation.Verb != "patch" || operation.Group != validationv1alpha1.Group || operation.Resource != "validationruns/status" || operation.Namespace != run.Namespace || operation.Name != run.Name {
		t.Fatalf("wrong status operation context: %+v", operation)
	}
	decision, blocked := permissionDecision(err)
	if !blocked || decision.Reason != permdeny.Reason {
		t.Fatalf("forbidden status update not classified blocked: %+v err %v", decision, err)
	}
}

func TestStatusPatchRejectsReceiptStateRegression(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing validationv1alpha1.ReceiptState
		incoming validationv1alpha1.ReceiptState
	}{
		{name: "cleanup verified regresses to applied", existing: validationv1alpha1.ReceiptStateCleanupVerified, incoming: validationv1alpha1.ReceiptStateApplied},
		{name: "cleanup verified regresses to intent", existing: validationv1alpha1.ReceiptStateCleanupVerified, incoming: validationv1alpha1.ReceiptStateIntentRecorded},
		{name: "failed regresses to applied", existing: validationv1alpha1.ReceiptStateFailed, incoming: validationv1alpha1.ReceiptStateApplied},
		{name: "applied regresses to intent", existing: validationv1alpha1.ReceiptStateApplied, incoming: validationv1alpha1.ReceiptStateIntentRecorded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := &validationv1alpha1.ValidationRunStatus{
				Receipts: []validationv1alpha1.OperationReceipt{{OperationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", RunID: approvalTestRunUID, State: tc.existing, Digest: "digest"}},
			}
			incoming := validationv1alpha1.OperationReceipt{OperationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", RunID: approvalTestRunUID, State: tc.incoming, Digest: "digest"}
			if err := upsertReceipt(status, incoming); err == nil {
				t.Fatalf("receipt state regressed from %s to %s without rejection", tc.existing, tc.incoming)
			}
		})
	}
}

func TestStatusPatchRejectsCompletedWithoutOutcome(t *testing.T) {
	run := testRun("run")
	run.Status.Phase = validationv1alpha1.PhaseCleanupVerified
	err := applyStatusPatch(run, RunStatusPatch{Phase: validationv1alpha1.PhaseCompleted})
	if err == nil {
		t.Fatal("Completed transition with an empty outcome applied without rejection")
	}
}

func TestStatusPatchRejectsOutcomeOutsideVocabulary(t *testing.T) {
	run := testRun("run")
	run.Status.Phase = validationv1alpha1.PhaseCleanupVerified
	for _, outcome := range []validationv1alpha1.RunOutcome{"Exploded", "success", "SUCCEEDED", "Unknown"} {
		if err := applyStatusPatch(run, RunStatusPatch{Phase: validationv1alpha1.PhaseCompleted, Outcome: outcome}); err == nil {
			t.Fatalf("outcome %q outside the closed vocabulary applied without rejection", outcome)
		}
	}
}

func TestStatusPatchAcceptsVocabularyOutcomeOnCompleted(t *testing.T) {
	for _, outcome := range []validationv1alpha1.RunOutcome{validationv1alpha1.OutcomeSucceeded, validationv1alpha1.OutcomeFailed, validationv1alpha1.OutcomeCancelled, validationv1alpha1.OutcomeTimedOut} {
		run := testRun("run")
		run.Status.Phase = validationv1alpha1.PhaseCleanupVerified
		if err := applyStatusPatch(run, RunStatusPatch{Phase: validationv1alpha1.PhaseCompleted, Outcome: outcome}); err != nil {
			t.Fatalf("vocabulary outcome %q rejected: %v", outcome, err)
		}
	}
}

func TestStatusPatchManualRecoveryEntryReplacesFixedOutcome(t *testing.T) {
	// The append-once exception: entering ManualRecoveryRequired corrects an already-fixed
	// outcome to CleanupFailed because the fixed outcome asserted a cleanliness proof that
	// the manual-recovery evidence contradicts.
	run := testRun("run")
	run.Status.Phase = validationv1alpha1.PhaseCleanupVerified
	run.Status.FixedCompletionOutcome = validationv1alpha1.OutcomeFailed
	run.Status.TerminalCause = validationv1alpha1.TerminalCauseValidationFailure
	cleanupFailed := validationv1alpha1.OutcomeCleanupFailed
	patch := RunStatusPatch{
		Phase:                  validationv1alpha1.PhaseManualRecoveryRequired,
		FixedCompletionOutcome: &cleanupFailed,
		CleanupFailure:         cleanupFailureFactFor(validationv1alpha1.CleanupFailurePostCleanupProofUnproven),
	}
	if err := applyStatusPatch(run, patch); err != nil {
		t.Fatalf("manual recovery entry rejected: %v", err)
	}
	if run.Status.FixedCompletionOutcome != validationv1alpha1.OutcomeCleanupFailed {
		t.Fatalf("fixed outcome after manual recovery entry %q, want CleanupFailed", run.Status.FixedCompletionOutcome)
	}
	if run.Status.Phase != validationv1alpha1.PhaseManualRecoveryRequired {
		t.Fatalf("phase after manual recovery entry %q", run.Status.Phase)
	}
	if run.Status.TerminalCause != validationv1alpha1.TerminalCauseValidationFailure {
		t.Fatalf("terminal cause rewritten to %q", run.Status.TerminalCause)
	}
}

func TestUpsertReceiptRejectsUnknownStateOnEntry(t *testing.T) {
	status := &validationv1alpha1.ValidationRunStatus{}
	incoming := validationv1alpha1.OperationReceipt{OperationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", RunID: approvalTestRunUID, State: validationv1alpha1.ReceiptState("executing"), Digest: "digest"}
	if err := upsertReceipt(status, incoming); err == nil {
		t.Fatal("new receipt with a state outside the closed vocabulary entered without rejection")
	}
	if len(status.Receipts) != 0 {
		t.Fatalf("rejected receipt was appended: %+v", status.Receipts)
	}
}

func TestStatusPatchPermitsLegalReceiptAdvancement(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing validationv1alpha1.ReceiptState
		incoming validationv1alpha1.ReceiptState
	}{
		{name: "intent advances to applied", existing: validationv1alpha1.ReceiptStateIntentRecorded, incoming: validationv1alpha1.ReceiptStateApplied},
		{name: "intent advances to cleanup verified", existing: validationv1alpha1.ReceiptStateIntentRecorded, incoming: validationv1alpha1.ReceiptStateCleanupVerified},
		{name: "intent advances to failed", existing: validationv1alpha1.ReceiptStateIntentRecorded, incoming: validationv1alpha1.ReceiptStateFailed},
		{name: "applied advances to cleanup verified", existing: validationv1alpha1.ReceiptStateApplied, incoming: validationv1alpha1.ReceiptStateCleanupVerified},
		{name: "applied advances to failed", existing: validationv1alpha1.ReceiptStateApplied, incoming: validationv1alpha1.ReceiptStateFailed},
		{name: "terminal state holds", existing: validationv1alpha1.ReceiptStateCleanupVerified, incoming: validationv1alpha1.ReceiptStateCleanupVerified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := &validationv1alpha1.ValidationRunStatus{
				Receipts: []validationv1alpha1.OperationReceipt{{OperationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", RunID: approvalTestRunUID, State: tc.existing, Digest: "digest"}},
			}
			incoming := validationv1alpha1.OperationReceipt{OperationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", RunID: approvalTestRunUID, State: tc.incoming, Digest: "digest"}
			if err := upsertReceipt(status, incoming); err != nil {
				t.Fatalf("legal advancement %s to %s rejected: %v", tc.existing, tc.incoming, err)
			}
		})
	}
}

func TestStatusWriterConflictExhaustionPreservesCause(t *testing.T) {
	scheme := testScheme(t)
	run := testRun("run")
	base := fake.NewClientBuilder().WithScheme(scheme).WithObjects(run).WithStatusSubresource(&validationv1alpha1.ValidationRun{}).Build()
	intercepted := interceptor.NewClient(base, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			return apierrors.NewConflict(schema.GroupResource{Group: "validation.kimera.dev", Resource: "validationruns"}, obj.GetName(), errors.New("injected conflict"))
		},
	})
	writer := NewStatusWriter(intercepted, intercepted, StatusWriterOptions{MaxBytes: 4096, MaxConflicts: 3})
	err := writer.ApplyPatch(context.Background(), client.ObjectKeyFromObject(run), func(current *validationv1alpha1.ValidationRun) (RunStatusPatch, error) {
		return RunStatusPatch{Phase: validationv1alpha1.PhasePreparing}, nil
	})
	if err == nil {
		t.Fatal("perpetual conflict did not exhaust the retry budget")
	}
	if !errors.Is(err, ErrStatusConflictExhausted) {
		t.Fatalf("exhaustion error does not wrap the sentinel: %v", err)
	}
	var statusErr *apierrors.StatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("exhaustion error drops the underlying conflict cause: %v", err)
	}
	if !apierrors.IsConflict(statusErr) {
		t.Fatalf("preserved cause is not the conflict: %v", statusErr)
	}
}
