package runreconcile

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/approval/approvaltest"
)

const (
	approvalTestRunUID       = "11111111-1111-4111-8111-111111111111"
	approvalTestOtherRunUID  = "55555555-5555-4555-8555-555555555555"
	approvalTestClusterUID   = "66666666-6666-4666-8666-666666666666"
	approvalTestNamespaceUID = "77777777-7777-4777-8777-777777777777"
	approvalTestTargetUID    = "88888888-8888-4888-8888-888888888888"
	approvalTestNonce        = "0123456789abcdef012345"
	approvalTestIssuer       = "issuer-alpha"
)

var approvalTestNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

type sequenceRecorder struct {
	mu     sync.Mutex
	events []string
}

func (r *sequenceRecorder) add(event string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *sequenceRecorder) index(prefix string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, event := range r.events {
		if strings.HasPrefix(event, prefix) {
			return i
		}
	}
	return -1
}

func (r *sequenceRecorder) count(prefix string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, event := range r.events {
		if strings.HasPrefix(event, prefix) {
			count++
		}
	}
	return count
}

type spyPreflight struct {
	recorder *sequenceRecorder
	err      error
}

func (s *spyPreflight) Check(_ context.Context, requirements []AccessRequirement) error {
	s.recorder.add("preflight:" + requirements[0].Verb + "/" + requirements[0].Resource)
	return s.err
}

type approvalFlowHarness struct {
	client    client.Client
	flow      *approvalFlow
	recorder  *sequenceRecorder
	receipt   string
	facts     approval.RunFacts
	key       ed25519.PrivateKey
	nonceHash string
}

func approvalTestPayload(expiresAt time.Time) map[string]any {
	return map[string]any{
		"v":              "validation-receipt/v1",
		"iss":            approvalTestIssuer,
		"aud":            "kimera-operator",
		"sub":            "approver@example.com",
		"nonce":          approvalTestNonce,
		"iat":            approvalTestNow.Add(-30 * time.Minute).Format(time.RFC3339),
		"nbf":            approvalTestNow.Add(-time.Hour).Format(time.RFC3339),
		"exp":            expiresAt.Format(time.RFC3339),
		"cluster_uid":    approvalTestClusterUID,
		"namespace_uids": []string{approvalTestNamespaceUID},
		"target_uids":    []string{approvalTestTargetUID},
		"recipe_digest":  strings.Repeat("a", 64),
		"plan_digest":    strings.Repeat("b", 64),
		"permitted_risk": "read_only",
		"budget": map[string]any{
			"operations":         1,
			"mutations":          2,
			"wall_clock_seconds": 900,
			"concurrency":        1,
		},
	}
}

func newApprovalFlowHarness(t *testing.T, expiresAt time.Time, mutatePayload func(map[string]any), extra ...client.Object) *approvalFlowHarness {
	t.Helper()
	payload := approvalTestPayload(expiresAt)
	if mutatePayload != nil {
		mutatePayload(payload)
	}
	key := approvaltest.GenerateKey(t)
	receipt := approvaltest.Sign(t, key, payload)
	nonceSum := sha256.Sum256([]byte(approvalTestNonce))
	h := &approvalFlowHarness{
		receipt:   receipt,
		key:       key,
		nonceHash: hex.EncodeToString(nonceSum[:]),
		recorder:  &sequenceRecorder{},
		facts: approval.RunFacts{
			ClusterUID:    approvalTestClusterUID,
			NamespaceUIDs: []string{approvalTestNamespaceUID},
			TargetUIDs:    []string{approvalTestTargetUID},
			RecipeDigest:  strings.Repeat("a", 64),
			PlanDigest:    strings.Repeat("b", 64),
			RecipeRisk:    "read_only",
			Ceilings: approval.Ceilings{
				Operations:       4,
				Mutations:        8,
				WallClockSeconds: 3600,
				Concurrency:      2,
			},
		},
	}

	run := testRun("run")
	run.UID = types.UID(approvalTestRunUID)
	run.Spec.ApprovalRef = "approval"
	approvalObject := &validationv1alpha1.ValidationApproval{
		ObjectMeta: metav1.ObjectMeta{Name: "approval", Namespace: "kimera-system"},
		Spec:       validationv1alpha1.ValidationApprovalSpec{Receipt: receipt},
	}
	objects := []client.Object{run, approvalObject}
	objects = append(objects, extra...)

	builder := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(objects...).
		WithStatusSubresource(&validationv1alpha1.ValidationApproval{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if _, ok := obj.(*validationv1alpha1.ApprovalNonce); ok {
					h.recorder.add("create:approvalnonce")
				}
				return c.Create(ctx, obj, opts...)
			},
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*validationv1alpha1.ValidationApproval); ok {
					h.recorder.add("get:validationapproval")
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})
	h.client = builder.Build()
	bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: key, Issuer: approvalTestIssuer}}, nil)
	verifier, err := approval.NewVerifier(bundle, NewClusterNonceLookup(h.client), func() time.Time { return approvalTestNow })
	if err != nil {
		t.Fatal(err)
	}
	preflight := &spyPreflight{recorder: h.recorder}
	h.flow = newApprovalFlow(h.client, h.client, verifier, preflight, "kimera-system", func() time.Time { return approvalTestNow })
	return h
}

func approvalRunObject(t *testing.T, h *approvalFlowHarness) *validationv1alpha1.ValidationRun {
	t.Helper()
	run := &validationv1alpha1.ValidationRun{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Name: "run", Namespace: "kimera-system"}, run); err != nil {
		t.Fatal(err)
	}
	return run
}

func storedNonce(t *testing.T, h *approvalFlowHarness) (*validationv1alpha1.ApprovalNonce, bool) {
	t.Helper()
	nonce := &validationv1alpha1.ApprovalNonce{}
	err := h.client.Get(context.Background(), client.ObjectKey{Name: approval.NonceObjectNameFromHash(h.nonceHash)}, nonce)
	if err != nil {
		return nil, false
	}
	return nonce, true
}

func storedApproval(t *testing.T, h *approvalFlowHarness) *validationv1alpha1.ValidationApproval {
	t.Helper()
	obj := &validationv1alpha1.ValidationApproval{}
	if err := h.client.Get(context.Background(), client.ObjectKey{Name: "approval", Namespace: "kimera-system"}, obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func receiptDigest(receipt string) string {
	sum := sha256.Sum256([]byte(receipt))
	return hex.EncodeToString(sum[:])
}

func testConsumptionNonce(h *approvalFlowHarness, consumedBy string, digest string) *validationv1alpha1.ApprovalNonce {
	consumedAt := apicommon.Timestamp(approvalTestNow.Format(time.RFC3339))
	return &validationv1alpha1.ApprovalNonce{
		ObjectMeta: metav1.ObjectMeta{Name: approval.NonceObjectNameFromHash(h.nonceHash)},
		Spec: validationv1alpha1.ApprovalNonceSpec{
			State:         validationv1alpha1.NonceStateConsumed,
			ReceiptDigest: digest,
			KeyID:         approvaltest.KeyID(approvaltest.PublicKey(h.key)),
			Issuer:        approvalTestIssuer,
			ExpiresAt:     apicommon.Timestamp(approvalTestNow.Add(time.Hour).Format(time.RFC3339)),
			ConsumedBy:    consumedBy,
			ConsumedAt:    &consumedAt,
		},
	}
}

func TestApprovalConsumptionSequenceIsDurableAndOrdered(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), nil)
	outcome, err := h.flow.reconcileApproval(context.Background(), approvalRunObject(t, h), h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if !outcome.Satisfied || outcome.Denied || outcome.Pending || outcome.Grant == nil {
		t.Fatalf("unexpected outcome %+v", outcome)
	}
	nonce, exists := storedNonce(t, h)
	if !exists {
		t.Fatal("consumption nonce missing")
	}
	if nonce.Spec.State != validationv1alpha1.NonceStateConsumed || nonce.Spec.ConsumedBy != approvalTestRunUID {
		t.Fatalf("consumption provenance mismatch: %+v", nonce.Spec)
	}
	if nonce.Spec.ReceiptDigest != outcome.Grant.ReceiptDigest || nonce.Spec.KeyID != outcome.Grant.KeyID || nonce.Spec.Issuer != outcome.Grant.Issuer {
		t.Fatalf("nonce does not bind exact receipt provenance: %+v", nonce.Spec)
	}
	stored := storedApproval(t, h)
	if stored.Status.Verification != validationv1alpha1.VerificationVerified || stored.Status.ConsumedBy != approvalTestRunUID || stored.Status.ConsumedAt == nil {
		t.Fatalf("approval consumption evidence missing: %+v", stored.Status)
	}
	if h.recorder.index("preflight:create/approvalnonces") == -1 || h.recorder.index("create:approvalnonce") == -1 {
		t.Fatalf("missing preflight or consumption events %v", h.recorder.events)
	}
	if h.recorder.index("preflight:create/approvalnonces") > h.recorder.index("create:approvalnonce") {
		t.Fatalf("nonce created before exact preflight: %v", h.recorder.events)
	}
	serialized, err := json.Marshal(nonce)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serialized), approvalTestNonce) {
		t.Fatal("raw nonce exposed in durable record")
	}
}

func TestFractionalExpirySurvivesConsumptionAndRestartReconstruction(t *testing.T) {
	fractional := approvalTestNow.Add(time.Hour).Add(500 * time.Millisecond)
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), func(payload map[string]any) {
		payload["exp"] = fractional.Format(time.RFC3339Nano)
	})
	outcome, err := h.flow.reconcileApproval(context.Background(), approvalRunObject(t, h), h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if !outcome.Satisfied || outcome.Grant == nil {
		t.Fatalf("fractional-expiry receipt not satisfied: %+v", outcome)
	}
	nonce, exists := storedNonce(t, h)
	if !exists {
		t.Fatal("consumption nonce missing")
	}
	parsed, err := time.Parse(time.RFC3339, string(nonce.Spec.ExpiresAt))
	if err != nil {
		t.Fatalf("stored expiry unparsable: %v", err)
	}
	if !parsed.Equal(fractional) {
		t.Fatalf("stored expiry %q lost sub-second precision of %q", nonce.Spec.ExpiresAt, fractional.Format(time.RFC3339Nano))
	}

	// Restart-style reconstruction: the durable record is the only consumption authority,
	// and the run must adopt it without a mismatch denial or a recreate.
	outcome, err = h.flow.reconcileApproval(context.Background(), approvalRunObject(t, h), h.facts)
	if err != nil {
		t.Fatalf("restart reconstruction: %v", err)
	}
	if !outcome.Satisfied || outcome.Grant == nil {
		t.Fatalf("restart reconstruction denied fractional-expiry consumption: %+v", outcome)
	}
	if h.recorder.count("create:approvalnonce") != 1 {
		t.Fatalf("reconstruction recreated nonce: %v", h.recorder.events)
	}
}

func TestFractionalExpirySurvivesAlreadyExistsObservation(t *testing.T) {
	fractional := approvalTestNow.Add(time.Hour).Add(250 * time.Millisecond)
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), func(payload map[string]any) {
		payload["exp"] = fractional.Format(time.RFC3339Nano)
	})
	// Concurrent-consumer race: another writer persists the identical nonce record first,
	// so this run's create is answered AlreadyExists and classification reads the record.
	racy := interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if nonce, ok := obj.(*validationv1alpha1.ApprovalNonce); ok {
				preimage := nonce.DeepCopy()
				if err := c.Create(ctx, preimage); err == nil {
					return c.Create(ctx, obj, opts...)
				}
			}
			return c.Create(ctx, obj, opts...)
		},
	}
	racyClient := fake.NewClientBuilder().WithScheme(testScheme(t)).
		WithObjects(mustGetRun(t, h), mustGetApprovalObject(t, h)).
		WithStatusSubresource(&validationv1alpha1.ValidationApproval{}).
		WithInterceptorFuncs(racy).Build()
	bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: h.key, Issuer: approvalTestIssuer}}, nil)
	verifier, err := approval.NewVerifier(bundle, NewClusterNonceLookup(racyClient), func() time.Time { return approvalTestNow })
	if err != nil {
		t.Fatal(err)
	}
	preflight := &spyPreflight{recorder: h.recorder}
	flow := newApprovalFlow(racyClient, racyClient, verifier, preflight, "kimera-system", func() time.Time { return approvalTestNow })
	run := &validationv1alpha1.ValidationRun{}
	if err := racyClient.Get(context.Background(), client.ObjectKey{Name: "run", Namespace: "kimera-system"}, run); err != nil {
		t.Fatal(err)
	}
	outcome, err := flow.reconcileApproval(context.Background(), run, h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if !outcome.Satisfied || outcome.Grant == nil {
		t.Fatalf("AlreadyExists observation denied fractional-expiry consumption: %+v", outcome)
	}
}

func mustGetRun(t *testing.T, h *approvalFlowHarness) *validationv1alpha1.ValidationRun {
	t.Helper()
	return approvalRunObject(t, h)
}

func mustGetApprovalObject(t *testing.T, h *approvalFlowHarness) *validationv1alpha1.ValidationApproval {
	t.Helper()
	return storedApproval(t, h)
}

func TestMismatchedExpiryStillDeniedAfterPrecisionFix(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), nil)
	nonce := testConsumptionNonce(h, approvalTestRunUID, receiptDigest(h.receipt))
	nonce.Spec.ExpiresAt = apicommon.Timestamp(approvalTestNow.Add(2 * time.Hour).Format(time.RFC3339))
	if err := h.client.Create(context.Background(), nonce); err != nil {
		t.Fatal(err)
	}
	outcome, err := h.flow.reconcileApproval(context.Background(), approvalRunObject(t, h), h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if !outcome.Denied || outcome.Reason != "NonceConsumptionMismatch" {
		t.Fatalf("mismatched expiry not denied closed: %+v", outcome)
	}
}

func TestApprovalVerificationDenialCreatesNoNonce(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), func(payload map[string]any) {
		payload["aud"] = "other-audience"
	})
	outcome, err := h.flow.reconcileApproval(context.Background(), approvalRunObject(t, h), h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if !outcome.Denied || outcome.Satisfied || outcome.Reason != "AudienceMismatch" {
		t.Fatalf("unexpected denial outcome %+v", outcome)
	}
	if _, exists := storedNonce(t, h); exists {
		t.Fatal("denial created a consumption nonce")
	}
	stored := storedApproval(t, h)
	if stored.Status.Verification != validationv1alpha1.VerificationDenied {
		t.Fatalf("denial not recorded: %+v", stored.Status)
	}
	serialized, err := json.Marshal(stored.Status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serialized), approvalTestNonce) || strings.Contains(string(serialized), h.receipt) {
		t.Fatal("approval status echoes artifact or raw nonce")
	}
}

func TestSelfConsumptionAdoptionUsesReconstructionWithoutRecreate(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(-time.Minute), nil)
	nonce := testConsumptionNonce(h, approvalTestRunUID, receiptDigest(h.receipt))
	nonce.Spec.ExpiresAt = apicommon.Timestamp(approvalTestNow.Add(-time.Minute).Format(time.RFC3339))
	if err := h.client.Create(context.Background(), nonce); err != nil {
		t.Fatal(err)
	}

	outcome, err := h.flow.reconcileApproval(context.Background(), approvalRunObject(t, h), h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if !outcome.Satisfied || outcome.Grant == nil {
		t.Fatalf("self consumption was not adopted: %+v", outcome)
	}
	if h.recorder.count("create:approvalnonce") != 1 {
		t.Fatalf("adoption recreated nonce: %v", h.recorder.events)
	}
	stored := storedApproval(t, h)
	if stored.Status.Verification != validationv1alpha1.VerificationVerified || stored.Status.ConsumedBy != approvalTestRunUID {
		t.Fatalf("adoption did not repair approval evidence: %+v", stored.Status)
	}
}

// Corrected oracle: the pre-restructure version asserted that approval-status self-consumption
// evidence alone satisfies consumption when the nonce record is absent. That encoded a second
// approval authority, forbidden by R16: reconstruction requires the typed nonce record as
// independent self-consumption evidence. Without the record the flow must verify normally,
// and normal verification denies an expired artifact.
func TestApprovalStatusSelfConsumptionWithoutNonceRecordIsNotAuthority(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(-time.Minute), nil)
	run := approvalRunObject(t, h)
	approvalObject := storedApproval(t, h)
	consumedAt := apicommon.Timestamp(approvalTestNow.Format(time.RFC3339))
	approvalObject.Status = validationv1alpha1.ValidationApprovalStatus{
		Verification: validationv1alpha1.VerificationVerified,
		ConsumedBy:   approvalTestRunUID,
		ConsumedAt:   &consumedAt,
	}
	if err := h.client.Status().Update(context.Background(), approvalObject); err != nil {
		t.Fatal(err)
	}

	outcome, err := h.flow.reconcileApproval(context.Background(), run, h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if outcome.Satisfied {
		t.Fatalf("status-only consumption evidence adopted as authority: %+v", outcome)
	}
	if !outcome.Denied || outcome.Reason != "Expired" {
		t.Fatalf("absent nonce record did not fall through to normal verification: %+v", outcome)
	}
	if _, exists := storedNonce(t, h); exists {
		t.Fatal("status-only evidence caused nonce consumption")
	}
}

func TestAbsentNonceRecordFallsThroughToNormalVerification(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), nil)
	run := approvalRunObject(t, h)
	approvalObject := storedApproval(t, h)
	consumedAt := apicommon.Timestamp(approvalTestNow.Format(time.RFC3339))
	approvalObject.Status = validationv1alpha1.ValidationApprovalStatus{
		Verification: validationv1alpha1.VerificationVerified,
		ConsumedBy:   approvalTestRunUID,
		ConsumedAt:   &consumedAt,
	}
	if err := h.client.Status().Update(context.Background(), approvalObject); err != nil {
		t.Fatal(err)
	}

	outcome, err := h.flow.reconcileApproval(context.Background(), run, h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if !outcome.Satisfied || outcome.Grant == nil {
		t.Fatalf("normal re-verification did not complete: %+v", outcome)
	}
	nonce, exists := storedNonce(t, h)
	if !exists || nonce.Spec.ConsumedBy != approvalTestRunUID {
		t.Fatal("normal re-verification did not recreate the consumption record")
	}
}

func TestForeignOrMismatchedConsumptionIsDeniedAndUntouched(t *testing.T) {
	tests := []struct {
		name       string
		consumedBy string
		digest     string
		wantReason string
	}{
		{name: "foreign run", consumedBy: approvalTestOtherRunUID, digest: "", wantReason: "NonceConsumed"},
		{name: "digest mismatch", consumedBy: approvalTestRunUID, digest: strings.Repeat("0", 64), wantReason: "NonceConsumptionMismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), nil)
			digest := tt.digest
			if digest == "" {
				digest = receiptDigest(h.receipt)
			}
			nonce := testConsumptionNonce(h, tt.consumedBy, digest)
			if err := h.client.Create(context.Background(), nonce); err != nil {
				t.Fatal(err)
			}
			outcome, err := h.flow.reconcileApproval(context.Background(), approvalRunObject(t, h), h.facts)
			if err != nil {
				t.Fatalf("reconcile approval: %v", err)
			}
			if !outcome.Denied || outcome.Reason != tt.wantReason {
				t.Fatalf("got %+v, want denial reason %s", outcome, tt.wantReason)
			}
			stored, exists := storedNonce(t, h)
			if !exists || stored.Spec.ReceiptDigest != digest || stored.Spec.ConsumedBy != tt.consumedBy {
				t.Fatalf("foreign or mismatched record changed: %+v", stored)
			}
		})
	}
}

func TestMalformedForeignNonceIsDeniedAndNeverCorrected(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), nil)
	nonce := testConsumptionNonce(h, approvalTestRunUID, receiptDigest(h.receipt))
	nonce.Spec.State = ""
	if err := h.client.Create(context.Background(), nonce); err != nil {
		t.Fatal(err)
	}
	outcome, err := h.flow.reconcileApproval(context.Background(), approvalRunObject(t, h), h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if !outcome.Denied || outcome.Reason != "NonceRecordForeign" {
		t.Fatalf("got %+v, want foreign-record denial", outcome)
	}
	stored, exists := storedNonce(t, h)
	if !exists || stored.Spec.State != "" {
		t.Fatalf("malformed foreign record corrected or deleted: %+v", stored)
	}
}

func TestExpiredArtifactWithoutSelfConsumptionIsDenied(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(-time.Minute), nil)
	outcome, err := h.flow.reconcileApproval(context.Background(), approvalRunObject(t, h), h.facts)
	if err != nil {
		t.Fatalf("reconcile approval: %v", err)
	}
	if !outcome.Denied || outcome.Reason != "Expired" {
		t.Fatalf("got %+v, want expiry denial", outcome)
	}
}

func TestMissingApprovalReferenceOrObjectWaits(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), nil)
	run := approvalRunObject(t, h)
	run.Spec.ApprovalRef = ""
	outcome, err := h.flow.reconcileApproval(context.Background(), run, h.facts)
	if err != nil || !outcome.Pending {
		t.Fatalf("missing ref got outcome %+v err %v", outcome, err)
	}

	run.Spec.ApprovalRef = "absent"
	outcome, err = h.flow.reconcileApproval(context.Background(), run, h.facts)
	if err != nil || !outcome.Pending {
		t.Fatalf("missing object got outcome %+v err %v", outcome, err)
	}
	if _, exists := storedNonce(t, h); exists {
		t.Fatal("pending path created nonce")
	}
}

func TestForeignNamespaceRunIsIgnoredBeforeApprovalReads(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), nil)
	run := approvalRunObject(t, h)
	run.Namespace = "foreign-system"
	outcome, err := h.flow.reconcileApproval(context.Background(), run, h.facts)
	if err != nil || !outcome.Ignored {
		t.Fatalf("foreign-residence outcome %+v err %v", outcome, err)
	}
	if h.recorder.count("get:validationapproval") != 0 {
		t.Fatalf("foreign-residence run read approval: %v", h.recorder.events)
	}
	if _, exists := storedNonce(t, h); exists {
		t.Fatal("foreign-residence run consumed nonce")
	}
}

func TestEmergencySuspendSuppressesNewNonceConsumption(t *testing.T) {
	h := newApprovalFlowHarness(t, approvalTestNow.Add(time.Hour), nil)
	run := approvalRunObject(t, h)
	suspendedCtx := withEmergencySuspendFact(context.Background(), true)
	if approvalConsumptionAllowed(suspendedCtx, run, false) {
		t.Fatal("global emergency suspend permitted new nonce consumption")
	}
	outcome, err := h.flow.reconcileApprovalMode(suspendedCtx, run, h.facts, approvalConsumptionAllowed(suspendedCtx, run, false))
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Pending || outcome.Satisfied {
		t.Fatalf("suspended approval outcome %+v, want pending", outcome)
	}
	if _, found := storedNonce(t, h); found {
		t.Fatal("nonce consumed under global emergency suspend")
	}
	outcome, err = h.flow.reconcileApprovalMode(context.Background(), run, h.facts, approvalConsumptionAllowed(context.Background(), run, false))
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Satisfied {
		t.Fatalf("unsuspended approval outcome %+v, want satisfied", outcome)
	}
	if _, found := storedNonce(t, h); !found {
		t.Fatal("nonce missing after unsuspended approval consumption")
	}
}
