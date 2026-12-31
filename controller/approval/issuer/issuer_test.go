package issuer_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/approval/issuer"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/internal/simulate"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

const (
	testIssuer   = "kimera-approver"
	testAudience = "kimera-controller"
	testSubject  = "oidc:alice"
	maxTTL       = time.Hour
	defaultTTL   = 10 * time.Minute
)

var fixedNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

type memoryAudit struct {
	mu      sync.Mutex
	records []issuer.AuditRecord
	err     error
}

func (m *memoryAudit) Record(_ context.Context, record issuer.AuditRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return m.err
	}
	m.records = append(m.records, record)
	return nil
}

// nonceStore stands in for the cluster nonce records the reconciler writes.
type nonceStore struct {
	mu    sync.Mutex
	state map[string]approval.NonceState
}

func (n *nonceStore) LookupNonce(_ context.Context, hash string) (approval.NonceState, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.state[hash], nil
}

func (n *nonceStore) set(hash string, state approval.NonceState) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.state[hash] = state
}

func newNonceStore() *nonceStore { return &nonceStore{state: map[string]approval.NonceState{}} }

func bundleJSON(t *testing.T, signers []*issuer.KeySigner, revoked []string) []byte {
	t.Helper()
	type entry struct {
		KeyID     string `json:"kid"`
		PublicKey string `json:"public_key"`
		Issuer    string `json:"issuer"`
	}
	entries := []entry{}
	for _, signer := range signers {
		entries = append(entries, entry{
			KeyID:     signer.KeyID(),
			PublicKey: base64.StdEncoding.EncodeToString(signer.PublicKey()),
			Issuer:    testIssuer,
		})
	}
	doc := map[string]any{"version": "kimera-trust-bundle/v1", "audience": testAudience, "keys": entries}
	if revoked != nil {
		doc["revoked_keys"] = revoked
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func newVerifier(t *testing.T, signers []*issuer.KeySigner, revoked []string, nonces approval.NonceLookup) *approval.Verifier {
	t.Helper()
	verifier, err := approval.NewVerifier(bundleJSON(t, signers, revoked), nonces, func() time.Time { return fixedNow })
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	return verifier
}

func newKeySigner(t *testing.T) *issuer.KeySigner {
	t.Helper()
	signer, err := issuer.GenerateKeySigner()
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func newIssuer(t *testing.T, signer issuer.Signer, audit issuer.AuditSink) *issuer.Issuer {
	t.Helper()
	svc, err := issuer.New(issuer.Config{
		Signer:   signer,
		Issuer:   testIssuer,
		Audience: testAudience,
		TTL:      defaultTTL,
		MaxTTL:   maxTTL,
		Clock:    func() time.Time { return fixedNow },
		Audit:    audit,
	})
	if err != nil {
		t.Fatalf("new issuer: %v", err)
	}
	return svc
}

func digest(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func invocations() []runplan.BoundInvocation {
	return []runplan.BoundInvocation{
		{Ordinal: 0, OperationType: "probe", PlanStepDigest: digest("step-0"), Entry: operations.Entry{Risk: "read_only"}},
		{Ordinal: 1, OperationType: "patch", PlanStepDigest: digest("step-1"), Entry: operations.Entry{Risk: "mutate_owned"}},
	}
}

func newRequest(t *testing.T) issuer.Request {
	t.Helper()
	bound := invocations()
	simulation, err := simulate.Simulate(bound, []string{"unguard"}, "kimera-system")
	if err != nil {
		t.Fatalf("simulate: %v", err)
	}
	return issuer.Request{
		Subject:       testSubject,
		ClusterUID:    "cluster-uid",
		NamespaceUIDs: []string{"ns-uid-1"},
		TargetUIDs:    []string{"target-uid-1", "target-uid-2"},
		RecipeDigest:  digest("recipe"),
		RecipeRisk:    "mutate_owned",
		PermittedRisk: "mutate_owned",
		Invocations:   bound,
		Simulation:    simulation,
	}
}

func runFacts(req issuer.Request) approval.RunFacts {
	return approval.RunFacts{
		ClusterUID:    req.ClusterUID,
		NamespaceUIDs: req.NamespaceUIDs,
		TargetUIDs:    req.TargetUIDs,
		RecipeDigest:  req.RecipeDigest,
		PlanDigest:    req.Simulation.PlanDigest,
		RecipeRisk:    req.RecipeRisk,
		Ceilings:      approval.Ceilings{Operations: 10, Mutations: 10, WallClockSeconds: 600, Concurrency: 2},
	}
}

func TestIssuedReceiptVerifiesAgainstVerifier(t *testing.T) {
	signer := newKeySigner(t)
	svc := newIssuer(t, signer, &memoryAudit{})
	req := newRequest(t)
	limit := uint32(5)
	req.Budget = &approval.Budget{Operations: &limit}

	receipt, err := svc.Issue(t.Context(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	grant, err := newVerifier(t, []*issuer.KeySigner{signer}, nil, newNonceStore()).Verify(t.Context(), receipt, runFacts(req))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if grant.Subject != testSubject || grant.Issuer != testIssuer || grant.KeyID != signer.KeyID() {
		t.Fatalf("grant identity = %+v", grant)
	}
	if grant.PermittedRisk != "mutate_owned" || grant.PlanDigest != req.Simulation.PlanDigest {
		t.Fatalf("grant binding = %+v", grant)
	}
	if !grant.NotBefore.Equal(grant.IssuedAt) || !grant.IssuedAt.Equal(fixedNow) {
		t.Fatalf("nbf %v iat %v, want both %v", grant.NotBefore, grant.IssuedAt, fixedNow)
	}
	if !grant.ExpiresAt.Equal(fixedNow.Add(defaultTTL)) {
		t.Fatalf("exp = %v", grant.ExpiresAt)
	}
	if grant.Budget == nil || grant.Budget.Operations == nil || *grant.Budget.Operations != limit {
		t.Fatalf("budget = %+v", grant.Budget)
	}
}

func TestIssuedReceiptInvalidatedByRecipeDigestChange(t *testing.T) {
	assertInvalidated(t, approval.ErrRecipeDigestMismatch, func(facts *approval.RunFacts) {
		facts.RecipeDigest = digest("other recipe")
	})
}

func TestIssuedReceiptInvalidatedByPlanDigestChange(t *testing.T) {
	assertInvalidated(t, approval.ErrPlanDigestMismatch, func(facts *approval.RunFacts) {
		facts.PlanDigest = digest("other plan")
	})
}

func TestIssuedReceiptInvalidatedByTargetUIDChange(t *testing.T) {
	assertInvalidated(t, approval.ErrTargetMismatch, func(facts *approval.RunFacts) {
		facts.TargetUIDs = []string{"target-uid-1", "target-uid-3"}
	})
}

func TestIssuedReceiptInvalidatedByNamespaceUIDChange(t *testing.T) {
	assertInvalidated(t, approval.ErrNamespaceMismatch, func(facts *approval.RunFacts) {
		facts.NamespaceUIDs = []string{"ns-uid-2"}
	})
}

func TestIssuedReceiptInvalidatedByRiskChange(t *testing.T) {
	assertInvalidated(t, approval.ErrInsufficientRisk, func(facts *approval.RunFacts) {
		facts.RecipeRisk = "destructive"
	})
}

func assertInvalidated(t *testing.T, want error, mutate func(*approval.RunFacts)) {
	t.Helper()
	signer := newKeySigner(t)
	req := newRequest(t)
	receipt, err := newIssuer(t, signer, &memoryAudit{}).Issue(t.Context(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	verifier := newVerifier(t, []*issuer.KeySigner{signer}, nil, newNonceStore())
	if _, err := verifier.Verify(t.Context(), receipt, runFacts(req)); err != nil {
		t.Fatalf("unchanged facts rejected: %v", err)
	}
	facts := runFacts(req)
	mutate(&facts)
	if _, err := verifier.Verify(t.Context(), receipt, facts); !errors.Is(err, want) {
		t.Fatalf("verify changed facts = %v, want %v", err, want)
	}
}

func TestIssueRejectsSubjectFromRequestBody(t *testing.T) {
	signer := newKeySigner(t)
	audit := &memoryAudit{}
	svc := newIssuer(t, signer, audit)
	base := newRequest(t)

	var decoded issuer.Request
	body := `{"subject":"mallory","Subject":"mallory","sub":"mallory"}`
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if decoded.Subject != "" {
		t.Fatalf("body set subject %q", decoded.Subject)
	}
	// The remaining facts come from the plan; only the subject is withheld.
	decoded.ClusterUID, decoded.NamespaceUIDs, decoded.TargetUIDs = base.ClusterUID, base.NamespaceUIDs, base.TargetUIDs
	decoded.RecipeDigest, decoded.RecipeRisk, decoded.PermittedRisk = base.RecipeDigest, base.RecipeRisk, base.PermittedRisk
	decoded.Invocations, decoded.Simulation = base.Invocations, base.Simulation

	if _, err := svc.Issue(t.Context(), decoded); !errors.Is(err, issuer.ErrSubjectRequired) {
		t.Fatalf("issue = %v, want ErrSubjectRequired", err)
	}
	encoded, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), testSubject) {
		t.Fatal("request encoding exposes the subject")
	}
}

func TestIssueRejectsRiskBelowRecipeRisk(t *testing.T) {
	svc := newIssuer(t, newKeySigner(t), &memoryAudit{})
	req := newRequest(t)
	req.PermittedRisk = "read_only"
	if _, err := svc.Issue(t.Context(), req); !errors.Is(err, issuer.ErrRiskBelowRecipe) {
		t.Fatalf("issue = %v, want ErrRiskBelowRecipe", err)
	}
}

func TestIssuerNonceUniqueAcrossIssues(t *testing.T) {
	audit := &memoryAudit{}
	svc := newIssuer(t, newKeySigner(t), audit)
	req := newRequest(t)
	seen := map[string]bool{}
	for range 200 {
		receipt, err := svc.Issue(t.Context(), req)
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		hash, err := approval.ReceiptNonceHash(receipt)
		if err != nil {
			t.Fatalf("nonce hash: %v", err)
		}
		if seen[hash] {
			t.Fatal("nonce repeated")
		}
		seen[hash] = true
	}
}

func TestIssuedReceiptReplayRejected(t *testing.T) {
	signer := newKeySigner(t)
	req := newRequest(t)
	receipt, err := newIssuer(t, signer, &memoryAudit{}).Issue(t.Context(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	nonces := newNonceStore()
	verifier := newVerifier(t, []*issuer.KeySigner{signer}, nil, nonces)
	grant, err := verifier.Verify(t.Context(), receipt, runFacts(req))
	if err != nil {
		t.Fatalf("first verify: %v", err)
	}
	nonces.set(grant.NonceHash, approval.NonceConsumed)
	if _, err := verifier.Verify(t.Context(), receipt, runFacts(req)); !errors.Is(err, approval.ErrNonceConsumed) {
		t.Fatalf("replay = %v, want ErrNonceConsumed", err)
	}
}

func TestRevokedKeyReceiptRejected(t *testing.T) {
	signer := newKeySigner(t)
	req := newRequest(t)
	receipt, err := newIssuer(t, signer, &memoryAudit{}).Issue(t.Context(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	revoked := newVerifier(t, []*issuer.KeySigner{signer}, []string{signer.KeyID()}, newNonceStore())
	if _, err := revoked.Verify(t.Context(), receipt, runFacts(req)); !errors.Is(err, approval.ErrRevokedKey) {
		t.Fatalf("verify = %v, want ErrRevokedKey", err)
	}
}

func TestKeyRotationOldKeyStillVerifiesUntilRevoked(t *testing.T) {
	oldKey, newKey := newKeySigner(t), newKeySigner(t)
	rotator, err := issuer.NewRotator(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	audit := &memoryAudit{}
	svc := newIssuer(t, rotator, audit)
	req := newRequest(t)

	oldReceipt, err := svc.Issue(t.Context(), req)
	if err != nil {
		t.Fatalf("issue old: %v", err)
	}
	if err := rotator.Rotate(newKey); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if previous := rotator.PreviousKeyIDs(); len(previous) != 1 || previous[0] != oldKey.KeyID() {
		t.Fatalf("previous = %v", previous)
	}
	newReceipt, err := svc.Issue(t.Context(), req)
	if err != nil {
		t.Fatalf("issue new: %v", err)
	}

	both := []*issuer.KeySigner{oldKey, newKey}
	trusting := newVerifier(t, both, nil, newNonceStore())
	for name, receipt := range map[string]string{"old": oldReceipt, "new": newReceipt} {
		if _, err := trusting.Verify(t.Context(), receipt, runFacts(req)); err != nil {
			t.Fatalf("%s receipt before revocation: %v", name, err)
		}
	}

	if err := svc.Revoke(t.Context(), oldKey.KeyID(), "rotation"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	revoking := newVerifier(t, both, []string{oldKey.KeyID()}, newNonceStore())
	if _, err := revoking.Verify(t.Context(), oldReceipt, runFacts(req)); !errors.Is(err, approval.ErrRevokedKey) {
		t.Fatalf("old receipt after revocation = %v, want ErrRevokedKey", err)
	}
	if _, err := revoking.Verify(t.Context(), newReceipt, runFacts(req)); err != nil {
		t.Fatalf("new receipt after revocation: %v", err)
	}
}

func TestIssueWritesAuditRecord(t *testing.T) {
	signer := newKeySigner(t)
	audit := &memoryAudit{}
	svc := newIssuer(t, signer, audit)
	req := newRequest(t)
	receipt, err := svc.Issue(t.Context(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if len(audit.records) != 1 {
		t.Fatalf("records = %d, want 1", len(audit.records))
	}
	got := audit.records[0]
	nonceHash, err := approval.ReceiptNonceHash(receipt)
	if err != nil {
		t.Fatal(err)
	}
	want := issuer.AuditRecord{
		Time:         fixedNow,
		Event:        issuer.EventIssue,
		Outcome:      issuer.OutcomeIssued,
		Issuer:       testIssuer,
		Subject:      testSubject,
		RecipeDigest: req.RecipeDigest,
		PlanDigest:   req.Simulation.PlanDigest,
		KeyID:        signer.KeyID(),
		NonceHash:    nonceHash,
	}
	if got != want {
		t.Fatalf("record = %+v, want %+v", got, want)
	}
	signature := strings.Split(receipt, ".")[2]
	if strings.Contains(strings.Join([]string{got.Reason, got.NonceHash, got.KeyID}, " "), signature) {
		t.Fatal("record holds the signature")
	}

	// A failed audit write withholds the receipt.
	audit.err = errors.New("sink down")
	if got, err := svc.Issue(t.Context(), req); err == nil || got != "" {
		t.Fatalf("issue with failing sink = %q, %v", got, err)
	}
}

func TestIssueRefusals(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*issuer.Request)
		want   error
	}{
		{"plan digest empty", func(r *issuer.Request) { r.Simulation.PlanDigest = "" }, issuer.ErrPlanMismatch},
		{"plan digest differs", func(r *issuer.Request) { r.Simulation.PlanDigest = digest("forged") }, issuer.ErrPlanMismatch},
		{"plan changed after simulation", func(r *issuer.Request) {
			r.Invocations = append([]runplan.BoundInvocation{}, r.Invocations...)
			r.Invocations[1].PlanStepDigest = digest("swapped")
		}, issuer.ErrPlanMismatch},
		{"ttl above max", func(r *issuer.Request) { r.TTL = maxTTL + time.Second }, issuer.ErrTTLTooLong},
		{"negative ttl", func(r *issuer.Request) { r.TTL = -time.Second }, issuer.ErrTTLTooLong},
		{"recipe risk understated", func(r *issuer.Request) {
			r.RecipeRisk, r.PermittedRisk = "read_only", "read_only"
		}, issuer.ErrRecipeRisk},
		{"unknown risk token", func(r *issuer.Request) { r.PermittedRisk = "root" }, nil},
		{"subject empty", func(r *issuer.Request) { r.Subject = "" }, issuer.ErrSubjectRequired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			audit := &memoryAudit{}
			svc := newIssuer(t, newKeySigner(t), audit)
			req := newRequest(t)
			tt.mutate(&req)
			receipt, err := svc.Issue(t.Context(), req)
			if err == nil || receipt != "" {
				t.Fatalf("issue = %q, %v, want refusal", receipt, err)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("issue = %v, want %v", err, tt.want)
			}
			if len(audit.records) != 1 || audit.records[0].Outcome != issuer.OutcomeRefused || audit.records[0].Reason == "" {
				t.Fatalf("refusal audit = %+v", audit.records)
			}
		})
	}
}

func TestIssueMaxTTLAccepted(t *testing.T) {
	signer := newKeySigner(t)
	req := newRequest(t)
	req.TTL = maxTTL
	receipt, err := newIssuer(t, signer, &memoryAudit{}).Issue(t.Context(), req)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	grant, err := newVerifier(t, []*issuer.KeySigner{signer}, nil, newNonceStore()).Verify(t.Context(), receipt, runFacts(req))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !grant.ExpiresAt.Equal(fixedNow.Add(maxTTL)) {
		t.Fatalf("exp = %v", grant.ExpiresAt)
	}
}

func TestIssueAfterRevokeRefused(t *testing.T) {
	signer := newKeySigner(t)
	audit := &memoryAudit{}
	svc := newIssuer(t, signer, audit)
	if err := svc.Revoke(t.Context(), signer.KeyID(), "compromise"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Issue(t.Context(), newRequest(t)); !errors.Is(err, issuer.ErrKeyRevoked) {
		t.Fatalf("issue = %v, want ErrKeyRevoked", err)
	}
	if audit.records[0].Event != issuer.EventRevoke || audit.records[0].KeyID != signer.KeyID() {
		t.Fatalf("revoke record = %+v", audit.records[0])
	}
}
