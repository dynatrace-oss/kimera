// Test harness for the approval verifier, built on the shared test-only
// signer and bundle factory in approvaltest. Key material is generated at
// test runtime and never leaves test binaries.
package approval_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/approval/approvaltest"
)

// fixedNow is the injected clock reading for most tests. The validity window
// of a standard test receipt straddles it.
var fixedNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

const (
	testAudience  = "kimera-operator"
	testIssuer    = "issuer-alpha"
	testOtherIss  = "issuer-beta"
	testCluster   = "0c4e2d62-3b0f-4c3a-9c2a-2f0c6f5a7d1c"
	testNonce     = "0123456789abcdef012345"
	testRecipeDig = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testPlanDig   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	// testNonceHash is the lowercase hex SHA-256 of testNonce, precomputed.
	testNonceHash = "cda7f4918ec78ed571b271a6c8719a0a4e6f834380f2b6b545ff6d54e4165f96"
)

func testNamespaces() []string { return []string{"ns-uid-1", "ns-uid-2"} }
func testTargets() []string    { return []string{"wl-uid-1"} }

// Thin local aliases over the shared test-signer machinery, so the matrix
// files read compactly.
func generateKey(t *testing.T) ed25519.PrivateKey { return approvaltest.GenerateKey(t) }
func publicKeyOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	return approvaltest.PublicKey(priv)
}
func keyIDOf(pub ed25519.PublicKey) string     { return approvaltest.KeyID(pub) }
func headerJSON(key ed25519.PrivateKey) []byte { return approvaltest.HeaderJSON(key) }
func signRaw(key ed25519.PrivateKey, header, payload []byte) string {
	return approvaltest.SignRaw(key, header, payload)
}
func signReceipt(t *testing.T, key ed25519.PrivateKey, payload any) string {
	return approvaltest.Sign(t, key, payload)
}

func marshal(t *testing.T, x any) []byte {
	t.Helper()
	b, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// bundleKeySpec keeps the pre-refactor name as an alias of the shared type.
type bundleKeySpec = approvaltest.BundleKey

// buildBundle serializes the standard-audience test trust bundle.
func buildBundle(t *testing.T, keys []bundleKeySpec, revokedKids []string) []byte {
	t.Helper()
	return approvaltest.BuildBundle(t, testAudience, keys, revokedKids)
}

// validPayload returns a receipt payload that passes verification against the
// standard harness, as a mutable map for field-level mutation.
func validPayload() map[string]any {
	return map[string]any{
		"v":              "validation-receipt/v1",
		"iss":            testIssuer,
		"aud":            testAudience,
		"sub":            "approver@example.com",
		"nonce":          testNonce,
		"iat":            fixedNow.Add(-30 * time.Minute).Format(time.RFC3339),
		"nbf":            fixedNow.Add(-time.Hour).Format(time.RFC3339),
		"exp":            fixedNow.Add(time.Hour).Format(time.RFC3339),
		"cluster_uid":    testCluster,
		"namespace_uids": testNamespaces(),
		"target_uids":    testTargets(),
		"recipe_digest":  testRecipeDig,
		"plan_digest":    testPlanDig,
		"permitted_risk": "read_only",
		"budget": map[string]any{
			"operations":         1,
			"mutations":          2,
			"wall_clock_seconds": 900,
			"concurrency":        1,
		},
	}
}

// validRun returns the run facts matching validPayload.
func validRun() approval.RunFacts {
	return approval.RunFacts{
		ClusterUID:    testCluster,
		NamespaceUIDs: testNamespaces(),
		TargetUIDs:    testTargets(),
		RecipeDigest:  testRecipeDig,
		PlanDigest:    testPlanDig,
		RecipeRisk:    "read_only",
		Ceilings: approval.Ceilings{
			Operations:       4,
			Mutations:        8,
			WallClockSeconds: 3600,
			Concurrency:      2,
		},
	}
}

// fakeNonces is the test NonceLookup: lookup-only, keyed by nonce hash,
// records calls, injects errors. The zero value of the map is NonceAbsent.
type fakeNonces struct {
	mu     sync.Mutex
	states map[string]approval.NonceState
	err    error
	calls  int
	seen   []string
}

func (f *fakeNonces) LookupNonce(_ context.Context, nonceHash string) (approval.NonceState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.seen = append(f.seen, nonceHash)
	if f.err != nil {
		return approval.NonceAbsent, f.err
	}
	return f.states[nonceHash], nil
}

func (f *fakeNonces) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeNonces) setState(nonceHash string, state approval.NonceState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.states[nonceHash] = state
}

func (f *fakeNonces) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// harness bundles a verifier with its keys, nonce store and matching facts.
type harness struct {
	key        ed25519.PrivateKey // trusted, issuer-alpha
	otherKey   ed25519.PrivateKey // trusted, issuer-beta (second bundle entry)
	foreignKey ed25519.PrivateKey // absent from the bundle
	revokedKey ed25519.PrivateKey // in bundle keys and in revoked_keys
	nonces     *fakeNonces
	verifier   *approval.Verifier
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{
		key:        generateKey(t),
		otherKey:   generateKey(t),
		foreignKey: generateKey(t),
		revokedKey: generateKey(t),
		nonces:     &fakeNonces{states: map[string]approval.NonceState{}},
	}
	bundle := buildBundle(t, []bundleKeySpec{
		{Key: h.key, Issuer: testIssuer},
		{Key: h.otherKey, Issuer: testOtherIss},
		{Key: h.revokedKey, Issuer: "issuer-revoked"},
	}, []string{keyIDOf(publicKeyOf(h.revokedKey))})
	v, err := approval.NewVerifier(bundle, h.nonces, func() time.Time { return fixedNow })
	if err != nil {
		t.Fatal(err)
	}
	h.verifier = v
	return h
}

// signValid produces a receipt for the standard payload signed by the harness key.
func (h *harness) signValid(t *testing.T) string {
	t.Helper()
	return signReceipt(t, h.key, validPayload())
}

// verify is a shorthand for verification against the standard run facts.
func (h *harness) verify(ctx context.Context, receipt string) (*approval.Grant, error) {
	return h.verifier.Verify(ctx, receipt, validRun())
}

// corruptSegment replaces one segment of a compact JWS with raw text.
func corruptSegment(receipt string, index int, replacement string) string {
	parts := strings.Split(receipt, ".")
	if len(parts) != 3 || index < 0 || index > 2 {
		panic("corruptSegment: bad input")
	}
	parts[index] = replacement
	return strings.Join(parts, ".")
}
