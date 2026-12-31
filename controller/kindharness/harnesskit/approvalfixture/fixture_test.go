package approvalfixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/approval/approvaltest"
)

func TestByteParityWithApprovaltest(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	revoked := []string{"r1"}
	got, err := BuildBundle("kimera-operator", []BundleKey{{Key: key, Issuer: "issuer-alpha"}}, revoked)
	if err != nil {
		t.Fatal(err)
	}
	want := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: key, Issuer: "issuer-alpha"}}, revoked)
	if !bytes.Equal(got, want) {
		t.Fatalf("bundle drift:\n%s\n%s", got, want)
	}
	payload := sampleReceipt(time.Unix(1_700_000_000, 0))
	receipt, err := Sign(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	if want := approvaltest.Sign(t, key, payload); receipt != want {
		t.Fatalf("receipt drift:\n%s\n%s", receipt, want)
	}
}

type absent struct{}

func (absent) LookupNonce(context.Context, string) (approval.NonceState, error) {
	return approval.NonceAbsent, nil
}

func sampleReceipt(now time.Time) Receipt {
	return NewReceipt(ReceiptFacts{Now: now, Issuer: "issuer-alpha", Audience: "kimera-operator", ClusterUID: "c", NamespaceUIDs: []string{"n"}, RecipeDigest: string(bytes.Repeat([]byte("a"), 64)), PlanDigest: string(bytes.Repeat([]byte("b"), 64)), PermittedRisk: "read_only", Nonce: "nonce-nonce-nonce-nonce-1"})
}

func TestReceiptPassesProductionVerifier(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	bundle, err := BuildBundle("kimera-operator", []BundleKey{{Key: key, Issuer: "issuer-alpha"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := approval.NewVerifier(bundle, absent{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := Sign(key, sampleReceipt(now))
	if err != nil {
		t.Fatal(err)
	}
	payload := sampleReceipt(now)
	if _, err := verifier.Verify(t.Context(), receipt, approval.RunFacts{ClusterUID: payload.ClusterUID, NamespaceUIDs: payload.NamespaceUIDs, TargetUIDs: []string{}, RecipeDigest: payload.RecipeDigest, PlanDigest: payload.PlanDigest, RecipeRisk: "read_only", Ceilings: approval.Ceilings{Operations: 8, Mutations: 16, WallClockSeconds: 600, Concurrency: 2}}); err != nil {
		t.Fatal(err)
	}
}
