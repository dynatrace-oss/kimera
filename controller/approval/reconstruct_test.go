package approval_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
)

// proofForReceipt builds the consumption proof a durable nonce record would carry for one
// receipt: the record facts derived from the receipt's own verified content.
func proofForReceipt(receipt, keyID, issuer string, expiresAt time.Time) *approval.ConsumptionProof {
	sum := sha256.Sum256([]byte(receipt))
	return &approval.ConsumptionProof{
		NonceHash:     testNonceHash,
		ReceiptDigest: hex.EncodeToString(sum[:]),
		KeyID:         keyID,
		Issuer:        issuer,
		ExpiresAt:     expiresAt.UTC().Format(time.RFC3339),
	}
}

func TestReconstructAcceptsExpiredOrConsumedArtifactWithConsumptionProof(t *testing.T) {
	h := newHarness(t)
	payload := validPayload()
	expiry := fixedNow.Add(-time.Minute)
	payload["exp"] = expiry.Format(time.RFC3339)
	receipt := signReceipt(t, h.key, payload)
	h.nonces.setState(testNonceHash, approval.NonceConsumed)

	proof := proofForReceipt(receipt, keyIDOf(publicKeyOf(h.key)), testIssuer, expiry)
	grant, err := h.verifier.Reconstruct(receipt, validRun(), proof)
	if err != nil {
		t.Fatalf("reconstruct post-consumption artifact: %v", err)
	}
	if grant.NonceHash != testNonceHash || grant.ReceiptDigest == "" {
		t.Fatalf("reconstructed grant missing consumption identifiers: %+v", grant)
	}
	if h.nonces.callCount() != 0 {
		t.Fatalf("reconstruction consulted nonce state %d times", h.nonces.callCount())
	}
	if _, err := h.verify(context.Background(), receipt); !errors.Is(err, approval.ErrExpired) {
		t.Fatalf("control verification got %v, want expiry denial", err)
	}
}

func TestReconstructRejectsMissingConsumptionProof(t *testing.T) {
	h := newHarness(t)
	receipt := h.signValid(t)
	if _, err := h.verifier.Reconstruct(receipt, validRun(), nil); !errors.Is(err, approval.ErrConsumptionProofRequired) {
		t.Fatalf("proofless reconstruction got %v, want consumption-proof-required denial", err)
	}
}

func TestReconstructRejectsMismatchedConsumptionProof(t *testing.T) {
	h := newHarness(t)
	receipt := h.signValid(t)
	expiry := fixedNow.Add(time.Hour)
	valid := proofForReceipt(receipt, keyIDOf(publicKeyOf(h.key)), testIssuer, expiry)
	for _, tc := range []struct {
		name   string
		mutate func(*approval.ConsumptionProof)
	}{
		{name: "receipt digest", mutate: func(p *approval.ConsumptionProof) { p.ReceiptDigest = strings.Repeat("0", 64) }},
		{name: "nonce hash", mutate: func(p *approval.ConsumptionProof) { p.NonceHash = strings.Repeat("0", 64) }},
		{name: "key identifier", mutate: func(p *approval.ConsumptionProof) { p.KeyID = "other-key" }},
		{name: "issuer", mutate: func(p *approval.ConsumptionProof) { p.Issuer = testOtherIss }},
		{name: "expiry", mutate: func(p *approval.ConsumptionProof) {
			p.ExpiresAt = fixedNow.Add(2 * time.Hour).UTC().Format(time.RFC3339)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof := *valid
			tc.mutate(&proof)
			if _, err := h.verifier.Reconstruct(receipt, validRun(), &proof); !errors.Is(err, approval.ErrConsumptionProofMismatch) {
				t.Fatalf("mismatched proof got %v, want consumption-proof-mismatch denial", err)
			}
		})
	}
	if _, err := h.verifier.Reconstruct(receipt, validRun(), valid); err != nil {
		t.Fatalf("matching proof control rejected: %v", err)
	}
}

func TestReconstructIgnoresPostConsumptionRevocationState(t *testing.T) {
	h := newHarness(t)
	payload := validPayload()
	payload["iss"] = "issuer-revoked"
	receipt := signReceipt(t, h.revokedKey, payload)
	if _, err := h.verifier.Verify(context.Background(), receipt, validRun()); !errors.Is(err, approval.ErrRevokedKey) {
		t.Fatalf("control verification got %v, want revoked-key denial", err)
	}
	proof := proofForReceipt(receipt, keyIDOf(publicKeyOf(h.revokedKey)), "issuer-revoked", fixedNow.Add(time.Hour))
	if _, err := h.verifier.Reconstruct(receipt, validRun(), proof); err != nil {
		t.Fatalf("post-consumption reconstruction re-evaluated key revocation: %v", err)
	}
}

func TestReconstructRejectsMalformedForgedWrongKeyAndBindingMutation(t *testing.T) {
	h := newHarness(t)
	valid := h.signValid(t)
	tests := []struct {
		name    string
		receipt string
		run     approval.RunFacts
		want    error
	}{
		{name: "malformed", receipt: corruptSegment(valid, 1, "not-json"), run: validRun(), want: approval.ErrMalformedReceipt},
		{name: "forged signature", receipt: corruptSegment(valid, 2, strings.Repeat("A", 86)), run: validRun(), want: approval.ErrInvalidSignature},
		{name: "wrong key", receipt: signReceipt(t, h.foreignKey, validPayload()), run: validRun(), want: approval.ErrUnknownKey},
		{name: "wrong audience", receipt: signReceipt(t, h.key, mutatedPayload("aud", "other-audience")), run: validRun(), want: approval.ErrAudienceMismatch},
		{name: "wrong issuer", receipt: signReceipt(t, h.key, mutatedPayload("iss", testOtherIss)), run: validRun(), want: approval.ErrIssuerMismatch},
		{name: "wrong binding", receipt: valid, run: mutatedRun(validRun(), "cluster"), want: approval.ErrClusterMismatch},
	}
	// Cryptographic and binding rejections precede proof-content validation, so one validly
	// shaped proof serves every case; the mismatch cells live in their own test.
	proof := proofForReceipt(valid, keyIDOf(publicKeyOf(h.key)), testIssuer, fixedNow.Add(time.Hour))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := h.verifier.Reconstruct(tt.receipt, tt.run, proof)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}

	tampered := validPayload()
	tampered["cluster_uid"] = "ffffffff-ffff-4fff-8fff-ffffffffffff"
	tamperedReceipt := signReceipt(t, h.key, tampered)
	if _, err := h.verifier.Reconstruct(tamperedReceipt, validRun(), proof); !errors.Is(err, approval.ErrClusterMismatch) {
		t.Fatalf("binding mutation got %v, want cluster mismatch", err)
	}
}

func mutatedPayload(field string, value any) map[string]any {
	payload := validPayload()
	payload[field] = value
	return payload
}

func mutatedRun(run approval.RunFacts, field string) approval.RunFacts {
	if field == "cluster" {
		run.ClusterUID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
	}
	return run
}
