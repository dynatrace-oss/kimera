// Package approvalfixture replicates the approvaltest builders without the testing import so
// harness binaries can sign receipts; parity is pinned by test.
package approvalfixture

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// BundleKey is one trust bundle entry.
type BundleKey struct {
	Key                 ed25519.PrivateKey
	Issuer              string
	NotBefore, NotAfter string
}

// Receipt is the validation-receipt/v1 payload.
type Receipt struct {
	Version       string   `json:"v"`
	Issuer        string   `json:"iss"`
	Audience      string   `json:"aud"`
	Subject       string   `json:"sub"`
	Nonce         string   `json:"nonce"`
	IssuedAt      string   `json:"iat"`
	NotBefore     string   `json:"nbf"`
	ExpiresAt     string   `json:"exp"`
	ClusterUID    string   `json:"cluster_uid"`
	NamespaceUIDs []string `json:"namespace_uids"`
	TargetUIDs    []string `json:"target_uids"`
	RecipeDigest  string   `json:"recipe_digest"`
	PlanDigest    string   `json:"plan_digest"`
	PermittedRisk string   `json:"permitted_risk"`
}

// ReceiptFacts binds a receipt to one run.
type ReceiptFacts struct {
	Now                                                                          time.Time
	Issuer, Audience, ClusterUID, RecipeDigest, PlanDigest, PermittedRisk, Nonce string
	NamespaceUIDs                                                                []string
}

// NewReceipt builds a namespace-scope payload valid for thirty minutes.
func NewReceipt(f ReceiptFacts) Receipt {
	stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	return Receipt{
		Version: "validation-receipt/v1", Issuer: f.Issuer, Audience: f.Audience, Subject: "kimera-kindharness", Nonce: f.Nonce,
		IssuedAt: stamp(f.Now), NotBefore: stamp(f.Now.Add(-time.Minute)), ExpiresAt: stamp(f.Now.Add(30 * time.Minute)),
		ClusterUID: f.ClusterUID, NamespaceUIDs: f.NamespaceUIDs, TargetUIDs: []string{}, RecipeDigest: f.RecipeDigest, PlanDigest: f.PlanDigest, PermittedRisk: f.PermittedRisk,
	}
}

// GenerateKey returns a fresh Ed25519 key.
func GenerateKey() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	return key, nil
}

func keyID(key ed25519.PrivateKey) string {
	sum := sha256.Sum256(key.Public().(ed25519.PublicKey))
	return hex.EncodeToString(sum[:])
}

// Sign produces the compact EdDSA JWS of payload.
func Sign(key ed25519.PrivateKey, payload any) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "EdDSA", "kid": keyID(key)})
	if err != nil {
		return "", fmt.Errorf("encode header: %w", err)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode payload: %w", err)
	}
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	return signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(signed))), nil
}

// BuildBundle serializes a kimera-trust-bundle/v1 document.
func BuildBundle(audience string, keys []BundleKey, revokedKids []string) ([]byte, error) {
	type keyEntry struct {
		KeyID     string `json:"kid"`
		PublicKey string `json:"public_key"`
		Issuer    string `json:"issuer"`
		NotBefore string `json:"not_before,omitempty"`
		NotAfter  string `json:"not_after,omitempty"`
	}
	entries := []keyEntry{}
	for _, k := range keys {
		entries = append(entries, keyEntry{keyID(k.Key), base64.StdEncoding.EncodeToString(k.Key.Public().(ed25519.PublicKey)), k.Issuer, k.NotBefore, k.NotAfter})
	}
	doc := map[string]any{"version": "kimera-trust-bundle/v1", "audience": audience, "keys": entries}
	if revokedKids != nil {
		doc["revoked_keys"] = revokedKids
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode trust bundle: %w", err)
	}
	return out, nil
}
