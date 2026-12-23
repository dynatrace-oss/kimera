// Package approvaltest is the test-only signer and trust-bundle factory for
// the approval receipt family. It exists for tests of the verifier and for
// future receipt-issuing consumers (TICKET). Key material is generated at
// test runtime: no private keys exist in tracked fixtures, and this package
// must never be imported outside test code.
package approvaltest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// GenerateKey returns a fresh Ed25519 test key. Keys exist only inside the
// calling test binary.
func GenerateKey(tb testing.TB) ed25519.PrivateKey {
	tb.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return priv
}

// PublicKey extracts the public half of a generated key.
func PublicKey(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

// KeyID derives the receipt key identifier: lowercase hex SHA-256 of the raw
// 32-byte public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// HeaderJSON builds the exactly-two-member JWS header for a key.
func HeaderJSON(key ed25519.PrivateKey) []byte {
	b, err := json.Marshal(map[string]string{
		"alg": "EdDSA",
		"kid": KeyID(PublicKey(key)),
	})
	if err != nil {
		panic(err)
	}
	return b
}

// SignRaw signs arbitrary header and payload bytes and assembles the compact
// JWS. It is the foundation for both valid and deliberately invalid receipts:
// corrupting inputs before or after signing is the caller's tool for the
// negative matrix.
func SignRaw(key ed25519.PrivateKey, header, payload []byte) string {
	h := base64.RawURLEncoding.EncodeToString(header)
	p := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(key, []byte(h+"."+p))
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Sign marshals a payload object and signs it under the correct header.
func Sign(tb testing.TB, key ed25519.PrivateKey, payload any) string {
	tb.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		tb.Fatal(err)
	}
	return SignRaw(key, HeaderJSON(key), b)
}

// BundleKey describes one key entry in a test trust bundle. Empty NotBefore
// or NotAfter omits the member.
type BundleKey struct {
	Key       ed25519.PrivateKey
	Issuer    string
	NotBefore string
	NotAfter  string
}

// BuildBundle serializes a strict kimera-trust-bundle/v1 JSON document.
func BuildBundle(tb testing.TB, audience string, keys []BundleKey, revokedKids []string) []byte {
	tb.Helper()
	type keyEntry struct {
		KeyID     string `json:"kid"`
		PublicKey string `json:"public_key"`
		Issuer    string `json:"issuer"`
		NotBefore string `json:"not_before,omitempty"`
		NotAfter  string `json:"not_after,omitempty"`
	}
	entries := []keyEntry{}
	for _, k := range keys {
		entries = append(entries, keyEntry{
			KeyID:     KeyID(PublicKey(k.Key)),
			PublicKey: base64.StdEncoding.EncodeToString(PublicKey(k.Key)),
			Issuer:    k.Issuer,
			NotBefore: k.NotBefore,
			NotAfter:  k.NotAfter,
		})
	}
	doc := map[string]any{
		"version":  "kimera-trust-bundle/v1",
		"audience": audience,
		"keys":     entries,
	}
	if revokedKids != nil {
		doc["revoked_keys"] = revokedKids
	}
	b, err := json.Marshal(doc)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}
