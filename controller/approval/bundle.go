package approval

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"time"
)

const (
	bundleVersion    = "kimera-trust-bundle/v1"
	maxBundleKeys    = 64
	maxRevokedKeys   = 256
	maxAudienceChars = 128
)

type bundleDocument struct {
	Version  string `json:"version"`
	Audience string `json:"audience"`
	Keys     []struct {
		KeyID     string  `json:"kid"`
		PublicKey string  `json:"public_key"`
		Issuer    string  `json:"issuer"`
		NotBefore *string `json:"not_before"`
		NotAfter  *string `json:"not_after"`
	} `json:"keys"`
	RevokedKeys []string `json:"revoked_keys"`
}

type trustKey struct {
	id        string
	publicKey ed25519.PublicKey
	issuer    string
	notBefore *time.Time
	notAfter  *time.Time
}

type parsedBundle struct {
	audience string
	keys     map[string]trustKey
	revoked  map[string]bool
}

func invalidBundle(constraint string) error {
	return fmt.Errorf("parse trust bundle: %w: %s", ErrInvalidBundle, constraint)
}

// parseTrustBundle decodes the strict JSON bundle: no unknown or nullable
// members (A3.2); key ids pin the public key's SHA-256 against trust redirection.
func parseTrustBundle(bundleJSON []byte) (*parsedBundle, error) {
	if err := rejectJSONNull(bundleJSON); err != nil {
		return nil, invalidBundle("document json")
	}
	var doc bundleDocument
	if err := json.Unmarshal(bundleJSON, &doc, json.RejectUnknownMembers(true)); err != nil {
		return nil, invalidBundle("document json")
	}
	if doc.Version != bundleVersion {
		return nil, invalidBundle("version")
	}
	if len(doc.Audience) == 0 || len(doc.Audience) > maxAudienceChars {
		return nil, invalidBundle("audience length")
	}
	if len(doc.Keys) == 0 || len(doc.Keys) > maxBundleKeys {
		return nil, invalidBundle("key count")
	}

	bundle := &parsedBundle{
		audience: doc.Audience,
		keys:     map[string]trustKey{},
		revoked:  map[string]bool{},
	}
	for _, entry := range doc.Keys {
		key, err := parseBundleKey(entry)
		if err != nil {
			return nil, err
		}
		if _, dup := bundle.keys[key.id]; dup {
			return nil, invalidBundle("duplicate key identifier")
		}
		bundle.keys[key.id] = key
	}
	if len(doc.RevokedKeys) > maxRevokedKeys {
		return nil, invalidBundle("revoked count")
	}
	for _, fingerprint := range doc.RevokedKeys {
		if !isLowerHex64(fingerprint) {
			return nil, invalidBundle("revoked fingerprint shape")
		}
		if bundle.revoked[fingerprint] {
			return nil, invalidBundle("duplicate revoked fingerprint")
		}
		bundle.revoked[fingerprint] = true
	}
	return bundle, nil
}

func parseBundleKey(entry struct {
	KeyID     string  `json:"kid"`
	PublicKey string  `json:"public_key"`
	Issuer    string  `json:"issuer"`
	NotBefore *string `json:"not_before"`
	NotAfter  *string `json:"not_after"`
}) (trustKey, error) {
	if !isLowerHex64(entry.KeyID) {
		return trustKey{}, invalidBundle("key identifier shape")
	}
	publicKey, err := decodePublicKey(entry.PublicKey)
	if err != nil {
		return trustKey{}, invalidBundle("public key encoding")
	}
	sum := sha256.Sum256(publicKey)
	if hex.EncodeToString(sum[:]) != entry.KeyID {
		return trustKey{}, invalidBundle("key identifier does not match public key")
	}
	if len(entry.Issuer) == 0 || len(entry.Issuer) > maxIssuerChars {
		return trustKey{}, invalidBundle("issuer length")
	}
	key := trustKey{
		id:        entry.KeyID,
		publicKey: ed25519.PublicKey(publicKey),
		issuer:    entry.Issuer,
	}
	if entry.NotBefore != nil {
		t, err := parseTimestamp(*entry.NotBefore)
		if err != nil {
			return trustKey{}, invalidBundle("not_before shape")
		}
		key.notBefore = &t
	}
	if entry.NotAfter != nil {
		t, err := parseTimestamp(*entry.NotAfter)
		if err != nil {
			return trustKey{}, invalidBundle("not_after shape")
		}
		key.notAfter = &t
	}
	if key.notBefore != nil && key.notAfter != nil && !key.notAfter.After(*key.notBefore) {
		return trustKey{}, invalidBundle("key window inverted")
	}
	return key, nil
}

// decodePublicKey requires canonical padded standard base64 of exactly the
// raw 32-byte Ed25519 public key.
func decodePublicKey(encoded string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key length")
	}
	if base64.StdEncoding.EncodeToString(decoded) != encoded {
		return nil, fmt.Errorf("non-canonical encoding")
	}
	return decoded, nil
}
