package issuer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
)

// Signer produces an Ed25519 signature over a JWS signing input. An external KMS or trusted
// signer satisfies it; KeyID must equal the lowercase hex SHA-256 of the raw public key.
type Signer interface {
	KeyID() string
	Sign(signingInput []byte) ([]byte, error)
}

// KeySigner is an in-process Ed25519 signer.
type KeySigner struct {
	private ed25519.PrivateKey
	keyID   string
}

// NewKeySigner wraps a private key.
func NewKeySigner(private ed25519.PrivateKey) (*KeySigner, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("new key signer: private key has the wrong length")
	}
	public, ok := private.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("new key signer: private key has no Ed25519 public half")
	}
	sum := sha256.Sum256(public)
	return &KeySigner{private: private, keyID: hex.EncodeToString(sum[:])}, nil
}

// GenerateKeySigner creates a signer over a fresh key from crypto/rand.
func GenerateKeySigner() (*KeySigner, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	return NewKeySigner(private)
}

// KeyID returns the key identifier the trust bundle lists.
func (s *KeySigner) KeyID() string { return s.keyID }

// PublicKey returns the key a trust bundle entry carries.
func (s *KeySigner) PublicKey() ed25519.PublicKey {
	return slices.Clone(s.private.Public().(ed25519.PublicKey))
}

// Sign signs the input.
func (s *KeySigner) Sign(signingInput []byte) ([]byte, error) {
	return ed25519.Sign(s.private, signingInput), nil
}

// Rotator signs with one active key and remembers the identifiers it retired, so operators
// know which trust bundle entries to keep until the old receipts expire.
type Rotator struct {
	mu       sync.RWMutex
	active   Signer
	previous []string
}

// NewRotator starts rotation state with an active signer.
func NewRotator(active Signer) (*Rotator, error) {
	if active == nil {
		return nil, errors.New("new rotator: active signer required")
	}
	return &Rotator{active: active, previous: []string{}}, nil
}

// KeyID returns the active key identifier.
func (r *Rotator) KeyID() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.active.KeyID()
}

// Sign signs with the active key.
func (r *Rotator) Sign(signingInput []byte) ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.active.Sign(signingInput)
}

// Rotate makes next the active signer and retires the current key identifier.
func (r *Rotator) Rotate(next Signer) error {
	if next == nil {
		return errors.New("rotate signer: next signer required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if next.KeyID() == r.active.KeyID() || slices.Contains(r.previous, next.KeyID()) {
		return errors.New("rotate signer: key already used")
	}
	r.previous = append(r.previous, r.active.KeyID())
	r.active = next
	return nil
}

// PreviousKeyIDs returns the retired key identifiers, oldest first.
func (r *Rotator) PreviousKeyIDs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.previous)
}
