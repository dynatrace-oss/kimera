// Package approval verifies signed validation receipts: RFC 7515 compact JWS
// documents with an EdDSA (Ed25519) signature, a strict payload schema, and
// binding equality against the run facts they authorize. Verification is
// fail-closed, offline, and free of wall-clock reads: time and nonce state
// are injected. The package is the single parsing authority for the receipt
// schema family; no claims may be duplicated into other objects.
package approval

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/dynatrace-oss/kimera/controller/operations/riskorder"
)

// Denial dimensions. Verification failures wrap exactly one of these
// sentinels; any detail attached is a static constraint name, never artifact
// content. The dimensions follow the seed's ordered fail-closed sequence:
// parse strictness, key trust, signature, issuer, audience, expiry window,
// nonce state, binding equality.
var (
	ErrMalformedReceipt       = errors.New("malformed approval receipt")
	ErrUnknownKey             = errors.New("unknown approval key identifier")
	ErrRevokedKey             = errors.New("revoked approval key")
	ErrKeyOutsideValidity     = errors.New("approval key outside its validity window")
	ErrInvalidSignature       = errors.New("invalid approval receipt signature")
	ErrIssuerMismatch         = errors.New("approval issuer mismatch")
	ErrAudienceMismatch       = errors.New("approval audience mismatch")
	ErrNotYetValid            = errors.New("approval receipt not yet valid")
	ErrExpired                = errors.New("approval receipt expired")
	ErrNonceConsumed          = errors.New("approval nonce already consumed")
	ErrReceiptRevoked         = errors.New("approval receipt revoked")
	ErrNonceStateUnverifiable = errors.New("approval nonce state unverifiable")
	ErrClusterMismatch        = errors.New("approval cluster binding mismatch")
	ErrNamespaceMismatch      = errors.New("approval namespace binding mismatch")
	ErrTargetMismatch         = errors.New("approval target binding mismatch")
	ErrRecipeDigestMismatch   = errors.New("approval recipe digest mismatch")
	ErrPlanDigestMismatch     = errors.New("approval plan digest mismatch")
	ErrInsufficientRisk       = errors.New("approval risk ordering denial")
	ErrBudgetExceedsCeiling   = errors.New("approval budget exceeds ceiling")

	// ErrConsumptionProofRequired marks reconstruction attempted without the typed
	// consumption evidence. ErrConsumptionProofMismatch marks consumption evidence that
	// does not bind the verified receipt content.
	ErrConsumptionProofRequired = errors.New("approval consumption proof required")
	ErrConsumptionProofMismatch = errors.New("approval consumption proof mismatch")

	// ErrInvalidBundle marks trust-bundle load failures. It is operator
	// configuration, not a receipt denial, and the families never overlap.
	ErrInvalidBundle = errors.New("invalid trust bundle")
)

// NonceState is the durable replay/revocation state of a nonce, mirroring
// the cluster-scoped ApprovalNonce record of seed D7.
type NonceState int

const (
	// NonceAbsent means no record exists; the receipt may proceed.
	NonceAbsent NonceState = iota
	// NonceConsumed means the nonce already opened a run: replay.
	NonceConsumed
	// NonceRevoked means the receipt was revoked before consumption.
	NonceRevoked
)

// NonceLookup is the read-only seam to the durable nonce store. The verifier
// never creates records; atomic creation in state Consumed is the
// reconciler's one-use control (seed D7). Implementations receive only the
// lowercase hex SHA-256 of the nonce — the raw nonce never leaves the
// verifier — and key the cluster-scoped ApprovalNonce object as
// `nonce-<hash>`; NonceObjectNameFromHash implements that derivation. A
// lookup error is a denial: unverifiable state fails closed.
type NonceLookup interface {
	LookupNonce(ctx context.Context, nonceHash string) (NonceState, error)
}

// NonceObjectNameFromHash returns `nonce-<nonceHash>` per seed D7; it takes
// the hash because no public API requires the raw nonce after verification (A3.6).
func NonceObjectNameFromHash(nonceHash string) string {
	return "nonce-" + nonceHash
}

// nonceLookupError preserves the store cause for errors.Is/errors.As while
// Error never interpolates anything, so the denial text stays static (A3.5).
type nonceLookupError struct{ cause error }

func (e nonceLookupError) Error() string { return ErrNonceStateUnverifiable.Error() }
func (e nonceLookupError) Is(target error) bool {
	return target == ErrNonceStateUnverifiable
}
func (e nonceLookupError) Unwrap() error { return e.cause }

func nonceHash(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}

// Ceilings are the operator/run hard ceilings the receipt budget may only
// lower. All four dimensions are mandatory inputs.
type Ceilings struct {
	Operations       uint32
	Mutations        uint32
	WallClockSeconds uint32
	Concurrency      uint32
}

// Budget is the optional narrowing a receipt carries. A nil member means the
// receipt does not narrow that dimension.
type Budget struct {
	Operations       *uint32
	Mutations        *uint32
	WallClockSeconds *uint32
	Concurrency      *uint32
}

// RunFacts are the run's side of binding equality: the facts the reconciler
// established independently (cluster UID resolution, digest pinning, recipe
// risk) plus the operative ceilings.
type RunFacts struct {
	ClusterUID    string
	NamespaceUIDs []string
	TargetUIDs    []string
	RecipeDigest  string
	PlanDigest    string
	RecipeRisk    string
	Ceilings      Ceilings
}

// Grant is the verified content of an accepted receipt. Subject is
// authoritative signed evidence for the separate current-RBAC/policy check;
// the verifier never compares it with any untrusted object field. NonceHash,
// ReceiptDigest, KeyID, Issuer and ExpiresAt carry everything the reconciler
// needs to create the ApprovalNonce record of seed D7. The raw nonce is
// deliberately absent (A3.6): the hash is sufficient for record creation and
// equality, and exporting the raw value would make accidental persistence or
// logging easy.
type Grant struct {
	Subject       string
	Issuer        string
	NonceHash     string
	ReceiptDigest string
	KeyID         string
	IssuedAt      time.Time
	NotBefore     time.Time
	ExpiresAt     time.Time
	ClusterUID    string
	NamespaceUIDs []string
	TargetUIDs    []string
	RecipeDigest  string
	PlanDigest    string
	PermittedRisk string
	Budget        *Budget
}

// Verifier checks receipts against one parsed trust bundle. It is immutable
// after construction and safe for concurrent use.
type Verifier struct {
	audience string
	keys     map[string]trustKey
	revoked  map[string]bool
	nonces   NonceLookup
	clock    func() time.Time
}

// NewVerifier parses a strict JSON kimera-trust-bundle/v1 document and
// constructs a verifier. The nonce lookup and clock are mandatory: the
// library never reads wall time and never treats missing state as absence.
func NewVerifier(bundleJSON []byte, nonces NonceLookup, clock func() time.Time) (*Verifier, error) {
	if nonces == nil {
		return nil, errors.New("construct verifier: nonce lookup required")
	}
	if clock == nil {
		return nil, errors.New("construct verifier: clock required")
	}
	bundle, err := parseTrustBundle(bundleJSON)
	if err != nil {
		return nil, err
	}
	return &Verifier{
		audience: bundle.audience,
		keys:     bundle.keys,
		revoked:  bundle.revoked,
		nonces:   nonces,
		clock:    clock,
	}, nil
}

// Verify checks one compact-JWS receipt against the trust bundle, the nonce
// store, and the run facts, in the seed's fail-closed order: parse
// strictness, kid in trusted set, signature, issuer, audience, expiry
// window, nonce-not-consumed, receipt-not-revoked, binding equality. Any
// failure is a denial wrapping one dimension sentinel; success returns the
// grant. Verification is pure computation plus the single nonce lookup: no
// network and no mutation. The injected clock supplies the time.
func (v *Verifier) Verify(ctx context.Context, receipt string, run RunFacts) (*Grant, error) {
	parsed, err := parseReceipt(receipt)
	if err != nil {
		return nil, err
	}
	now := v.clock()

	key, err := v.verifyCryptographicFacts(parsed, now, true)
	if err != nil {
		return nil, err
	}
	if now.Before(parsed.notBefore) {
		return nil, ErrNotYetValid
	}
	if !now.Before(parsed.expiresAt) {
		return nil, ErrExpired
	}

	hash := nonceHash(parsed.payload.Nonce)
	state, err := v.nonces.LookupNonce(ctx, hash)
	if err != nil {
		return nil, nonceLookupError{cause: err}
	}
	switch state {
	case NonceAbsent:
	case NonceConsumed:
		return nil, ErrNonceConsumed
	case NonceRevoked:
		return nil, ErrReceiptRevoked
	default:
		// A state outside the enum is a malformed store implementation;
		// unverifiable state fails closed exactly like a lookup error.
		return nil, ErrNonceStateUnverifiable
	}

	if err := checkBinding(parsed, run); err != nil {
		return nil, err
	}
	return buildGrant(parsed, receipt, key, hash), nil
}

// ConsumptionProof is the typed consumption-evidence input Reconstruct requires: the facts the
// durable nonce record stored when this run consumed the receipt. Every field is validated
// against the verified receipt content, so the proof binds the exact artifact the record
// consumed; a proof that binds a different artifact is a mismatch denial.
type ConsumptionProof struct {
	NonceHash     string
	ReceiptDigest string
	KeyID         string
	Issuer        string
	ExpiresAt     string
}

// ReceiptNonceHash derives the durable nonce-record lookup key from one receipt without
// verifying anything. The result is a lookup key only, never evidence: verification and
// reconstruction remain the single authority on receipt validity.
func ReceiptNonceHash(receipt string) (string, error) {
	parsed, err := parseReceipt(receipt)
	if err != nil {
		return "", err
	}
	return nonceHash(parsed.payload.Nonce), nil
}

// Reconstruct verifies post-consumption artifact identity and binding while ignoring expiry,
// nonce state and revocation. It is authorized only by independent consumption evidence, and
// the typed proof is that evidence at the boundary: reconstruction is impossible without it,
// and it must bind the verified artifact exactly.
func (v *Verifier) Reconstruct(receipt string, run RunFacts, proof *ConsumptionProof) (*Grant, error) {
	if proof == nil {
		return nil, ErrConsumptionProofRequired
	}
	parsed, err := parseReceipt(receipt)
	if err != nil {
		return nil, err
	}
	key, err := v.verifyCryptographicFacts(parsed, time.Time{}, false)
	if err != nil {
		return nil, err
	}
	if err := checkBinding(parsed, run); err != nil {
		return nil, err
	}
	grant := buildGrant(parsed, receipt, key, nonceHash(parsed.payload.Nonce))
	if proof.NonceHash != grant.NonceHash || proof.ReceiptDigest != grant.ReceiptDigest || proof.KeyID != grant.KeyID || proof.Issuer != grant.Issuer || !proofExpiresAtMatches(proof.ExpiresAt, grant.ExpiresAt) {
		return nil, ErrConsumptionProofMismatch
	}
	return grant, nil
}

func proofExpiresAtMatches(encoded string, instant time.Time) bool {
	parsed, err := time.Parse(time.RFC3339, encoded)
	return err == nil && parsed.Equal(instant)
}

// verifyCryptographicFacts shares signature, issuer and audience checks. evaluateTemporalTrust
// is true only for opening verification.
func (v *Verifier) verifyCryptographicFacts(parsed *parsedReceipt, now time.Time, evaluateTemporalTrust bool) (trustKey, error) {
	key, ok := v.keys[parsed.keyID]
	if !ok {
		return trustKey{}, ErrUnknownKey
	}
	if evaluateTemporalTrust {
		if v.revoked[parsed.keyID] {
			return trustKey{}, ErrRevokedKey
		}
		if key.notBefore != nil && now.Before(*key.notBefore) {
			return trustKey{}, ErrKeyOutsideValidity
		}
		if key.notAfter != nil && !now.Before(*key.notAfter) {
			return trustKey{}, ErrKeyOutsideValidity
		}
	}
	if !ed25519.Verify(key.publicKey, []byte(parsed.signedInput), parsed.signature) {
		return trustKey{}, ErrInvalidSignature
	}
	if parsed.payload.Issuer != key.issuer {
		return trustKey{}, ErrIssuerMismatch
	}
	if parsed.payload.Audience != v.audience {
		return trustKey{}, ErrAudienceMismatch
	}
	return key, nil
}

// checkBinding compares the verified payload with the run facts: exact
// cluster, order-independent distinct-set equality on namespace and target
// UIDs, exact digest equality, risk ordering, and ceiling discipline.
func checkBinding(parsed *parsedReceipt, run RunFacts) error {
	p := parsed.payload
	if p.ClusterUID != run.ClusterUID {
		return ErrClusterMismatch
	}
	if !sameUIDSet(p.NamespaceUIDs, run.NamespaceUIDs) {
		return ErrNamespaceMismatch
	}
	if !sameUIDSet(p.TargetUIDs, run.TargetUIDs) {
		return ErrTargetMismatch
	}
	if p.RecipeDigest != run.RecipeDigest {
		return ErrRecipeDigestMismatch
	}
	if p.PlanDigest != run.PlanDigest {
		return ErrPlanDigestMismatch
	}
	if err := checkRiskOrdering(p.PermittedRisk, run.RecipeRisk); err != nil {
		return err
	}
	return checkBudget(parsed.budget, run.Ceilings)
}

func sameUIDSet(signed, expected []string) bool {
	if len(signed) != len(expected) {
		return false
	}
	a := slices.Clone(signed)
	b := slices.Clone(expected)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// checkRiskOrdering delegates to the single operation-registry implementation of
// the frozen O1 total order. Unknown or unranked tokens on either side are denied; the
// approval package never imports handler code or the registry document.
func checkRiskOrdering(permitted, recipe string) error {
	granted, err := riskorder.Rank(permitted)
	if err != nil {
		return fmt.Errorf("%w: receipt risk token not in ordering", ErrInsufficientRisk)
	}
	required, err := riskorder.Rank(recipe)
	if err != nil {
		return fmt.Errorf("%w: recipe risk token not in ordering", ErrInsufficientRisk)
	}
	if granted < required {
		return fmt.Errorf("%w: below recipe risk", ErrInsufficientRisk)
	}
	return nil
}

func checkBudget(budget *Budget, ceilings Ceilings) error {
	if budget == nil {
		return nil
	}
	for _, dim := range []struct {
		narrowing *uint32
		ceiling   uint32
	}{
		{budget.Operations, ceilings.Operations},
		{budget.Mutations, ceilings.Mutations},
		{budget.WallClockSeconds, ceilings.WallClockSeconds},
		{budget.Concurrency, ceilings.Concurrency},
	} {
		if dim.narrowing != nil && *dim.narrowing > dim.ceiling {
			return ErrBudgetExceedsCeiling
		}
	}
	return nil
}

func buildGrant(parsed *parsedReceipt, receipt string, key trustKey, hash string) *Grant {
	p := parsed.payload
	sum := sha256.Sum256([]byte(receipt))
	grant := &Grant{
		Subject:       p.Subject,
		Issuer:        p.Issuer,
		NonceHash:     hash,
		ReceiptDigest: hex.EncodeToString(sum[:]),
		KeyID:         key.id,
		IssuedAt:      parsed.issuedAt,
		NotBefore:     parsed.notBefore,
		ExpiresAt:     parsed.expiresAt,
		ClusterUID:    p.ClusterUID,
		NamespaceUIDs: slices.Clone(p.NamespaceUIDs),
		TargetUIDs:    slices.Clone(p.TargetUIDs),
		RecipeDigest:  p.RecipeDigest,
		PlanDigest:    p.PlanDigest,
		PermittedRisk: p.PermittedRisk,
	}
	if parsed.budget != nil {
		narrowing := *parsed.budget
		grant.Budget = &narrowing
	}
	return grant
}
