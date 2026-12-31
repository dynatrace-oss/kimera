// Package issuer signs approval receipts the approval verifier accepts. It binds the receipt
// to a recomputed plan digest and to the subject its caller authenticated, and records every
// issue and refusal to an audit sink. Trust bundles belong to the operator: this package never
// edits one.
package issuer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/internal/runplan"
	"github.com/dynatrace-oss/kimera/controller/internal/simulate"
	"github.com/dynatrace-oss/kimera/controller/operations/riskorder"
)

const (
	receiptVersion = "validation-receipt/v1"
	jwsAlgorithm   = "EdDSA"
	// maxReceiptBytes is the verifier's compact-JWS bound.
	maxReceiptBytes = 4096
	// nonceBytes gives 128 random bits, 22 base64url characters.
	nonceBytes = 16
)

// Refusal reasons. Issue wraps exactly one of these when it declines.
var (
	ErrSubjectRequired = errors.New("issue receipt: authenticated subject required")
	ErrRiskBelowRecipe = errors.New("issue receipt: permitted risk below recipe risk")
	ErrRecipeRisk      = errors.New("issue receipt: recipe risk below an operation risk")
	ErrPlanMismatch    = errors.New("issue receipt: simulation plan digest does not match the plan")
	ErrTTLTooLong      = errors.New("issue receipt: ttl exceeds the configured maximum")
	ErrKeyRevoked      = errors.New("issue receipt: signing key is revoked")
	ErrBadSignature    = errors.New("issue receipt: signer returned an invalid signature")
)

// Audit outcomes and events.
const (
	EventIssue  = "issue"
	EventRevoke = "revoke"

	OutcomeIssued  = "issued"
	OutcomeRefused = "refused"
	OutcomeRevoked = "revoked"
)

// AuditRecord is one audit entry. It never holds the receipt, the signature or the raw nonce.
type AuditRecord struct {
	Time         time.Time
	Event        string
	Outcome      string
	Issuer       string
	Subject      string
	RecipeDigest string
	PlanDigest   string
	KeyID        string
	// NonceHash is the hex SHA-256 of the nonce, the same key the verifier looks up.
	NonceHash string
	Reason    string
}

// AuditSink stores audit records. A failed write fails the operation it describes.
type AuditSink interface {
	Record(ctx context.Context, record AuditRecord) error
}

// Request is one issuing request. Subject comes from the caller's authentication layer and has
// no JSON name, so no request body can set it. The caller's authorization layer also decides
// PermittedRisk; this package only checks it against the recipe.
type Request struct {
	Subject       string `json:"-"`
	ClusterUID    string
	NamespaceUIDs []string
	TargetUIDs    []string
	RecipeDigest  string
	RecipeRisk    string
	PermittedRisk string
	Budget        *approval.Budget
	Invocations   []runplan.BoundInvocation
	Simulation    simulate.Response
	// TTL of zero selects the issuer default.
	TTL time.Duration
}

// Config configures an Issuer. Every field is mandatory.
type Config struct {
	Signer   Signer
	Issuer   string
	Audience string
	TTL      time.Duration
	MaxTTL   time.Duration
	Clock    func() time.Time
	Audit    AuditSink
}

// Issuer signs receipts. It is safe for concurrent use.
type Issuer struct {
	signer   Signer
	issuer   string
	audience string
	ttl      time.Duration
	maxTTL   time.Duration
	clock    func() time.Time
	audit    AuditSink

	mu      sync.RWMutex
	revoked map[string]bool
}

// New validates the configuration and returns an Issuer.
func New(cfg Config) (*Issuer, error) {
	switch {
	case cfg.Signer == nil:
		return nil, errors.New("new issuer: signer required")
	case cfg.Clock == nil:
		return nil, errors.New("new issuer: clock required")
	case cfg.Audit == nil:
		return nil, errors.New("new issuer: audit sink required")
	case cfg.Issuer == "" || cfg.Audience == "":
		return nil, errors.New("new issuer: issuer and audience required")
	case cfg.TTL <= 0 || cfg.MaxTTL < cfg.TTL:
		return nil, errors.New("new issuer: ttl must be positive and not above max ttl")
	}
	return &Issuer{
		signer:   cfg.Signer,
		issuer:   cfg.Issuer,
		audience: cfg.Audience,
		ttl:      cfg.TTL,
		maxTTL:   cfg.MaxTTL,
		clock:    cfg.Clock,
		audit:    cfg.Audit,
		revoked:  map[string]bool{},
	}, nil
}

// Revoke records that a key identifier is revoked and stops this issuer signing with it. The
// trust bundle is the verifier's source of revocation and stays an operator change.
func (i *Issuer) Revoke(ctx context.Context, keyID, reason string) error {
	i.mu.Lock()
	i.revoked[keyID] = true
	i.mu.Unlock()
	err := i.audit.Record(ctx, AuditRecord{
		Time:    i.clock().UTC(),
		Event:   EventRevoke,
		Outcome: OutcomeRevoked,
		Issuer:  i.issuer,
		KeyID:   keyID,
		Reason:  reason,
	})
	if err != nil {
		return fmt.Errorf("record revocation: %w", err)
	}
	return nil
}

// Issue validates the request and returns a signed compact-JWS receipt. The audit record is
// written before the receipt is returned, and a failed write withholds the receipt.
func (i *Issuer) Issue(ctx context.Context, req Request) (string, error) {
	record := AuditRecord{
		Time:         i.clock().UTC(),
		Event:        EventIssue,
		Issuer:       i.issuer,
		Subject:      req.Subject,
		RecipeDigest: req.RecipeDigest,
		PlanDigest:   req.Simulation.PlanDigest,
	}
	receipt, err := i.build(req, &record)
	if err != nil {
		record.Outcome = OutcomeRefused
		record.Reason = err.Error()
		if auditErr := i.audit.Record(ctx, record); auditErr != nil {
			return "", errors.Join(err, fmt.Errorf("record refusal: %w", auditErr))
		}
		return "", err
	}
	record.Outcome = OutcomeIssued
	if err := i.audit.Record(ctx, record); err != nil {
		return "", fmt.Errorf("record issue: %w", err)
	}
	return receipt, nil
}

type payload struct {
	Version       string          `json:"v"`
	Issuer        string          `json:"iss"`
	Audience      string          `json:"aud"`
	Subject       string          `json:"sub"`
	Nonce         string          `json:"nonce"`
	IssuedAt      string          `json:"iat"`
	NotBefore     string          `json:"nbf"`
	ExpiresAt     string          `json:"exp"`
	ClusterUID    string          `json:"cluster_uid"`
	NamespaceUIDs []string        `json:"namespace_uids"`
	TargetUIDs    []string        `json:"target_uids"`
	RecipeDigest  string          `json:"recipe_digest"`
	PlanDigest    string          `json:"plan_digest"`
	PermittedRisk string          `json:"permitted_risk"`
	Budget        *budgetDocument `json:"budget,omitempty"`
}

// budgetDocument omits unset members because the verifier rejects JSON null.
type budgetDocument struct {
	Operations       *uint32 `json:"operations,omitempty"`
	Mutations        *uint32 `json:"mutations,omitempty"`
	WallClockSeconds *uint32 `json:"wall_clock_seconds,omitempty"`
	Concurrency      *uint32 `json:"concurrency,omitempty"`
}

type header struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
}

func (i *Issuer) build(req Request, record *AuditRecord) (string, error) {
	if req.Subject == "" {
		return "", ErrSubjectRequired
	}
	if err := checkRisk(req); err != nil {
		return "", err
	}
	planDigest, err := runplan.RenderedPlanDigest(req.Invocations)
	if err != nil {
		return "", fmt.Errorf("issue receipt: %w", err)
	}
	if req.Simulation.PlanDigest == "" || req.Simulation.PlanDigest != planDigest {
		return "", ErrPlanMismatch
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = i.ttl
	}
	if ttl < 0 || ttl > i.maxTTL {
		return "", ErrTTLTooLong
	}
	kid := i.signer.KeyID()
	record.KeyID = kid
	i.mu.RLock()
	revoked := i.revoked[kid]
	i.mu.RUnlock()
	if revoked {
		return "", ErrKeyRevoked
	}

	nonce, err := newNonce()
	if err != nil {
		return "", err
	}
	nonceSum := sha256.Sum256([]byte(nonce))
	record.NonceHash = hex.EncodeToString(nonceSum[:])

	issuedAt := i.clock().UTC().Truncate(time.Second)
	body := payload{
		Version:       receiptVersion,
		Issuer:        i.issuer,
		Audience:      i.audience,
		Subject:       req.Subject,
		Nonce:         nonce,
		IssuedAt:      issuedAt.Format(time.RFC3339),
		NotBefore:     issuedAt.Format(time.RFC3339),
		ExpiresAt:     issuedAt.Add(ttl).Format(time.RFC3339),
		ClusterUID:    req.ClusterUID,
		NamespaceUIDs: nonNil(req.NamespaceUIDs),
		TargetUIDs:    nonNil(req.TargetUIDs),
		RecipeDigest:  req.RecipeDigest,
		PlanDigest:    planDigest,
		PermittedRisk: req.PermittedRisk,
	}
	if req.Budget != nil {
		body.Budget = &budgetDocument{
			Operations:       req.Budget.Operations,
			Mutations:        req.Budget.Mutations,
			WallClockSeconds: req.Budget.WallClockSeconds,
			Concurrency:      req.Budget.Concurrency,
		}
	}
	return i.sign(kid, body)
}

// checkRisk refuses a permitted risk below the recipe risk, and a recipe risk below the
// riskiest operation, so a caller cannot understate the recipe to downgrade the receipt.
func checkRisk(req Request) error {
	order, err := riskorder.Compare(req.PermittedRisk, req.RecipeRisk)
	if err != nil {
		return fmt.Errorf("issue receipt: %w", err)
	}
	if order < 0 {
		return ErrRiskBelowRecipe
	}
	for _, invocation := range req.Invocations {
		order, err := riskorder.Compare(req.RecipeRisk, invocation.Entry.Risk)
		if err != nil {
			return fmt.Errorf("issue receipt: step %d: %w", invocation.Ordinal, err)
		}
		if order < 0 {
			return ErrRecipeRisk
		}
	}
	return nil
}

func (i *Issuer) sign(kid string, body payload) (string, error) {
	headerJSON, err := json.Marshal(header{Algorithm: jwsAlgorithm, KeyID: kid})
	if err != nil {
		return "", fmt.Errorf("encode receipt header: %w", err)
	}
	payloadJSON, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("encode receipt payload: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	signature, err := i.signer.Sign([]byte(signingInput))
	if err != nil {
		return "", fmt.Errorf("sign receipt: %w", err)
	}
	// A rotation between KeyID and Sign would label the signature with the wrong key.
	if len(signature) != ed25519.SignatureSize || i.signer.KeyID() != kid {
		return "", ErrBadSignature
	}
	receipt := signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	if len(receipt) > maxReceiptBytes {
		return "", errors.New("issue receipt: receipt exceeds the verifier size bound")
	}
	return receipt, nil
}

func newNonce() (string, error) {
	raw := make([]byte, nonceBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// nonNil keeps empty UID lists on the wire as [] because the verifier rejects an absent member.
func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
