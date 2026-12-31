package approval

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	// maxReceiptBytes mirrors the CRD spec bound: spec.receipt is a compact
	// JWS string of at most 4 KiB.
	maxReceiptBytes = 4096
	receiptVersion  = "validation-receipt/v1"
	jwsAlgorithm    = "EdDSA"
	// maxTimestampChars bounds RFC3339 with nanosecond fraction and numeric
	// offset (35 chars); longer strings carry no legitimate precision.
	maxTimestampChars = 35
	maxUIDChars       = 64
	maxIssuerChars    = 128
	maxSubjectChars   = 256
	maxNamespaceUIDs  = 8
	maxTargetUIDs     = 64
	maxRiskChars      = 64
)

type receiptHeader struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
}

type receiptPayload struct {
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
	Budget        *budgetDocument `json:"budget"`
}

type budgetDocument struct {
	Operations       *uint32 `json:"operations"`
	Mutations        *uint32 `json:"mutations"`
	WallClockSeconds *uint32 `json:"wall_clock_seconds"`
	Concurrency      *uint32 `json:"concurrency"`
}

// parsedReceipt is the strict-parse output: the verified-shape payload, its
// parsed timestamps, the header key identifier, the raw signature, and the
// exact signed input bytes.
type parsedReceipt struct {
	payload     receiptPayload
	budget      *Budget
	keyID       string
	signature   []byte
	signedInput string
	issuedAt    time.Time
	notBefore   time.Time
	expiresAt   time.Time
}

// parseReceipt performs verification step one: strictness over the compact
// serialization, the header, and the payload schema. Every failure is
// ErrMalformedReceipt with a static constraint name; artifact content is
// never echoed.
func parseReceipt(receipt string) (*parsedReceipt, error) {
	if len(receipt) == 0 || len(receipt) > maxReceiptBytes {
		return nil, malformed("length outside 1..4096")
	}
	segments := strings.Split(receipt, ".")
	if len(segments) != 3 {
		return nil, malformed("segment count")
	}
	raw := make([][]byte, 3)
	for i, seg := range segments {
		if seg == "" {
			return nil, malformed("empty segment")
		}
		decoded, err := decodeBase64URLStrict(seg)
		if err != nil {
			return nil, malformed("segment encoding")
		}
		raw[i] = decoded
	}
	if len(raw[2]) != 64 {
		return nil, malformed("signature length")
	}

	if err := rejectJSONNull(raw[0]); err != nil {
		return nil, malformed("header json")
	}
	var header receiptHeader
	if err := json.Unmarshal(raw[0], &header, json.RejectUnknownMembers(true)); err != nil {
		return nil, malformed("header json")
	}
	if header.Algorithm != jwsAlgorithm {
		return nil, malformed("algorithm")
	}
	if !isLowerHex64(header.KeyID) {
		return nil, malformed("key identifier shape")
	}

	if err := rejectJSONNull(raw[1]); err != nil {
		return nil, malformed("payload json")
	}
	var payload receiptPayload
	if err := json.Unmarshal(raw[1], &payload, json.RejectUnknownMembers(true)); err != nil {
		return nil, malformed("payload json")
	}
	if err := validatePayload(&payload); err != nil {
		return nil, err
	}
	issuedAt, err := parseTimestamp(payload.IssuedAt)
	if err != nil {
		return nil, malformed("iat shape")
	}
	notBefore, err := parseTimestamp(payload.NotBefore)
	if err != nil {
		return nil, malformed("nbf shape")
	}
	expiresAt, err := parseTimestamp(payload.ExpiresAt)
	if err != nil {
		return nil, malformed("exp shape")
	}
	if !expiresAt.After(notBefore) {
		return nil, malformed("exp must be after nbf")
	}

	parsed := &parsedReceipt{
		payload:     payload,
		keyID:       header.KeyID,
		signature:   raw[2],
		signedInput: segments[0] + "." + segments[1],
		issuedAt:    issuedAt,
		notBefore:   notBefore,
		expiresAt:   expiresAt,
	}
	if payload.Budget != nil {
		parsed.budget = &Budget{
			Operations:       payload.Budget.Operations,
			Mutations:        payload.Budget.Mutations,
			WallClockSeconds: payload.Budget.WallClockSeconds,
			Concurrency:      payload.Budget.Concurrency,
		}
	}
	return parsed, nil
}

func malformed(constraint string) error {
	return fmt.Errorf("%w: %s", ErrMalformedReceipt, constraint)
}

// errJSONNull is internal: it is discarded behind static malformed or
// invalid-bundle errors per the A3.5 parser exception.
var errJSONNull = errors.New("json null literal present")

// rejectJSONNull rejects any null literal on the wire: no schema member is
// nullable (A3.2) and typed decoding cannot tell null from omission.
func rejectJSONNull(raw []byte) error {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if tok.Kind() == 'n' {
			return errJSONNull
		}
	}
}

// decodeBase64URLStrict decodes unpadded base64url and rejects everything
// the decoder tolerates — padding, whitespace, non-canonical trailing bits —
// by re-encoding and comparing.
func decodeBase64URLStrict(segment string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != segment {
		return nil, fmt.Errorf("non-canonical encoding")
	}
	return decoded, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		digit := '0' <= c && c <= '9'
		lowerHex := 'a' <= c && c <= 'f'
		if !digit && !lowerHex {
			return false
		}
	}
	return true
}

func isSnakeCaseToken(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i, c := range s {
		switch {
		case 'a' <= c && c <= 'z':
		case c == '_' && i > 0:
		case '0' <= c && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// validatePayload checks every payload member against the receipt schema:
// exact version vocabulary, field bounds, closed charsets, distinctness and
// presence. Presence is strict for all non-optional members, including empty
// arrays, because strict documents have no defaults.
func validatePayload(p *receiptPayload) error {
	if p.Version != receiptVersion {
		return malformed("version")
	}
	if len(p.Issuer) == 0 || len(p.Issuer) > maxIssuerChars {
		return malformed("issuer length")
	}
	if len(p.Audience) == 0 || len(p.Audience) > maxIssuerChars {
		return malformed("audience length")
	}
	if len(p.Subject) == 0 || len(p.Subject) > maxSubjectChars {
		return malformed("subject length")
	}
	if err := validateNonce(p.Nonce); err != nil {
		return err
	}
	for _, ts := range []string{p.IssuedAt, p.NotBefore, p.ExpiresAt} {
		if len(ts) == 0 || len(ts) > maxTimestampChars {
			return malformed("timestamp length")
		}
	}
	if len(p.ClusterUID) == 0 || len(p.ClusterUID) > maxUIDChars {
		return malformed("cluster uid length")
	}
	// namespace_uids must carry 1..8 entries: omission, an empty array and
	// overflow are all malformed, and len() covers the first two together.
	if len(p.NamespaceUIDs) == 0 || len(p.NamespaceUIDs) > maxNamespaceUIDs {
		return malformed("namespace uid count")
	}
	if !validUIDList(p.NamespaceUIDs) {
		return malformed("namespace uids")
	}
	// target_uids may be empty for namespace-scope recipes, but the member is
	// required: nil means absent and is malformed.
	if p.TargetUIDs == nil || len(p.TargetUIDs) > maxTargetUIDs {
		return malformed("target uid count")
	}
	if !validUIDList(p.TargetUIDs) {
		return malformed("target uids")
	}
	if !isLowerHex64(p.RecipeDigest) || !isLowerHex64(p.PlanDigest) {
		return malformed("digest shape")
	}
	if !isSnakeCaseToken(p.PermittedRisk, maxRiskChars) {
		return malformed("risk token shape")
	}
	return nil
}

func validateNonce(nonce string) error {
	if len(nonce) < 22 || len(nonce) > 128 {
		return malformed("nonce length")
	}
	for _, c := range nonce {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '_', c == '-':
		default:
			return malformed("nonce charset")
		}
	}
	return nil
}

// validUIDList enforces per-entry length bounds and distinctness: both UID
// lists are sets on the wire (D5, A3.3).
func validUIDList(uids []string) bool {
	seen := map[string]bool{}
	for _, uid := range uids {
		if len(uid) == 0 || len(uid) > maxUIDChars || seen[uid] {
			return false
		}
		seen[uid] = true
	}
	return true
}

// parseTimestamp enforces the A3.1 wire profile before conversion —
// time.Parse alone accepts one-digit hours, comma fractions and 24h/60m offsets.
func parseTimestamp(s string) (time.Time, error) {
	if !validTimestampShape(s) {
		return time.Time{}, errors.New("timestamp outside the narrowed RFC3339 profile")
	}
	return time.Parse(time.RFC3339, s)
}

func validTimestampShape(s string) bool {
	// The shortest profile-conformant string is date plus T plus time plus Z.
	const minLen = len("2006-01-02T15:04:05Z")
	if len(s) < minLen || len(s) > maxTimestampChars {
		return false
	}
	digitsAt := func(i, n int) bool {
		for k := i; k < i+n; k++ {
			if s[k] < '0' || s[k] > '9' {
				return false
			}
		}
		return true
	}
	twoDigits := func(i int) int {
		return int(s[i]-'0')*10 + int(s[i+1]-'0')
	}
	// full-date: 4-digit year, dash, 2-digit month, dash, 2-digit day.
	if !digitsAt(0, 4) || s[4] != '-' || !digitsAt(5, 2) || s[7] != '-' || !digitsAt(8, 2) {
		return false
	}
	// Uppercase T separator only; lowercase t and the space form are malformed.
	if s[10] != 'T' {
		return false
	}
	// partial-time: two-digit hour/minute/second with colon separators.
	if !digitsAt(11, 2) || s[13] != ':' || !digitsAt(14, 2) || s[16] != ':' || !digitsAt(17, 2) {
		return false
	}
	if twoDigits(11) > 23 || twoDigits(14) > 59 || twoDigits(17) > 59 {
		return false
	}
	i := 19
	// Optional fraction: exactly one dot plus 1-9 digits.
	if i < len(s) && s[i] == '.' {
		i++
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if fraction := i - start; fraction < 1 || fraction > 9 {
			return false
		}
	}
	if i >= len(s) {
		return false
	}
	// time-offset: uppercase Z, or a numeric offset of exactly +hh:mm / -hh:mm.
	switch s[i] {
	case 'Z':
		return i+1 == len(s)
	case '+', '-':
		if i+6 != len(s) {
			return false
		}
		if !digitsAt(i+1, 2) || s[i+3] != ':' || !digitsAt(i+4, 2) {
			return false
		}
		return twoDigits(i+1) <= 23 && twoDigits(i+4) <= 59
	}
	return false
}
