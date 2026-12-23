package approval_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
)

// TestTamperedFieldsBreakSignature mutates each protected field unsigned —
// every payload key except v must have a matrix entry; v admits no
// schema-valid mutation, so tampering it dies at parse strictness.
func TestTamperedFieldsBreakSignature(t *testing.T) {
	t.Parallel()
	alternatives := map[string]any{
		"iss":            "issuer-gamma",
		"aud":            "other-audience",
		"sub":            "other@example.com",
		"nonce":          "ffffffffffffffffffffffffffff",
		"iat":            fixedNow.Add(-31 * time.Minute).Format(time.RFC3339),
		"nbf":            fixedNow.Add(-59 * time.Minute).Format(time.RFC3339),
		"exp":            fixedNow.Add(59 * time.Minute).Format(time.RFC3339),
		"cluster_uid":    "1c4e2d62-3b0f-4c3a-9c2a-2f0c6f5a7d1c",
		"namespace_uids": []string{"ns-uid-2", "ns-uid-1"},
		"target_uids":    []string{"wl-uid-9"},
		"recipe_digest":  strings.Repeat("d", 64),
		"plan_digest":    strings.Repeat("e", 64),
		"permitted_risk": "write_all",
		"budget":         map[string]any{"operations": 2, "mutations": 1},
	}
	// Enumerate the wire keys so a schema addition without a matrix entry fails.
	h := newHarness(t)
	segment := strings.Split(h.signValid(t), ".")[1]
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	for key := range wire {
		if key == "v" {
			continue
		}
		if _, ok := alternatives[key]; !ok {
			t.Errorf("protected field %q has no unsigned-mutation pin", key)
		}
	}
	for field, value := range alternatives {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			receipt := h.signValid(t)
			parts := strings.Split(receipt, ".")
			p := validPayload()
			p[field] = value
			parts[1] = base64.RawURLEncoding.EncodeToString(marshal(t, p))
			tampered := strings.Join(parts, ".")
			if _, err := h.verify(t.Context(), tampered); !errors.Is(err, approval.ErrInvalidSignature) {
				t.Fatalf("got %v; want invalid signature denial", err)
			}
			if h.nonces.callCount() != 0 {
				t.Fatal("tampered receipt reached the nonce store")
			}
		})
	}
}

// TestResignedFieldMutations mutates every protected payload field one at a
// time and re-signs with the trusted key, producing a well-formed signed
// receipt whose content is wrong. Each semantic check must catch its field:
// a field whose mutation verifies unchanged would be decorative.
func TestResignedFieldMutations(t *testing.T) {
	t.Parallel()
	type outcome struct {
		want    error // nil means the mutation must verify (evidence-only fields)
		mutate  func(p map[string]any)
		prepare func(h *harness)
	}
	cases := map[string]outcome{
		"v": {
			want:   approval.ErrMalformedReceipt,
			mutate: func(p map[string]any) { p["v"] = "validation-receipt/v2" },
		},
		"iss": {
			want:   approval.ErrIssuerMismatch,
			mutate: func(p map[string]any) { p["iss"] = "issuer-gamma" },
		},
		"aud": {
			want:   approval.ErrAudienceMismatch,
			mutate: func(p map[string]any) { p["aud"] = "other-audience" },
		},
		"nonce replayed": {
			want:   approval.ErrNonceConsumed,
			mutate: func(p map[string]any) { p["nonce"] = "ffffffffffffffffffffffffffff" },
			prepare: func(h *harness) {
				h.nonces.setState(nonceHashOf("ffffffffffffffffffffffffffff"), approval.NonceConsumed)
			},
		},
		"nonce revoked": {
			want:   approval.ErrReceiptRevoked,
			mutate: func(p map[string]any) { p["nonce"] = "ffffffffffffffffffffffffffff" },
			prepare: func(h *harness) {
				h.nonces.setState(nonceHashOf("ffffffffffffffffffffffffffff"), approval.NonceRevoked)
			},
		},
		"nbf future": {
			want: approval.ErrNotYetValid,
			mutate: func(p map[string]any) {
				p["nbf"] = fixedNow.Add(time.Hour).Format(time.RFC3339)
				p["exp"] = fixedNow.Add(2 * time.Hour).Format(time.RFC3339)
			},
		},
		"exp past": {
			want: approval.ErrExpired,
			mutate: func(p map[string]any) {
				p["nbf"] = fixedNow.Add(-2 * time.Hour).Format(time.RFC3339)
				p["exp"] = fixedNow.Add(-time.Minute).Format(time.RFC3339)
			},
		},
		"iat shape": {
			want:   approval.ErrMalformedReceipt,
			mutate: func(p map[string]any) { p["iat"] = "not a timestamp" },
		},
		"cluster_uid": {
			want:   approval.ErrClusterMismatch,
			mutate: func(p map[string]any) { p["cluster_uid"] = "1c4e2d62-3b0f-4c3a-9c2a-2f0c6f5a7d1c" },
		},
		"namespace_uids narrowed": {
			want:   approval.ErrNamespaceMismatch,
			mutate: func(p map[string]any) { p["namespace_uids"] = []string{"ns-uid-1"} },
		},
		"namespace_uids widened": {
			want:   approval.ErrNamespaceMismatch,
			mutate: func(p map[string]any) { p["namespace_uids"] = []string{"ns-uid-1", "ns-uid-2", "ns-uid-3"} },
		},
		"target_uids": {
			want:   approval.ErrTargetMismatch,
			mutate: func(p map[string]any) { p["target_uids"] = []string{"wl-uid-1", "wl-uid-2"} },
		},
		"recipe_digest": {
			want:   approval.ErrRecipeDigestMismatch,
			mutate: func(p map[string]any) { p["recipe_digest"] = strings.Repeat("d", 64) },
		},
		"plan_digest": {
			want:   approval.ErrPlanDigestMismatch,
			mutate: func(p map[string]any) { p["plan_digest"] = strings.Repeat("e", 64) },
		},
		"permitted_risk unranked": {
			want:   approval.ErrInsufficientRisk,
			mutate: func(p map[string]any) { p["permitted_risk"] = "write_all" },
		},
		"permitted_risk shape": {
			want:   approval.ErrMalformedReceipt,
			mutate: func(p map[string]any) { p["permitted_risk"] = "Write_All" },
		},
		"budget over ceiling": {
			want:   approval.ErrBudgetExceedsCeiling,
			mutate: func(p map[string]any) { p["budget"] = map[string]any{"operations": 5} },
		},
		"budget unknown member": {
			want:   approval.ErrMalformedReceipt,
			mutate: func(p map[string]any) { p["budget"] = map[string]any{"operations": 1, "pods": 3} },
		},
		// Evidence-only fields: a well-formed mutation verifies, and the
		// grant carries the new evidence. The pins exist so a future edit
		// cannot silently make these fields load-bearing or decorative.
		"sub evidence": {
			want:   nil,
			mutate: func(p map[string]any) { p["sub"] = "other-approver@example.com" },
		},
		"iat evidence": {
			want:   nil,
			mutate: func(p map[string]any) { p["iat"] = fixedNow.Add(-45 * time.Minute).Format(time.RFC3339) },
		},
		"nonce fresh verifies": {
			want:   nil,
			mutate: func(p map[string]any) { p["nonce"] = "ffffffffffffffffffffffffffff" },
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			if tc.prepare != nil {
				tc.prepare(h)
			}
			p := validPayload()
			tc.mutate(p)
			receipt := signReceipt(t, h.key, p)
			_, err := h.verify(t.Context(), receipt)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
		})
	}
}

// nonceHashOf derives the lookup key independently of the implementation:
// lowercase hex SHA-256 of the nonce, per seed D7.
func nonceHashOf(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}
