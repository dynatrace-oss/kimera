package approval_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
)

// isLowerHex64ForTest independently checks the 64-lowercase-hex shape the
// wire contract requires of digests.
func isLowerHex64ForTest(s string) bool {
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

func TestValidReceiptVerifies(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	receipt := h.signValid(t)
	grant, err := h.verify(t.Context(), receipt)
	if err != nil {
		t.Fatal(err)
	}
	if grant.Subject != "approver@example.com" || grant.Issuer != testIssuer {
		t.Fatalf("grant identity fields wrong: %+v", grant)
	}
	if grant.KeyID != keyIDOf(publicKeyOf(h.key)) {
		t.Fatal("grant carries the wrong key identifier")
	}
	if grant.NonceHash != testNonceHash {
		t.Fatalf("grant nonce hash %q; want %q", grant.NonceHash, testNonceHash)
	}
	// The receipt digest is pinned exactly: independently computed lowercase
	// hex SHA-256 over the exact compact serialization.
	sum := sha256.Sum256([]byte(receipt))
	wantDigest := hex.EncodeToString(sum[:])
	if grant.ReceiptDigest != wantDigest {
		t.Fatalf("grant receipt digest %q; want independently computed %q", grant.ReceiptDigest, wantDigest)
	}
	if !isLowerHex64ForTest(grant.ReceiptDigest) {
		t.Fatal("grant receipt digest must be 64 lowercase hex chars")
	}
	// A3.6: the grant must not re-export the raw nonce in any form.
	for _, field := range reflect.VisibleFields(reflect.TypeOf(*grant)) {
		if field.Name == "Nonce" {
			t.Fatal("grant re-exports the raw nonce; NonceHash is sufficient")
		}
	}
	if grant.ClusterUID != testCluster || grant.RecipeDigest != testRecipeDig || grant.PlanDigest != testPlanDig {
		t.Fatal("grant binding fields wrong")
	}
	if grant.PermittedRisk != "read_only" {
		t.Fatal("grant risk wrong")
	}
	wantNbf := fixedNow.Add(-time.Hour)
	wantExp := fixedNow.Add(time.Hour)
	if !grant.NotBefore.Equal(wantNbf) || !grant.ExpiresAt.Equal(wantExp) {
		t.Fatal("grant validity window wrong")
	}
	if grant.Budget == nil || grant.Budget.Operations == nil || *grant.Budget.Operations != 1 {
		t.Fatal("grant budget narrowing lost")
	}
	if h.nonces.callCount() != 1 {
		t.Fatal("nonce store consulted not exactly once")
	}
}

func TestNonceLookupReceivesHashNotRawNonce(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	if _, err := h.verify(t.Context(), h.signValid(t)); err != nil {
		t.Fatal(err)
	}
	h.nonces.mu.Lock()
	defer h.nonces.mu.Unlock()
	if len(h.nonces.seen) != 1 || h.nonces.seen[0] != testNonceHash {
		t.Fatalf("lookup saw %+v; want the nonce hash only", h.nonces.seen)
	}
	for _, s := range h.nonces.seen {
		if strings.Contains(s, testNonce) {
			t.Fatal("raw nonce leaked to the nonce store")
		}
	}
}

func TestNonceObjectNameFromHashKnownAnswer(t *testing.T) {
	t.Parallel()
	want := "nonce-" + testNonceHash
	if got := approval.NonceObjectNameFromHash(testNonceHash); got != want {
		t.Fatalf("got %q; want %q", got, want)
	}
	// The helper is hash-only by contract: the same object name is derivable
	// from the grant alone, and the independently computed hash of the raw
	// nonce matches it. Nothing in the public API requires the raw nonce.
	if nonceHashOf(testNonce) != testNonceHash {
		t.Fatal("test fixture hash constant drifted from the independent derivation")
	}
}

func TestPositiveVariants(t *testing.T) {
	t.Parallel()
	cases := map[string]func(p map[string]any, run *approval.RunFacts){
		"budget absent": func(p map[string]any, _ *approval.RunFacts) {
			delete(p, "budget")
		},
		"budget partial": func(p map[string]any, _ *approval.RunFacts) {
			p["budget"] = map[string]any{"operations": 2}
		},
		"budget at ceiling": func(p map[string]any, _ *approval.RunFacts) {
			p["budget"] = map[string]any{"operations": 4, "mutations": 8, "wall_clock_seconds": 3600, "concurrency": 2}
		},
		"reordered uid arrays": func(p map[string]any, _ *approval.RunFacts) {
			p["namespace_uids"] = []string{"ns-uid-2", "ns-uid-1"}
		},
		"empty targets": func(p map[string]any, run *approval.RunFacts) {
			p["target_uids"] = []string{}
			run.TargetUIDs = []string{}
		},
		"several targets": func(p map[string]any, run *approval.RunFacts) {
			p["target_uids"] = []string{"wl-uid-2", "wl-uid-1", "wl-uid-3"}
			run.TargetUIDs = []string{"wl-uid-1", "wl-uid-2", "wl-uid-3"}
		},
		"iat before nbf": func(p map[string]any, _ *approval.RunFacts) {
			p["iat"] = fixedNow.Add(-2 * time.Hour).Format(time.RFC3339)
		},
		"subject with whitespace": func(p map[string]any, _ *approval.RunFacts) {
			p["sub"] = "CN=approver, O=example"
		},
		"fractional seconds": func(p map[string]any, _ *approval.RunFacts) {
			p["exp"] = fixedNow.Add(time.Hour).Format("2006-01-02T15:04:05.999999999Z07:00")
		},
		"non-utc offset": func(p map[string]any, _ *approval.RunFacts) {
			p["nbf"] = fixedNow.Add(-time.Hour).In(time.FixedZone("x", 3600)).Format(time.RFC3339)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			p := validPayload()
			run := validRun()
			mutate(p, &run)
			if _, err := h.verifier.Verify(t.Context(), signReceipt(t, h.key, p), run); err != nil {
				t.Fatalf("got %v; want verification", err)
			}
		})
	}
}

func TestSecondTrustedKeySelectedByKid(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	p := validPayload()
	p["iss"] = testOtherIss
	grant, err := h.verify(t.Context(), signReceipt(t, h.otherKey, p))
	if err != nil {
		t.Fatal(err)
	}
	if grant.KeyID != keyIDOf(publicKeyOf(h.otherKey)) || grant.Issuer != testOtherIss {
		t.Fatal("wrong key or issuer in grant")
	}
}

func TestWindowBoundaries(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	p := validPayload()
	p["nbf"] = fixedNow.Format(time.RFC3339) // exactly now: valid
	p["exp"] = fixedNow.Add(time.Minute).Format(time.RFC3339)
	if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); err != nil {
		t.Fatalf("receipt at exactly nbf must verify: %v", err)
	}
}

func TestConstructorValidation(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	bundle := buildBundle(t, []bundleKeySpec{{Key: h.key, Issuer: testIssuer}}, nil)
	clock := func() time.Time { return fixedNow }
	if _, err := approval.NewVerifier([]byte("not json"), h.nonces, clock); err == nil {
		t.Fatal("accepted a malformed bundle")
	}
	if _, err := approval.NewVerifier(bundle, nil, clock); err == nil {
		t.Fatal("accepted a nil nonce lookup")
	}
	if _, err := approval.NewVerifier(bundle, h.nonces, nil); err == nil {
		t.Fatal("accepted a nil clock")
	}
	if _, err := approval.NewVerifier(bundle, h.nonces, clock); err != nil {
		t.Fatal(err)
	}
}

func TestKeyDenials(t *testing.T) {
	t.Parallel()
	t.Run("unknown key identifier", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		receipt := signReceipt(t, h.foreignKey, validPayload())
		if _, err := h.verify(t.Context(), receipt); !errors.Is(err, approval.ErrUnknownKey) {
			t.Fatalf("got %v; want unknown key denial", err)
		}
		if h.nonces.callCount() != 0 {
			t.Fatal("nonce store consulted before signature verification")
		}
	})
	t.Run("revoked key", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		p := validPayload()
		p["iss"] = "issuer-revoked"
		receipt := signReceipt(t, h.revokedKey, p)
		if _, err := h.verify(t.Context(), receipt); !errors.Is(err, approval.ErrRevokedKey) {
			t.Fatalf("got %v; want revoked key denial", err)
		}
	})
	t.Run("key window", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			notBefore string
			notAfter  string
			wantErr   error
		}{
			{"inside window verifies", fixedNow.Add(-time.Hour).Format(time.RFC3339), fixedNow.Add(time.Hour).Format(time.RFC3339), nil},
			{"exactly at not_before verifies", fixedNow.Format(time.RFC3339), fixedNow.Add(time.Hour).Format(time.RFC3339), nil},
			{"before not_before", fixedNow.Add(time.Hour).Format(time.RFC3339), "", approval.ErrKeyOutsideValidity},
			{"after not_after", "", fixedNow.Add(-time.Minute).Format(time.RFC3339), approval.ErrKeyOutsideValidity},
			{"exactly at not_after", "", fixedNow.Format(time.RFC3339), approval.ErrKeyOutsideValidity},
		} {
			t.Run(tc.name, func(t *testing.T) {
				key := generateKey(t)
				nonces := &fakeNonces{states: map[string]approval.NonceState{}}
				bundle := buildBundle(t, []bundleKeySpec{
					{Key: key, Issuer: testIssuer, NotBefore: tc.notBefore, NotAfter: tc.notAfter},
				}, nil)
				v, err := approval.NewVerifier(bundle, nonces, func() time.Time { return fixedNow })
				if err != nil {
					t.Fatal(err)
				}
				receipt := signReceipt(t, key, validPayload())
				if _, err := v.Verify(t.Context(), receipt, validRun()); !errors.Is(err, tc.wantErr) {
					t.Fatalf("got %v; want %v", err, tc.wantErr)
				}
			})
		}
	})
}

func TestSignatureDenials(t *testing.T) {
	t.Parallel()
	t.Run("payload tampered after signing", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		receipt := h.signValid(t)
		parts := strings.Split(receipt, ".")
		p := validPayload()
		p["sub"] = "attacker@example.com" // schema-valid mutation
		parts[1] = base64.RawURLEncoding.EncodeToString(marshal(t, p))
		tampered := strings.Join(parts, ".")
		if _, err := h.verify(t.Context(), tampered); !errors.Is(err, approval.ErrInvalidSignature) {
			t.Fatalf("got %v; want invalid signature denial", err)
		}
	})
	t.Run("signature bytes corrupted", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		receipt := h.signValid(t)
		parts := strings.Split(receipt, ".")
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		sig[0] ^= 0xff
		parts[2] = base64.RawURLEncoding.EncodeToString(sig)
		if _, err := h.verify(t.Context(), strings.Join(parts, ".")); !errors.Is(err, approval.ErrInvalidSignature) {
			t.Fatalf("got %v; want invalid signature denial", err)
		}
	})
	t.Run("signed by foreign key under trusted kid", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		// Header names the trusted key, but the signature is by the foreign key.
		receipt := signRaw(h.foreignKey, headerJSON(h.key), marshal(t, validPayload()))
		if _, err := h.verify(t.Context(), receipt); !errors.Is(err, approval.ErrInvalidSignature) {
			t.Fatalf("got %v; want invalid signature denial", err)
		}
	})
	t.Run("truncated ed25519 signature rejected not crashed", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		receipt := corruptSegment(h.signValid(t), 2, base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
		if _, err := h.verify(t.Context(), receipt); err == nil {
			t.Fatal("accepted a truncated signature")
		}
	})
}

func TestIssuerAudienceDenials(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		mutate func(p map[string]any)
		key    func(h *harness) ed25519.PrivateKey
		want   error
	}{
		"wrong issuer string": {
			mutate: func(p map[string]any) { p["iss"] = "issuer-gamma" },
			key:    func(h *harness) ed25519.PrivateKey { return h.key },
			want:   approval.ErrIssuerMismatch,
		},
		"issuer of a different bundle key": {
			mutate: func(p map[string]any) { p["iss"] = testOtherIss },
			key:    func(h *harness) ed25519.PrivateKey { return h.key },
			want:   approval.ErrIssuerMismatch,
		},
		"wrong audience": {
			mutate: func(p map[string]any) { p["aud"] = "other-audience" },
			key:    func(h *harness) ed25519.PrivateKey { return h.key },
			want:   approval.ErrAudienceMismatch,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			p := validPayload()
			tc.mutate(p)
			receipt := signReceipt(t, tc.key(h), p)
			if _, err := h.verify(t.Context(), receipt); !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
			if h.nonces.callCount() != 0 {
				t.Fatal("nonce store consulted before issuer/audience checks")
			}
		})
	}
}

func TestValidityWindowDenials(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		mutate func(p map[string]any)
		want   error
	}{
		"expired": {
			mutate: func(p map[string]any) {
				p["nbf"] = fixedNow.Add(-2 * time.Hour).Format(time.RFC3339)
				p["exp"] = fixedNow.Add(-time.Hour).Format(time.RFC3339)
			},
			want: approval.ErrExpired,
		},
		"expires exactly now": {
			mutate: func(p map[string]any) { p["exp"] = fixedNow.Format(time.RFC3339) },
			want:   approval.ErrExpired,
		},
		"not yet valid": {
			mutate: func(p map[string]any) {
				p["nbf"] = fixedNow.Add(time.Minute).Format(time.RFC3339)
				p["exp"] = fixedNow.Add(2 * time.Hour).Format(time.RFC3339)
			},
			want: approval.ErrNotYetValid,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			p := validPayload()
			tc.mutate(p)
			if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
			if h.nonces.callCount() != 0 {
				t.Fatal("nonce store consulted before the expiry window check")
			}
		})
	}
}

func TestNonceStateDenials(t *testing.T) {
	t.Parallel()
	t.Run("consumed nonce is replay", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.nonces.setState(testNonceHash, approval.NonceConsumed)
		if _, err := h.verify(t.Context(), h.signValid(t)); !errors.Is(err, approval.ErrNonceConsumed) {
			t.Fatalf("got %v; want nonce consumed denial", err)
		}
	})
	t.Run("revoked receipt state", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.nonces.setState(testNonceHash, approval.NonceRevoked)
		if _, err := h.verify(t.Context(), h.signValid(t)); !errors.Is(err, approval.ErrReceiptRevoked) {
			t.Fatalf("got %v; want receipt revoked denial", err)
		}
	})
	t.Run("lookup error fails closed", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.nonces.setError(errors.New("api server unreachable"))
		if _, err := h.verify(t.Context(), h.signValid(t)); !errors.Is(err, approval.ErrNonceStateUnverifiable) {
			t.Fatalf("got %v; want nonce state unverifiable denial", err)
		}
	})
	t.Run("revocation of another nonce does not block", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.nonces.setState("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100", approval.NonceRevoked)
		if _, err := h.verify(t.Context(), h.signValid(t)); err != nil {
			t.Fatalf("got %v; want verification", err)
		}
	})
}

func TestBindingDenials(t *testing.T) {
	t.Parallel()
	otherDigest := strings.Repeat("c", 64)
	cases := map[string]struct {
		mutateRun func(run *approval.RunFacts)
		want      error
	}{
		"cluster mismatch": {
			mutateRun: func(run *approval.RunFacts) { run.ClusterUID = "other-cluster-uid" },
			want:      approval.ErrClusterMismatch,
		},
		"namespace dropped": {
			mutateRun: func(run *approval.RunFacts) { run.NamespaceUIDs = []string{"ns-uid-1"} },
			want:      approval.ErrNamespaceMismatch,
		},
		"namespace added": {
			mutateRun: func(run *approval.RunFacts) { run.NamespaceUIDs = append(run.NamespaceUIDs, "ns-uid-3") },
			want:      approval.ErrNamespaceMismatch,
		},
		"namespace different": {
			mutateRun: func(run *approval.RunFacts) { run.NamespaceUIDs = []string{"ns-uid-1", "ns-uid-9"} },
			want:      approval.ErrNamespaceMismatch,
		},
		"target mismatch": {
			mutateRun: func(run *approval.RunFacts) { run.TargetUIDs = []string{"wl-uid-2"} },
			want:      approval.ErrTargetMismatch,
		},
		"target added": {
			mutateRun: func(run *approval.RunFacts) { run.TargetUIDs = append(run.TargetUIDs, "wl-uid-2") },
			want:      approval.ErrTargetMismatch,
		},
		"recipe digest mismatch": {
			mutateRun: func(run *approval.RunFacts) { run.RecipeDigest = otherDigest },
			want:      approval.ErrRecipeDigestMismatch,
		},
		"plan digest mismatch": {
			mutateRun: func(run *approval.RunFacts) { run.PlanDigest = otherDigest },
			want:      approval.ErrPlanDigestMismatch,
		},
		"recipe risk unranked fails closed": {
			mutateRun: func(run *approval.RunFacts) { run.RecipeRisk = "write_all" },
			want:      approval.ErrInsufficientRisk,
		},
		"budget operations over ceiling": {
			mutateRun: func(run *approval.RunFacts) { run.Ceilings.Operations = 0 },
			want:      approval.ErrBudgetExceedsCeiling,
		},
		"budget mutations over ceiling": {
			mutateRun: func(run *approval.RunFacts) { run.Ceilings.Mutations = 1 },
			want:      approval.ErrBudgetExceedsCeiling,
		},
		"budget wall clock over ceiling": {
			mutateRun: func(run *approval.RunFacts) { run.Ceilings.WallClockSeconds = 899 },
			want:      approval.ErrBudgetExceedsCeiling,
		},
		"budget concurrency over ceiling": {
			mutateRun: func(run *approval.RunFacts) { run.Ceilings.Concurrency = 0 },
			want:      approval.ErrBudgetExceedsCeiling,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			run := validRun()
			tc.mutateRun(&run)
			if _, err := h.verifier.Verify(t.Context(), h.signValid(t), run); !errors.Is(err, tc.want) {
				t.Fatalf("got %v; want %v", err, tc.want)
			}
		})
	}
}

func TestUnrankedReceiptRiskDenied(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	p := validPayload()
	p["permitted_risk"] = "write_all" // well-formed snake case, but not in the v1 table
	receipt := signReceipt(t, h.key, p)
	if _, err := h.verify(t.Context(), receipt); !errors.Is(err, approval.ErrInsufficientRisk) {
		t.Fatalf("got %v; want risk ordering denial", err)
	}
}

func TestVerificationOrderingPins(t *testing.T) {
	t.Parallel()
	t.Run("expired beats replayed nonce", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.nonces.setState(testNonceHash, approval.NonceConsumed)
		p := validPayload()
		p["exp"] = fixedNow.Add(-time.Hour).Format(time.RFC3339)
		p["nbf"] = fixedNow.Add(-2 * time.Hour).Format(time.RFC3339)
		if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, approval.ErrExpired) {
			t.Fatalf("got %v; want expired denial", err)
		}
		if h.nonces.callCount() != 0 {
			t.Fatal("expiry window must precede the nonce lookup")
		}
	})
	t.Run("replayed nonce beats binding mismatch", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		h.nonces.setState(testNonceHash, approval.NonceConsumed)
		run := validRun()
		run.ClusterUID = "other-cluster"
		if _, err := h.verifier.Verify(t.Context(), h.signValid(t), run); !errors.Is(err, approval.ErrNonceConsumed) {
			t.Fatalf("got %v; want nonce consumed denial", err)
		}
	})
	t.Run("signature beats audience", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		receipt := h.signValid(t)
		parts := strings.Split(receipt, ".")
		p := validPayload()
		p["aud"] = "wrong-audience"
		parts[1] = base64.RawURLEncoding.EncodeToString(marshal(t, p)) // tampered, not re-signed
		if _, err := h.verify(t.Context(), strings.Join(parts, ".")); !errors.Is(err, approval.ErrInvalidSignature) {
			t.Fatalf("got %v; want invalid signature denial", err)
		}
	})
	t.Run("issuer beats audience", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		p := validPayload()
		p["iss"] = "issuer-gamma"
		p["aud"] = "wrong-audience"
		if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, approval.ErrIssuerMismatch) {
			t.Fatalf("got %v; want issuer mismatch denial", err)
		}
	})
	t.Run("key trust beats signature", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		p := validPayload()
		p["iss"] = "issuer-revoked"
		receipt := signReceipt(t, h.revokedKey, p)
		// Corrupt one signature byte: the denial must still name the revoked
		// key, not the signature, so the case distinguishes trust ordering.
		parts := strings.SplitN(receipt, ".", 3)
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		sig[0] ^= 0x01
		parts[2] = base64.RawURLEncoding.EncodeToString(sig)
		if _, err := h.verify(t.Context(), strings.Join(parts, ".")); !errors.Is(err, approval.ErrRevokedKey) {
			t.Fatalf("got %v; want revoked key denial", err)
		}
	})
}

func TestSubjectAndIssuedAtAreEvidence(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	p := validPayload()
	p["sub"] = "different-approver@example.com"
	p["iat"] = fixedNow.Add(-59 * time.Minute).Format(time.RFC3339)
	grant, err := h.verify(t.Context(), signReceipt(t, h.key, p))
	if err != nil {
		t.Fatalf("subject and iat are evidence, not bindings: %v", err)
	}
	if grant.Subject != "different-approver@example.com" {
		t.Fatal("grant must carry the signed subject for the later policy check")
	}
	// The issued-at evidence pin is exact: the grant must carry the signed
	// instant, independently recomputed here from the fixture.
	if !grant.IssuedAt.Equal(fixedNow.Add(-59 * time.Minute)) {
		t.Fatalf("grant issued-at %v; want the signed %v", grant.IssuedAt, fixedNow.Add(-59*time.Minute))
	}
}

func TestConcurrentVerification(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	receipt := h.signValid(t)
	var wg sync.WaitGroup
	errs := make([]error, 32)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = h.verify(t.Context(), receipt)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d: %v", i, err)
		}
	}
}

// storeCauseError's text must never enter denial strings, but errors.As
// must recover it through the verifier's redacting wrapper.
type storeCauseError struct{ detail string }

func (e *storeCauseError) Error() string { return "store-cause-marker: " + e.detail }

func TestNonceLookupErrorPreservesCause(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	cause := &storeCauseError{detail: "api server unreachable"}
	h.nonces.setError(fmt.Errorf("lookup approvalnonce: %w", cause))
	_, err := h.verify(t.Context(), h.signValid(t))
	if err == nil {
		t.Fatal("expected denial")
	}
	// The sentinel dimension is preserved for classification.
	if !errors.Is(err, approval.ErrNonceStateUnverifiable) {
		t.Fatalf("got %v; want nonce state unverifiable dimension", err)
	}
	// The operational cause survives for programmatic inspection: errors.As
	// recovers the typed store error and errors.Is walks into the cause chain.
	var storeErr *storeCauseError
	if !errors.As(err, &storeErr) {
		t.Fatalf("store cause not recoverable with errors.As: %v", err)
	}
	if storeErr.detail != "api server unreachable" {
		t.Fatalf("store cause detail wrong: %+v", storeErr)
	}
	// Error() stays the static dimension text: neither the store cause nor
	// any artifact content appears in the message, at any formatting verb.
	if got, want := err.Error(), approval.ErrNonceStateUnverifiable.Error(); got != want {
		t.Fatalf("denial text %q; want static dimension %q", got, want)
	}
	for _, rendered := range []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%s", err)} {
		for _, leak := range []string{"store-cause-marker", "api server unreachable", "lookup approvalnonce", testNonce, testRecipeDig} {
			if strings.Contains(rendered, leak) {
				t.Fatalf("denial text %q leaks %q", rendered, leak)
			}
		}
	}
}

func TestNonceStateOutOfRangeFailsClosed(t *testing.T) {
	t.Parallel()
	for _, state := range []approval.NonceState{approval.NonceState(3), approval.NonceState(42), approval.NonceState(-1)} {
		t.Run(fmt.Sprintf("state %d", int(state)), func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			h.nonces.setState(testNonceHash, state)
			_, err := h.verify(t.Context(), h.signValid(t))
			if !errors.Is(err, approval.ErrNonceStateUnverifiable) {
				t.Fatalf("got %v; want nonce state unverifiable denial", err)
			}
			if h.nonces.callCount() != 1 {
				t.Fatal("the lookup happened; only the state was invalid")
			}
		})
	}
}

// TestMalformedErrorsDiscardDecoderCauses pins the A3.5 parser exception —
// decoder text can carry attacker content: no JSON-package error type in the unwrap chain.
func TestMalformedErrorsDiscardDecoderCauses(t *testing.T) {
	t.Parallel()
	triggers := map[string]func(t *testing.T, h *harness) string{
		"bad base64": func(t *testing.T, h *harness) string {
			return corruptSegment(h.signValid(t), 1, "!!!invalid!!!")
		},
		"bad payload json": func(t *testing.T, h *harness) string {
			return signRaw(h.key, headerJSON(h.key), []byte("{not json"))
		},
		"bad header json": func(t *testing.T, h *harness) string {
			return signRaw(h.key, []byte("{bad"), marshal(t, validPayload()))
		},
		"timestamp outside profile": func(t *testing.T, h *harness) string {
			p := validPayload()
			p["iat"] = "2026-12-23T11:30:00,5Z"
			return signReceipt(t, h.key, p)
		},
		"uint32 overflow": func(t *testing.T, h *harness) string {
			p := validPayload()
			p["budget"] = map[string]any{"operations": 4294967296}
			return signReceipt(t, h.key, p)
		},
	}
	for name, build := range triggers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			_, err := h.verify(t.Context(), build(t, h))
			if !errors.Is(err, approval.ErrMalformedReceipt) {
				t.Fatalf("got %v; want malformed receipt denial", err)
			}
			for cause := err; cause != nil; cause = errors.Unwrap(cause) {
				typ := reflect.TypeOf(cause)
				if typ.Kind() == reflect.Pointer {
					typ = typ.Elem()
				}
				if strings.Contains(typ.PkgPath(), "encoding/json") {
					t.Fatalf("malformed denial chain carries decoder cause %T in %v", cause, err)
				}
			}
		})
	}
}

// TestDenialErrorsDoNotEchoContent runs the leakage matrix over every denial
// path: artifact and store-cause markers must never render.
func TestDenialErrorsDoNotEchoContent(t *testing.T) {
	t.Parallel()
	artifactMarkers := func(h *harness) []string {
		return []string{
			testNonce, testNonceHash, testRecipeDig, testPlanDig,
			"approver@example.com", testIssuer, testCluster,
			keyIDOf(publicKeyOf(h.key)), "ns-uid-1", "wl-uid-1",
		}
	}
	cases := map[string]func(t *testing.T, h *harness) error{
		"consumed nonce sentinel": func(t *testing.T, h *harness) error {
			h.nonces.setState(testNonceHash, approval.NonceConsumed)
			_, err := h.verify(t.Context(), h.signValid(t))
			return err
		},
		"revoked receipt sentinel": func(t *testing.T, h *harness) error {
			h.nonces.setState(testNonceHash, approval.NonceRevoked)
			_, err := h.verify(t.Context(), h.signValid(t))
			return err
		},
		"malformed with detail": func(t *testing.T, h *harness) error {
			p := validPayload()
			p["permitted_risk"] = "Write_All" // well-formed content, wrong shape
			_, err := h.verify(t.Context(), signReceipt(t, h.key, p))
			return err
		},
		"malformed unknown member": func(t *testing.T, h *harness) error {
			p := validPayload()
			p["injected"] = testNonce // artifact content inside an unknown member
			_, err := h.verify(t.Context(), signReceipt(t, h.key, p))
			return err
		},
		"invalid signature": func(t *testing.T, h *harness) error {
			receipt := signRaw(h.foreignKey, headerJSON(h.key), marshal(t, validPayload()))
			_, err := h.verify(t.Context(), receipt)
			return err
		},
		"issuer mismatch": func(t *testing.T, h *harness) error {
			p := validPayload()
			p["iss"] = "issuer-gamma-distinctive"
			_, err := h.verify(t.Context(), signReceipt(t, h.key, p))
			return err
		},
		"wrapped nonce lookup error": func(t *testing.T, h *harness) error {
			h.nonces.setError(fmt.Errorf("dial: %w", &storeCauseError{detail: testNonce}))
			_, err := h.verify(t.Context(), h.signValid(t))
			return err
		},
		"binding mismatch": func(t *testing.T, h *harness) error {
			run := validRun()
			run.ClusterUID = "other-cluster"
			_, err := h.verifier.Verify(t.Context(), h.signValid(t), run)
			return err
		},
	}
	for name, deny := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			err := deny(t, h)
			if err == nil {
				t.Fatal("expected denial")
			}
			leaks := append(artifactMarkers(h), "store-cause-marker", "issuer-gamma-distinctive", "injected")
			for _, rendered := range []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%s", err)} {
				for _, leak := range leaks {
					if strings.Contains(rendered, leak) {
						t.Fatalf("%s: denial text %q leaks %q", name, rendered, leak)
					}
				}
			}
		})
	}
}

func TestO1RiskOrderingIntegration(t *testing.T) {
	t.Parallel()
	// Every O1 token ranks in the frozen total order: a receipt permitting a higher rank
	// satisfies a recipe requiring a lower rank, never the reverse, and the existing
	// read_only behavior is unchanged.
	tokens := []string{"read_only", "ephemeral_workload", "mutate_owned", "mutate_preexisting", "destructive"}
	for requiredIndex, required := range tokens {
		for grantedIndex, granted := range tokens {
			t.Run(fmt.Sprintf("%s-permits-%s", granted, required), func(t *testing.T) {
				t.Parallel()
				h := newHarness(t)
				p := validPayload()
				p["permitted_risk"] = granted
				receipt := signReceipt(t, h.key, p)
				run := validRun()
				run.RecipeRisk = required
				_, err := h.verifier.Verify(t.Context(), receipt, run)
				if grantedIndex >= requiredIndex && err != nil {
					t.Fatalf("%s must satisfy %s: %v", granted, required, err)
				}
				if grantedIndex < requiredIndex && !errors.Is(err, approval.ErrInsufficientRisk) {
					t.Fatalf("%s must never satisfy %s: got %v", granted, required, err)
				}
			})
		}
	}
	// Unknown tokens on either side fail closed.
	h := newHarness(t)
	p := validPayload()
	p["permitted_risk"] = "unranked_token"
	if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, approval.ErrInsufficientRisk) {
		t.Fatalf("unranked receipt token: got %v", err)
	}
}
