package approval_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
)

func TestBundlePositiveVariants(t *testing.T) {
	t.Parallel()
	nonces := &fakeNonces{states: map[string]approval.NonceState{}}
	clock := func() time.Time { return fixedNow }
	t.Run("single key minimal", func(t *testing.T) {
		t.Parallel()
		key := generateKey(t)
		bundle := buildBundle(t, []bundleKeySpec{{Key: key, Issuer: testIssuer}}, nil)
		if _, err := approval.NewVerifier(bundle, nonces, clock); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("empty revocation list", func(t *testing.T) {
		t.Parallel()
		key := generateKey(t)
		bundle := buildBundle(t, []bundleKeySpec{{Key: key, Issuer: testIssuer}}, []string{})
		if _, err := approval.NewVerifier(bundle, nonces, clock); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("shared issuer across rotation keys", func(t *testing.T) {
		t.Parallel()
		a, b := generateKey(t), generateKey(t)
		bundle := buildBundle(t, []bundleKeySpec{
			{Key: a, Issuer: testIssuer},
			{Key: b, Issuer: testIssuer},
		}, nil)
		if _, err := approval.NewVerifier(bundle, nonces, clock); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("key windows with inverted order rejected", func(t *testing.T) {
		t.Parallel()
		key := generateKey(t)
		bundle := buildBundle(t, []bundleKeySpec{{
			Key:       key,
			Issuer:    testIssuer,
			NotBefore: fixedNow.Add(time.Hour).Format(time.RFC3339),
			NotAfter:  fixedNow.Add(-time.Hour).Format(time.RFC3339),
		}}, nil)
		if _, err := approval.NewVerifier(bundle, nonces, clock); err == nil {
			t.Fatal("accepted a key window with not_after before not_before")
		}
	})
}

// bundleJSON re-serializes a bundle document from a mutable map for
// structural mutations.
func bundleMap(t *testing.T, keys []bundleKeySpec, revoked []string) map[string]any {
	t.Helper()
	raw := buildBundle(t, keys, revoked)
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestBundleStrictness(t *testing.T) {
	t.Parallel()
	nonces := &fakeNonces{states: map[string]approval.NonceState{}}
	clock := func() time.Time { return fixedNow }
	good := generateKey(t)

	cases := map[string]func() []byte{
		"not json": func() []byte { return []byte("not json") },
		"trailing data": func() []byte {
			return append(buildBundle(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil), []byte(" {}")...)
		},
		"unknown top member": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["extra"] = true
			return marshal(t, doc)
		},
		"wrong version": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["version"] = "kimera-trust-bundle/v2"
			return marshal(t, doc)
		},
		"missing version": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			delete(doc, "version")
			return marshal(t, doc)
		},
		"missing audience": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			delete(doc, "audience")
			return marshal(t, doc)
		},
		"empty audience": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["audience"] = ""
			return marshal(t, doc)
		},
		"missing keys": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			delete(doc, "keys")
			return marshal(t, doc)
		},
		"empty keys": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"] = []any{}
			return marshal(t, doc)
		},
		"unknown key entry member": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"].([]any)[0].(map[string]any)["comment"] = "rotation notes"
			return marshal(t, doc)
		},
		"kid does not match public key": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"].([]any)[0].(map[string]any)["kid"] = strings.Repeat("0", 64)
			return marshal(t, doc)
		},
		"kid uppercase": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			entry := doc["keys"].([]any)[0].(map[string]any)
			entry["kid"] = strings.ToUpper(entry["kid"].(string))
			return marshal(t, doc)
		},
		"public key wrong length": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"].([]any)[0].(map[string]any)["public_key"] = base64.StdEncoding.EncodeToString(make([]byte, 31))
			return marshal(t, doc)
		},
		"public key bad base64": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"].([]any)[0].(map[string]any)["public_key"] = "!!!not-base64!!!"
			return marshal(t, doc)
		},
		"public key non-canonical whitespace": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			entry := doc["keys"].([]any)[0].(map[string]any)
			enc := entry["public_key"].(string)
			entry["public_key"] = enc[:8] + "\n" + enc[8:]
			return marshal(t, doc)
		},
		"missing issuer": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			delete(doc["keys"].([]any)[0].(map[string]any), "issuer")
			return marshal(t, doc)
		},
		"malformed not_before": func() []byte {
			bundle := buildBundle(t, []bundleKeySpec{{Key: good, Issuer: testIssuer, NotBefore: "soon"}}, nil)
			return bundle
		},
		"malformed not_after": func() []byte {
			return buildBundle(t, []bundleKeySpec{{Key: good, Issuer: testIssuer, NotAfter: "2026-12-23"}}, nil)
		},
		"duplicate kids": func() []byte {
			return buildBundle(t, []bundleKeySpec{
				{Key: good, Issuer: testIssuer},
				{Key: good, Issuer: testOtherIss},
			}, nil)
		},
		"revoked entry bad shape": func() []byte {
			return buildBundle(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, []string{"not-hex"})
		},
		"revoked duplicates": func() []byte {
			kid := keyIDOf(publicKeyOf(good))
			return buildBundle(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, []string{kid, kid})
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := approval.NewVerifier(build(), nonces, clock); !errors.Is(err, approval.ErrInvalidBundle) {
				t.Fatalf("got %v; want invalid bundle error", err)
			}
		})
	}
}

func TestBundleDuplicateMemberRejected(t *testing.T) {
	t.Parallel()
	key := generateKey(t)
	good := buildBundle(t, []bundleKeySpec{{Key: key, Issuer: testIssuer}}, nil)
	// Splice a duplicate audience member into the document text.
	text := string(good)
	idx := strings.Index(text, `"audience"`)
	if idx < 0 {
		t.Fatal("fixture missing audience")
	}
	dup := text[:idx] + `"audience":"` + testAudience + `",` + text[idx:]
	nonces := &fakeNonces{states: map[string]approval.NonceState{}}
	if _, err := approval.NewVerifier([]byte(dup), nonces, func() time.Time { return fixedNow }); !errors.Is(err, approval.ErrInvalidBundle) {
		t.Fatalf("got %v; want invalid bundle error", err)
	}
}

func TestRevokedKeyCannotVerifyEvenWhenListed(t *testing.T) {
	t.Parallel()
	key := generateKey(t)
	kid := keyIDOf(publicKeyOf(key))
	nonces := &fakeNonces{states: map[string]approval.NonceState{}}
	// The key is both a bundle entry and on the revocation list: revocation wins.
	bundle := buildBundle(t, []bundleKeySpec{{Key: key, Issuer: testIssuer}}, []string{kid})
	v, err := approval.NewVerifier(bundle, nonces, func() time.Time { return fixedNow })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(t.Context(), signReceipt(t, key, validPayload()), validRun()); !errors.Is(err, approval.ErrRevokedKey) {
		t.Fatalf("got %v; want revoked key denial", err)
	}
}

func TestBundleDocumentedAsConfigNotArtifact(t *testing.T) {
	t.Parallel()
	// The bundle and receipt error families are disjoint for errors.Is, and
	// the load failure is a positive member of the bundle family.
	nonces := &fakeNonces{states: map[string]approval.NonceState{}}
	_, err := approval.NewVerifier([]byte("{"), nonces, func() time.Time { return fixedNow })
	if err == nil {
		t.Fatal("accepted a malformed bundle")
	}
	if !errors.Is(err, approval.ErrInvalidBundle) {
		t.Fatalf("got %v; want invalid bundle error", err)
	}
	if errors.Is(err, approval.ErrMalformedReceipt) {
		t.Fatal("bundle parse error aliased into the receipt denial family")
	}
}

func ExampleNonceObjectNameFromHash() {
	fmt.Println(approval.NonceObjectNameFromHash(testNonceHash))
	// Output: nonce-cda7f4918ec78ed571b271a6c8719a0a4e6f834380f2b6b545ff6d54e4165f96
}

// TestBundleExplicitNullRejected pins A3.2 on the trust bundle: null is
// never omission, while omitting optional members stays valid.
func TestBundleExplicitNullRejected(t *testing.T) {
	t.Parallel()
	nonces := &fakeNonces{states: map[string]approval.NonceState{}}
	clock := func() time.Time { return fixedNow }
	good := generateKey(t)

	cases := map[string]func() []byte{
		"version null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["version"] = nil
			return marshal(t, doc)
		},
		"audience null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["audience"] = nil
			return marshal(t, doc)
		},
		"keys null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"] = nil
			return marshal(t, doc)
		},
		"key entry null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"] = []any{nil}
			return marshal(t, doc)
		},
		"kid null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"].([]any)[0].(map[string]any)["kid"] = nil
			return marshal(t, doc)
		},
		"public_key null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"].([]any)[0].(map[string]any)["public_key"] = nil
			return marshal(t, doc)
		},
		"issuer null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"].([]any)[0].(map[string]any)["issuer"] = nil
			return marshal(t, doc)
		},
		"not_before null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"].([]any)[0].(map[string]any)["not_before"] = nil
			return marshal(t, doc)
		},
		"not_after null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["keys"].([]any)[0].(map[string]any)["not_after"] = nil
			return marshal(t, doc)
		},
		"revoked_keys null": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["revoked_keys"] = nil
			return marshal(t, doc)
		},
		"revoked_keys null element": func() []byte {
			doc := bundleMap(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
			doc["revoked_keys"] = []any{nil}
			return marshal(t, doc)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := approval.NewVerifier(build(), nonces, clock); !errors.Is(err, approval.ErrInvalidBundle) {
				t.Fatalf("got %v; want invalid bundle error", err)
			}
		})
	}
	t.Run("omission semantics intact", func(t *testing.T) {
		t.Parallel()
		// No revoked_keys member, no key windows: the minimal valid bundle.
		bundle := buildBundle(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, nil)
		if _, err := approval.NewVerifier(bundle, nonces, clock); err != nil {
			t.Fatalf("minimal bundle must load: %v", err)
		}
		// An empty revocation list is not null and stays valid.
		bundle = buildBundle(t, []bundleKeySpec{{Key: good, Issuer: testIssuer}}, []string{})
		if _, err := approval.NewVerifier(bundle, nonces, clock); err != nil {
			t.Fatalf("empty revocation list must load: %v", err)
		}
	})
}

// TestBundleWindowTimestampProfile applies the A3.1 grammar to not_before
// and not_after.
func TestBundleWindowTimestampProfile(t *testing.T) {
	t.Parallel()
	nonces := &fakeNonces{states: map[string]approval.NonceState{}}
	clock := func() time.Time { return fixedNow }
	for name, form := range badTimestampForms {
		t.Run("not_before "+name, func(t *testing.T) {
			t.Parallel()
			key := generateKey(t)
			bundle := buildBundle(t, []bundleKeySpec{{Key: key, Issuer: testIssuer, NotBefore: form}}, nil)
			if _, err := approval.NewVerifier(bundle, nonces, clock); !errors.Is(err, approval.ErrInvalidBundle) {
				t.Fatalf("got %v; want invalid bundle error for %q", err, form)
			}
		})
		t.Run("not_after "+name, func(t *testing.T) {
			t.Parallel()
			key := generateKey(t)
			bundle := buildBundle(t, []bundleKeySpec{{Key: key, Issuer: testIssuer, NotAfter: form}}, nil)
			if _, err := approval.NewVerifier(bundle, nonces, clock); !errors.Is(err, approval.ErrInvalidBundle) {
				t.Fatalf("got %v; want invalid bundle error for %q", err, form)
			}
		})
	}
	t.Run("positive fractional window", func(t *testing.T) {
		t.Parallel()
		key := generateKey(t)
		bundle := buildBundle(t, []bundleKeySpec{{
			Key:       key,
			Issuer:    testIssuer,
			NotBefore: "2026-12-23T10:00:00.123456789+01:00", // exactly 35 chars
			NotAfter:  fixedNow.Add(time.Hour).Format(time.RFC3339),
		}}, nil)
		if _, err := approval.NewVerifier(bundle, nonces, clock); err != nil {
			t.Fatalf("profile-positive window must load: %v", err)
		}
	})
	t.Run("window omission still optional", func(t *testing.T) {
		t.Parallel()
		key := generateKey(t)
		bundle := buildBundle(t, []bundleKeySpec{{Key: key, Issuer: testIssuer}}, nil)
		if _, err := approval.NewVerifier(bundle, nonces, clock); err != nil {
			t.Fatalf("windowless key must load: %v", err)
		}
	})
}

// TestBundleCountCaps pins the schema bounds — 64 keys, 256 revocation
// fingerprints — with the exact boundary accepted on both sides.
func TestBundleCountCaps(t *testing.T) {
	t.Parallel()
	nonces := &fakeNonces{states: map[string]approval.NonceState{}}
	clock := func() time.Time { return fixedNow }

	keys := func(n int) []bundleKeySpec {
		out := make([]bundleKeySpec, n)
		for i := range out {
			out[i] = bundleKeySpec{Key: generateKey(t), Issuer: testIssuer}
		}
		return out
	}
	fingerprints := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("%064x", i+1) // distinct lowercase hex64 shapes
		}
		return out
	}

	t.Run("64 keys accepted", func(t *testing.T) {
		t.Parallel()
		bundle := buildBundle(t, keys(64), nil)
		if _, err := approval.NewVerifier(bundle, nonces, clock); err != nil {
			t.Fatalf("64 keys must load: %v", err)
		}
	})
	t.Run("65 keys rejected", func(t *testing.T) {
		t.Parallel()
		bundle := buildBundle(t, keys(65), nil)
		if _, err := approval.NewVerifier(bundle, nonces, clock); !errors.Is(err, approval.ErrInvalidBundle) {
			t.Fatalf("got %v; want invalid bundle error", err)
		}
	})
	t.Run("256 revoked accepted", func(t *testing.T) {
		t.Parallel()
		bundle := buildBundle(t, []bundleKeySpec{{Key: generateKey(t), Issuer: testIssuer}}, fingerprints(256))
		if _, err := approval.NewVerifier(bundle, nonces, clock); err != nil {
			t.Fatalf("256 revoked fingerprints must load: %v", err)
		}
	})
	t.Run("257 revoked rejected", func(t *testing.T) {
		t.Parallel()
		bundle := buildBundle(t, []bundleKeySpec{{Key: generateKey(t), Issuer: testIssuer}}, fingerprints(257))
		if _, err := approval.NewVerifier(bundle, nonces, clock); !errors.Is(err, approval.ErrInvalidBundle) {
			t.Fatalf("got %v; want invalid bundle error", err)
		}
	})
}
