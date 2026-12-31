package approval_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dynatrace-oss/kimera/controller/approval"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// shapeValidKid is a well-formed key identifier that need not correspond to
// any real key: parse-strictness cases fail before key lookup.
const shapeValidKid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// shapeValidHeader is a strict-shape header used when the payload itself is
// the malformed variable under test.
var shapeValidHeader = []byte(`{"alg":"EdDSA","kid":"` + shapeValidKid + `"}`)

// malformedCases are receipts that must die at parse strictness, the first
// verification step. None of them depends on signature validity.
func malformedCases(t *testing.T) map[string]func(t *testing.T, h *harness) string {
	t.Helper()
	valid := validPayload()

	signedWith := func(mutate func(p map[string]any)) func(t *testing.T, h *harness) string {
		return func(t *testing.T, h *harness) string {
			p := validPayload()
			mutate(p)
			return signReceipt(t, h.key, p)
		}
	}
	raw := func(receipt string) func(*testing.T, *harness) string {
		return func(*testing.T, *harness) string { return receipt }
	}
	rawSigned := func(header, payload []byte) func(*testing.T, *harness) string {
		return func(_ *testing.T, h *harness) string { return signRaw(h.key, header, payload) }
	}

	cases := map[string]func(t *testing.T, h *harness) string{
		"empty input":   raw(""),
		"one segment":   raw("aaaa"),
		"two segments":  raw("aaaa.bbbb"),
		"four segments": raw("aaaa.bbbb.cccc.dddd"),
		"empty header segment": func(t *testing.T, h *harness) string {
			return corruptSegment(h.signValid(t), 0, "")
		},
		"empty payload segment": func(t *testing.T, h *harness) string {
			return corruptSegment(h.signValid(t), 1, "")
		},
		"empty signature segment": func(t *testing.T, h *harness) string {
			return corruptSegment(h.signValid(t), 2, "")
		},
		"base64 invalid alphabet payload": func(t *testing.T, h *harness) string {
			return corruptSegment(h.signValid(t), 1, "!!!invalid!!!")
		},
		"base64 invalid alphabet header": func(t *testing.T, h *harness) string {
			return corruptSegment(h.signValid(t), 0, "???")
		},
		"base64 padding rejected": func(t *testing.T, h *harness) string {
			// Raw base64url forbids padding anywhere; one '=' is enough.
			parts := strings.Split(h.signValid(t), ".")
			parts[1] += "="
			return strings.Join(parts, ".")
		},
		"base64 whitespace in segment": func(t *testing.T, h *harness) string {
			parts := strings.Split(h.signValid(t), ".")
			parts[1] = parts[1][:4] + "\n" + parts[1][4:]
			return strings.Join(parts, ".")
		},
		"oversized receipt": signedWith(func(p map[string]any) {
			big := make([]string, 64)
			for i := range big {
				big[i] = strings.Repeat("u", 64)
			}
			p["target_uids"] = big
		}),
		"header not json":       rawSigned([]byte("not json"), marshal(t, valid)),
		"header is array":       rawSigned([]byte(`[]`), marshal(t, valid)),
		"header is null":        rawSigned([]byte(`null`), marshal(t, valid)),
		"header trailing data":  rawSigned([]byte(`{"alg":"EdDSA","kid":"x"} garbage`), marshal(t, valid)),
		"payload not json":      rawSigned(shapeValidHeader, []byte("not json")),
		"payload is array":      rawSigned(shapeValidHeader, []byte(`[]`)),
		"payload is null":       rawSigned(shapeValidHeader, []byte(`null`)),
		"payload trailing data": rawSigned(shapeValidHeader, append(marshal(t, valid), " {...}"...)),
		"payload unknown field": signedWith(func(p map[string]any) {
			p["extra"] = "injected"
		}),
		"payload unknown nested budget field": signedWith(func(p map[string]any) {
			p["budget"] = map[string]any{"operations": 1, "cheat": 99}
		}),
		"budget negative": signedWith(func(p map[string]any) { p["budget"] = map[string]any{"operations": -1} }),
		"budget fraction": signedWith(func(p map[string]any) { p["budget"] = map[string]any{"operations": 1.5} }),
		"budget string":   signedWith(func(p map[string]any) { p["budget"] = map[string]any{"operations": "1"} }),
	}

	// Algorithm confusion and none-alg: every alg value except exactly EdDSA.
	for _, alg := range []string{"none", "HS256", "RS256", "ES256", "eddsa", "EDDSA", "EdDSA "} {
		header := []byte(`{"alg":"` + alg + `","kid":"` + shapeValidKid + `"}`)
		cases["alg confusion "+alg] = rawSigned(header, marshal(t, valid))
	}

	// Header strictness: unknown parameters and injection vectors are all
	// rejected as malformed before any key lookup happens.
	for _, injected := range []string{
		`"jku":"https://evil.example/key.json"`,
		`"x5c":["MIIB"]`,
		`"typ":"JWT"`,
		`"crit":["exp"]`,
		`"cty":"json"`,
	} {
		header := []byte(`{"alg":"EdDSA","kid":"` + shapeValidKid + `",` + injected + `}`)
		name := strings.SplitN(strings.TrimPrefix(injected, `"`), `"`, 2)[0]
		cases["header injected "+name] = rawSigned(header, marshal(t, valid))
	}

	// kid shape violations in the header.
	for name, kid := range map[string]string{
		"uppercase": strings.ToUpper(shapeValidKid),
		"too short": "abcd",
		"too long":  shapeValidKid + "00",
		"non hex":   strings.Repeat("z", 64),
		"empty":     "",
	} {
		header := []byte(`{"alg":"EdDSA","kid":"` + kid + `"}`)
		cases["kid "+name] = rawSigned(header, marshal(t, valid))
	}

	// Duplicate header members: a second occurrence must not silently win,
	// even when both occurrences carry the same value.
	cases["header duplicate alg"] = rawSigned(
		[]byte(`{"alg":"EdDSA","alg":"EdDSA","kid":"`+shapeValidKid+`"}`), marshal(t, valid))
	cases["header duplicate kid"] = rawSigned(
		[]byte(`{"alg":"EdDSA","kid":"`+shapeValidKid+`","kid":"`+shapeValidKid+`"}`), marshal(t, valid))

	return cases
}

func TestParseStrictness(t *testing.T) {
	t.Parallel()
	for name, build := range malformedCases(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			receipt := build(t, h)
			if _, err := h.verify(t.Context(), receipt); !errors.Is(err, approval.ErrMalformedReceipt) {
				t.Fatalf("got %v; want malformed receipt denial", err)
			}
			if h.nonces.callCount() != 0 {
				t.Fatal("nonce store consulted during parse strictness")
			}
		})
	}
}

// TestPayloadSchemaStrictness mutates one payload member at a time into a
// schema violation, re-signs with the trusted key, and requires a malformed
// denial: the failure must precede and never reach key or nonce checks.
func TestPayloadSchemaStrictness(t *testing.T) {
	t.Parallel()
	longUID := strings.Repeat("u", 65)
	cases := map[string]any{
		// Wrong types.
		"v non-string":          map[string]any{"v": 1},
		"nonce non-string":      map[string]any{"nonce": 42},
		"namespace_uids string": map[string]any{"namespace_uids": "ns-uid-1"},
		"target_uids string":    map[string]any{"target_uids": "x"},
		"budget non-object":     map[string]any{"budget": 7},
		// Closed version vocabulary.
		"v wrong version": map[string]any{"v": "validation-receipt/v2"},
		"v empty":         map[string]any{"v": ""},
		"v case":          map[string]any{"v": "Validation-Receipt/v1"},
		// nonce shape.
		"nonce too short":  map[string]any{"nonce": testNonce[:21]},
		"nonce too long":   map[string]any{"nonce": strings.Repeat("n", 129)},
		"nonce bad char +": map[string]any{"nonce": testNonce[:21] + "+ab"},
		"nonce bad char .": map[string]any{"nonce": testNonce[:21] + ".ab"},
		"nonce bad space":  map[string]any{"nonce": testNonce[:21] + " ab"},
		// Timestamp shape.
		"iat garbage":     map[string]any{"iat": "yesterday"},
		"iat no timezone": map[string]any{"iat": "2026-12-23T11:30:00"},
		"iat date only":   map[string]any{"iat": "2026-12-23"},
		"iat overlong":    map[string]any{"iat": "2026-12-23T11:30:00.0000000001+01:00"}, // 36 chars, over the 35 cap
		"nbf garbage":     map[string]any{"nbf": "2026-13-45T99:99:99Z"},
		"exp non-string":  map[string]any{"exp": 1780000000},
		"nbf equals exp":  map[string]any{"nbf": validPayload()["exp"]},
		"nbf after exp":   map[string]any{"nbf": fixedNow.Add(2 * time.Hour).Format(time.RFC3339), "exp": fixedNow.Add(time.Hour).Format(time.RFC3339)},
		// Digest shape.
		"recipe_digest uppercase": map[string]any{"recipe_digest": strings.ToUpper(testRecipeDig)},
		"recipe_digest short":     map[string]any{"recipe_digest": testRecipeDig[:63]},
		"recipe_digest non-hex":   map[string]any{"recipe_digest": strings.Repeat("g", 64)},
		"plan_digest uppercase":   map[string]any{"plan_digest": strings.ToUpper(testPlanDig)},
		"plan_digest long":        map[string]any{"plan_digest": testPlanDig + "00"},
		// UID bounds.
		"cluster_uid empty":    map[string]any{"cluster_uid": ""},
		"cluster_uid overlong": map[string]any{"cluster_uid": longUID},
		"subject empty":        map[string]any{"sub": ""},
		"subject overlong":     map[string]any{"sub": strings.Repeat("s", 257)},
		"issuer empty":         map[string]any{"iss": ""},
		"issuer overlong":      map[string]any{"iss": strings.Repeat("i", 129)},
		"audience empty":       map[string]any{"aud": ""},
		"audience overlong":    map[string]any{"aud": strings.Repeat("a", 129)},
		// namespace_uids cardinality and distinctness.
		"namespace_uids empty array": map[string]any{"namespace_uids": []string{}},
		"namespace_uids nine": map[string]any{"namespace_uids": []string{
			"n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9",
		}},
		"namespace_uids duplicates":  map[string]any{"namespace_uids": []string{"ns-uid-1", "ns-uid-1"}},
		"namespace_uids empty entry": map[string]any{"namespace_uids": []string{"ns-uid-1", ""}},
		"namespace_uids long entry":  map[string]any{"namespace_uids": []string{longUID}},
		// target_uids cardinality.
		"target_uids empty entry":    map[string]any{"target_uids": []string{""}},
		"target_uids sixty-five":     map[string]any{"target_uids": repeatStrings("w", 65)},
		"target_uids overlong entry": map[string]any{"target_uids": []string{longUID}},
		"target_uids duplicates":     map[string]any{"target_uids": []string{"wl-uid-1", "wl-uid-1"}},
		// Risk token shape.
		"permitted_risk empty":     map[string]any{"permitted_risk": ""},
		"permitted_risk uppercase": map[string]any{"permitted_risk": "READ_ONLY"},
		"permitted_risk mixed":     map[string]any{"permitted_risk": "read-only"},
		"permitted_risk digit":     map[string]any{"permitted_risk": "1read_only"},
		"permitted_risk overlong":  map[string]any{"permitted_risk": strings.Repeat("r", 65)},
		// Budget numeric range: values above uint32 cannot decode.
		"budget uint32 overflow": map[string]any{"budget": map[string]any{"operations": 4294967296}},
	}
	for name, mutation := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			p := validPayload()
			for k, v := range mutation.(map[string]any) {
				p[k] = v
			}
			if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, approval.ErrMalformedReceipt) {
				t.Fatalf("got %v; want malformed receipt denial", err)
			}
		})
	}
}

func repeatStrings(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

// TestPayloadMissingMembers deletes each required payload member one at a
// time. Strict documents have no defaults: absence is malformed.
func TestPayloadMissingMembers(t *testing.T) {
	t.Parallel()
	for _, field := range []string{
		"v", "iss", "aud", "sub", "nonce", "iat", "nbf", "exp",
		"cluster_uid", "namespace_uids", "target_uids",
		"recipe_digest", "plan_digest", "permitted_risk",
	} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			p := validPayload()
			delete(p, field)
			if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, approval.ErrMalformedReceipt) {
				t.Fatalf("got %v; want malformed receipt denial", err)
			}
		})
	}
}

// TestDuplicatePayloadMembers hand-assembles payload JSON with duplicate keys,
// including a unicode-escaped alias, because a strict parser must not let a
// second occurrence silently win.
func TestDuplicatePayloadMembers(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	payload := marshal(t, validPayload())
	for name, build := range map[string]func() []byte{
		"plain duplicate": func() []byte {
			return append([]byte(`{"nonce":"`+testNonce+`",`), payload[1:]...)
		},
		"escaped duplicate": func() []byte {
			return append([]byte(`{"\u006eonce":"`+testNonce+`",`), payload[1:]...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			receipt := signRaw(h.key, headerJSON(h.key), build())
			if _, err := h.verify(t.Context(), receipt); !errors.Is(err, approval.ErrMalformedReceipt) {
				t.Fatalf("got %v; want malformed receipt denial", err)
			}
		})
	}
}

// TestMalformedSignatureEncoding covers the third segment: wrong length or
// corrupt encoding dies at parse strictness.
func TestMalformedSignatureEncoding(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	valid := h.signValid(t)
	for name, receipt := range map[string]string{
		"short signature":  corruptSegment(valid, 2, b64(make([]byte, 63))),
		"long signature":   corruptSegment(valid, 2, b64(make([]byte, 65))),
		"empty signature":  corruptSegment(valid, 2, ""),
		"invalid alphabet": corruptSegment(valid, 2, "===="),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := h.verify(t.Context(), receipt); !errors.Is(err, approval.ErrMalformedReceipt) {
				t.Fatalf("got %v; want malformed receipt denial", err)
			}
		})
	}
}

// badTimestampForms are outside the narrowed RFC3339 profile of amendment
// A3.1. Several of them are accepted by Go's time.Parse fallback; all of them
// are malformed on the wire. The bundle-window tests reuse the same table.
var badTimestampForms = map[string]string{
	"one-digit hour":        "2026-12-23T1:00:00Z",
	"comma fraction":        "2026-12-23T11:00:00,5Z",
	"offset plus 24 hours":  "2026-12-23T11:00:00+24:00",
	"offset minute 60":      "2026-12-23T11:00:00+00:60",
	"lowercase t":           "2026-12-23t11:00:00Z",
	"lowercase z":           "2026-12-23T11:00:00z",
	"leap second 60":        "2026-12-23T11:00:60Z",
	"over-9-digit fraction": "2026-12-23T11:00:00.0000000001Z",
	"fraction dot only":     "2026-12-23T11:00:00.Z",
	"missing timezone":      "2026-12-23T11:00:00",
	"trailing garbage":      "2026-12-23T11:00:00Z07:00",
	"space separator":       "2026-12-23 11:00:00Z",
}

// goodTimestampForms are inside the narrowed profile, including the boundary
// shapes: exactly 35 chars with a 9-digit fraction and numeric offset, the
// maximal offset, a negative-zero offset, and a one-digit fraction.
var goodTimestampForms = map[string]string{
	"plain zulu":              "2026-12-23T11:00:00Z",
	"35-char fraction offset": "2026-12-23T10:00:00.123456789+01:00",
	"9-digit fraction zulu":   "2026-12-23T11:00:00.123456789Z",
	"1-digit fraction":        "2026-12-23T11:00:00.5Z",
	"maximal numeric offset":  "2026-12-23T11:00:00+23:59",
	"negative zero offset":    "2026-12-23T11:00:00-00:00",
	"negative offset":         "2026-12-23T11:00:00-05:30",
}

// TestTimestampProfileStrictness pins the A3.1 grammar: negatives run on
// evidence-only iat so success proves acceptance; nbf/exp spot-check the shared path.
func TestTimestampProfileStrictness(t *testing.T) {
	t.Parallel()
	t.Run("malformed forms on iat", func(t *testing.T) {
		t.Parallel()
		for name, form := range badTimestampForms {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				h := newHarness(t)
				p := validPayload()
				p["iat"] = form
				if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, approval.ErrMalformedReceipt) {
					t.Fatalf("got %v; want malformed receipt denial for %q", err, form)
				}
			})
		}
	})
	t.Run("malformed forms on nbf and exp", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		p := validPayload()
		p["nbf"] = "2026-12-23T1:00:00Z" // one-digit hour
		if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, approval.ErrMalformedReceipt) {
			t.Fatalf("nbf: got %v; want malformed receipt denial", err)
		}
		p = validPayload()
		p["nbf"] = fixedNow.Add(-time.Hour).Format(time.RFC3339)
		p["exp"] = "2026-12-23T13:00:00,5Z" // comma fraction
		if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, approval.ErrMalformedReceipt) {
			t.Fatalf("exp: got %v; want malformed receipt denial", err)
		}
	})
	t.Run("profile-positive forms on iat", func(t *testing.T) {
		t.Parallel()
		for name, form := range goodTimestampForms {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				h := newHarness(t)
				p := validPayload()
				p["iat"] = form
				if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); err != nil {
					t.Fatalf("got %v; want verification for %q", err, form)
				}
			})
		}
	})
	t.Run("positive conversion accuracy", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		p := validPayload()
		// 10:00:00.5 at +01:00 is 09:00:00.5 UTC; the conversion must honor
		// both the fraction and the offset.
		p["iat"] = "2026-12-23T10:00:00.5+01:00"
		grant, err := h.verify(t.Context(), signReceipt(t, h.key, p))
		if err != nil {
			t.Fatal(err)
		}
		want := time.Date(2026, 12, 23, 9, 0, 0, 500000000, time.UTC)
		if !grant.IssuedAt.Equal(want) {
			t.Fatalf("iat converted to %v; want %v", grant.IssuedAt, want)
		}
	})
}

// TestExplicitNullRejected pins A3.2: null is never absence anywhere in
// the payload, while omitting optional members stays valid.
func TestExplicitNullRejected(t *testing.T) {
	t.Parallel()
	cases := map[string]func(p map[string]any){
		"budget null": func(p map[string]any) { p["budget"] = nil },
		"budget operations null": func(p map[string]any) {
			p["budget"] = map[string]any{"operations": nil}
		},
		"budget mutations null": func(p map[string]any) {
			p["budget"] = map[string]any{"operations": 1, "mutations": nil}
		},
		"budget wall clock null": func(p map[string]any) {
			p["budget"] = map[string]any{"wall_clock_seconds": nil}
		},
		"budget concurrency null": func(p map[string]any) {
			p["budget"] = map[string]any{"concurrency": nil}
		},
		"v null":              func(p map[string]any) { p["v"] = nil },
		"iss null":            func(p map[string]any) { p["iss"] = nil },
		"aud null":            func(p map[string]any) { p["aud"] = nil },
		"sub null":            func(p map[string]any) { p["sub"] = nil },
		"nonce null":          func(p map[string]any) { p["nonce"] = nil },
		"iat null":            func(p map[string]any) { p["iat"] = nil },
		"nbf null":            func(p map[string]any) { p["nbf"] = nil },
		"exp null":            func(p map[string]any) { p["exp"] = nil },
		"cluster_uid null":    func(p map[string]any) { p["cluster_uid"] = nil },
		"namespace_uids null": func(p map[string]any) { p["namespace_uids"] = nil },
		"target_uids null":    func(p map[string]any) { p["target_uids"] = nil },
		"recipe_digest null":  func(p map[string]any) { p["recipe_digest"] = nil },
		"plan_digest null":    func(p map[string]any) { p["plan_digest"] = nil },
		"permitted_risk null": func(p map[string]any) { p["permitted_risk"] = nil },
		"null array element": func(p map[string]any) {
			p["namespace_uids"] = []any{"ns-uid-1", nil}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHarness(t)
			p := validPayload()
			mutate(p)
			if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); !errors.Is(err, approval.ErrMalformedReceipt) {
				t.Fatalf("got %v; want malformed receipt denial", err)
			}
		})
	}
	t.Run("omission semantics intact", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		p := validPayload()
		delete(p, "budget") // omitted optional member still verifies
		if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); err != nil {
			t.Fatalf("omitted budget must verify: %v", err)
		}
		p = validPayload()
		p["budget"] = map[string]any{} // an empty object is not null
		if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); err != nil {
			t.Fatalf("empty budget object must verify: %v", err)
		}
		p = validPayload()
		p["budget"] = map[string]any{"operations": 2} // partial members omitted
		if _, err := h.verify(t.Context(), signReceipt(t, h.key, p)); err != nil {
			t.Fatalf("partial budget must verify: %v", err)
		}
	})
}

// TestTargetUIDDuplicatesMalformed pins A3.3. The run facts carry the
// same duplicates, so only parse-time rejection can deny — pre-fix this verified.
func TestTargetUIDDuplicatesMalformed(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	p := validPayload()
	p["target_uids"] = []string{"wl-uid-1", "wl-uid-1"}
	run := validRun()
	run.TargetUIDs = []string{"wl-uid-1", "wl-uid-1"}
	if _, err := h.verifier.Verify(t.Context(), signReceipt(t, h.key, p), run); !errors.Is(err, approval.ErrMalformedReceipt) {
		t.Fatalf("got %v; want malformed receipt denial", err)
	}
}

// TestNonCanonicalBase64TrailingBits: the signed input does not cover the
// signature segment's encoding, so non-canonical trailing bits must not verify.
func TestNonCanonicalBase64TrailingBits(t *testing.T) {
	t.Parallel()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	nonCanonical := func(segment string) string {
		last := segment[len(segment)-1]
		idx := strings.IndexByte(alphabet, last)
		if idx < 0 {
			t.Fatalf("segment ends outside the base64url alphabet: %q", last)
		}
		// Flip the lowest padding bit: the decoder ignores it, so the decoded
		// bytes are identical but the encoding is not canonical.
		variant := alphabet[idx^1]
		return segment[:len(segment)-1] + string(variant)
	}

	t.Run("signature segment", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		receipt := h.signValid(t)
		parts := strings.Split(receipt, ".")
		mutated := nonCanonical(parts[2])
		if mutated == parts[2] {
			t.Fatal("construction error: variant equals the canonical encoding")
		}
		canonicalBytes, err1 := base64.RawURLEncoding.DecodeString(parts[2])
		variantBytes, err2 := base64.RawURLEncoding.DecodeString(mutated)
		if err1 != nil || err2 != nil || string(canonicalBytes) != string(variantBytes) {
			t.Fatal("construction error: variant must decode to identical bytes")
		}
		parts[2] = mutated
		if _, err := h.verify(t.Context(), strings.Join(parts, ".")); !errors.Is(err, approval.ErrMalformedReceipt) {
			t.Fatalf("got %v; want malformed receipt denial", err)
		}
	})
	t.Run("payload segment", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		p := validPayload()
		// Force a length with nonzero mod 3 so trailing padding bits exist.
		for len(marshal(t, p))%3 == 0 {
			p["sub"] = p["sub"].(string) + "x"
		}
		receipt := signReceipt(t, h.key, p)
		parts := strings.Split(receipt, ".")
		parts[1] = nonCanonical(parts[1])
		if _, err := h.verify(t.Context(), strings.Join(parts, ".")); !errors.Is(err, approval.ErrMalformedReceipt) {
			t.Fatalf("got %v; want malformed receipt denial", err)
		}
	})
	t.Run("canonical control verifies", func(t *testing.T) {
		t.Parallel()
		h := newHarness(t)
		if _, err := h.verify(t.Context(), h.signValid(t)); err != nil {
			t.Fatalf("unmodified receipt must verify: %v", err)
		}
	})
}
