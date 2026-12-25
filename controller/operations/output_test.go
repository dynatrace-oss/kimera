package operations_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
)

const testInvocationDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testEntry(t *testing.T) operations.Entry {
	t.Helper()
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	return document.Entries[1]
}

func validAssessFacts() []operations.FactInput {
	return []operations.FactInput{
		{Key: "inventory_error_count", State: operationassert.FactObserved, Value: int64(0), Source: "derived", EvidenceRefs: []string{"fact:derived/" + testInvocationDigest}},
		{Key: "network_policy_count", State: operationassert.FactObserved, Value: int64(1), Source: "kubernetes_api", EvidenceRefs: []string{"k8s:list/networking.k8s.io/v1/networkpolicies/ns/unguard"}},
		{Key: "service_count", State: operationassert.FactObserved, Value: int64(2), Source: "kubernetes_api", EvidenceRefs: []string{"k8s:list/core/v1/services/ns/unguard"}},
		{Key: "workload_count", State: operationassert.FactObserved, Value: int64(3), Source: "kubernetes_api", EvidenceRefs: []string{"k8s:list/apps/v1/deployments/ns/unguard"}},
	}
}

func TestBuildValidOutput(t *testing.T) {
	built, err := operations.BuildOutput(testEntry(t), testInvocationDigest, validAssessFacts())
	if err != nil {
		t.Fatalf("build output: %v", err)
	}
	if built.Digest == "" || len(built.Digest) != 64 {
		t.Fatalf("digest = %q", built.Digest)
	}
	if len(built.Canonical) == 0 || len(built.Canonical) > 8192 {
		t.Fatalf("canonical length = %d", len(built.Canonical))
	}
	if len(built.Document.Assertions) != 2 {
		t.Fatalf("assertions = %#v", built.Document.Assertions)
	}
	results := map[string]string{}
	for _, assertion := range built.Document.Assertions {
		results[assertion.ID] = assertion.Result
	}
	if results["namespace_assessed"] != "PASS" || results["workload_observed"] != "PASS" {
		t.Fatalf("results = %#v", results)
	}
	validated, err := operations.ValidateOutputDocument(testEntry(t), testInvocationDigest, built.Canonical)
	if err != nil {
		t.Fatalf("validate built output: %v", err)
	}
	if validated.Digest != built.Digest || string(validated.Canonical) != string(built.Canonical) {
		t.Fatalf("round-trip digest/canonical mismatch")
	}
}

func TestAssertionStateMappingInOutput(t *testing.T) {
	entry := testEntry(t)
	for _, tc := range []struct {
		state operationassert.FactState
		want  string
	}{
		{operationassert.FactIndecisive, "INCONCLUSIVE"},
		{operationassert.FactUnavailable, "UNAVAILABLE"},
		{operationassert.FactError, "ERROR"},
	} {
		facts := validAssessFacts()
		facts[0].State = tc.state
		facts[0].Value = nil
		built, err := operations.BuildOutput(entry, testInvocationDigest, facts)
		if err != nil {
			t.Fatalf("build %s: %v", tc.state, err)
		}
		if built.Document.Assertions[0].Result != tc.want {
			t.Fatalf("%s result = %#v", tc.state, built.Document.Assertions)
		}
	}
	facts := validAssessFacts()
	facts[0].Value = int64(1)
	built, err := operations.BuildOutput(entry, testInvocationDigest, facts)
	if err != nil {
		t.Fatal(err)
	}
	if built.Document.Assertions[0].Result != "FAIL" {
		t.Fatalf("false comparison = %#v", built.Document.Assertions)
	}
}

func TestOutputConstructionRejectsMalformedFacts(t *testing.T) {
	entry := testEntry(t)
	cases := []struct {
		name   string
		mutate func([]operations.FactInput) []operations.FactInput
	}{
		{"missing-fact", func(f []operations.FactInput) []operations.FactInput { return f[:3] }},
		{"unknown-fact", func(f []operations.FactInput) []operations.FactInput { f[0].Key = "unknown"; return f }},
		{"duplicate-fact", func(f []operations.FactInput) []operations.FactInput { return append(f, f[0]) }},
		{"observed-without-value", func(f []operations.FactInput) []operations.FactInput { f[0].Value = nil; return f }},
		{"observed-without-source", func(f []operations.FactInput) []operations.FactInput { f[0].Source = ""; return f }},
		{"wrong-provenance", func(f []operations.FactInput) []operations.FactInput { f[0].Source = "kubernetes_api"; return f }},
		{"observed-without-evidence", func(f []operations.FactInput) []operations.FactInput { f[0].EvidenceRefs = nil; return f }},
		{"nonobserved-with-value", func(f []operations.FactInput) []operations.FactInput {
			f[0].State = operationassert.FactError
			return f
		}},
		{"wrong-value-type", func(f []operations.FactInput) []operations.FactInput { f[0].Value = "0"; return f }},
		{"bad-reference-character", func(f []operations.FactInput) []operations.FactInput {
			f[0].EvidenceRefs = []string{"fact:derived/bad=value"}
			return f
		}},
		{"unsorted-references", func(f []operations.FactInput) []operations.FactInput {
			f[0].EvidenceRefs = []string{"fact:derived/z", "fact:derived/a"}
			return f
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := operations.BuildOutput(entry, testInvocationDigest, tc.mutate(validAssessFacts()))
			if !errors.Is(err, operations.ErrInvalid) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestOutputIntegerSafety(t *testing.T) {
	facts := validAssessFacts()
	facts[0].Value = int64(9007199254740991)
	if _, err := operations.BuildOutput(testEntry(t), testInvocationDigest, facts); err != nil {
		t.Fatalf("safe boundary rejected: %v", err)
	}
	for _, value := range []int64{9007199254740992, -9007199254740992} {
		facts := validAssessFacts()
		facts[0].Value = value
		if _, err := operations.BuildOutput(testEntry(t), testInvocationDigest, facts); !errors.Is(err, operations.ErrInvalid) {
			t.Fatalf("unsafe output integer %d accepted: %v", value, err)
		}
	}
}

func TestOutputLimitOverflow(t *testing.T) {
	entry := testEntry(t)
	entry.OutputLimit.MaxBytes = 32
	if _, err := operations.BuildOutput(entry, testInvocationDigest, validAssessFacts()); !errors.Is(err, operations.ErrLimit) {
		t.Fatalf("byte overflow error = %v", err)
	}
	entry = testEntry(t)
	entry.OutputLimit.MaxEvidenceRefs = 2
	if _, err := operations.BuildOutput(entry, testInvocationDigest, validAssessFacts()); !errors.Is(err, operations.ErrLimit) {
		t.Fatalf("reference overflow error = %v", err)
	}
}

func TestValidateOutputTamperAndSkew(t *testing.T) {
	entry := testEntry(t)
	built, err := operations.BuildOutput(entry, testInvocationDigest, validAssessFacts())
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(built.Canonical), `"PASS"`, `"FAIL"`, 1)
	if _, err := operations.ValidateOutputDocument(entry, testInvocationDigest, []byte(tampered)); !errors.Is(err, operations.ErrInvalid) {
		t.Fatalf("supplied inconsistent assertion accepted: %v", err)
	}
	wrongDigest := strings.Replace(string(built.Canonical), `"invocation_digest":"`+testInvocationDigest+`"`, `"invocation_digest":"`+strings.Repeat("a", 64)+`"`, 1)
	if _, err := operations.ValidateOutputDocument(entry, testInvocationDigest, []byte(wrongDigest)); !errors.Is(err, operations.ErrInvalid) {
		t.Fatalf("wrong invocation digest accepted: %v", err)
	}
	zeroRevision := strings.Replace(string(built.Canonical), `"registry_revision":1`, `"registry_revision":0`, 1)
	if _, err := operations.ValidateOutputDocument(entry, testInvocationDigest, []byte(zeroRevision)); !errors.Is(err, operations.ErrInvalid) {
		t.Fatalf("zero revision accepted: %v", err)
	}
	highRevision := strings.Replace(string(built.Canonical), `"registry_revision":1`, `"registry_revision":2`, 1)
	if _, err := operations.ValidateOutputDocument(entry, testInvocationDigest, []byte(highRevision)); !errors.Is(err, operations.ErrSkew) {
		t.Fatalf("high revision error = %v", err)
	}
	unknownMember := strings.Replace(string(built.Canonical), `"assertions"`, `"unexpected":true,"assertions"`, 1)
	if _, err := operations.ValidateOutputDocument(entry, testInvocationDigest, []byte(unknownMember)); !errors.Is(err, operations.ErrInvalid) {
		t.Fatalf("unknown output member accepted: %v", err)
	}
}

func TestOutputDigestFormattingInsensitive(t *testing.T) {
	entry := testEntry(t)
	built, err := operations.BuildOutput(entry, testInvocationDigest, validAssessFacts())
	if err != nil {
		t.Fatal(err)
	}
	pretty := strings.Replace(string(built.Canonical), `"version":"operation-output/v1"`, `"version" :  "operation-output/v1"`, 1)
	validated, err := operations.ValidateOutputDocument(entry, testInvocationDigest, []byte(pretty))
	if err != nil {
		t.Fatalf("formatting-only document rejected: %v", err)
	}
	if validated.Digest != built.Digest {
		t.Fatalf("formatting changed digest: %s != %s", validated.Digest, built.Digest)
	}
	if string(validated.Canonical) != string(built.Canonical) {
		t.Fatal("formatting-only document did not canonicalize byte-identically")
	}
}

func TestOperationOutputHandle(t *testing.T) {
	digest := strings.Repeat("a", 64)
	if got := operations.OutputResultHandle(digest); got != fmt.Sprintf("opout-sha256:%s", digest) {
		t.Fatalf("handle = %q", got)
	}
	if len(operations.OutputResultHandle(digest)) != 77 {
		t.Fatalf("handle length = %d", len(operations.OutputResultHandle(digest)))
	}
}
