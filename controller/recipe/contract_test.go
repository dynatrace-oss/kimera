package recipe

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

type vector struct {
	Name    string
	Recipe  json.RawMessage
	Plan    json.RawMessage
	Digests Digests
}

type edit struct {
	Name     string
	Document string
	Path     []string
	Value    any
}

func fixtures(t *testing.T) ([]vector, []edit) {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var suite struct {
		Vectors []vector
		Invalid []edit
	}
	if err := json.Unmarshal(raw, &suite); err != nil {
		t.Fatal(err)
	}
	if len(suite.Vectors) != 3 || len(suite.Invalid) == 0 {
		t.Fatal("expected three reference pairs and schema rejections")
	}
	return suite.Vectors, suite.Invalid
}

func TestKnownAnswerPairs(t *testing.T) {
	cases, _ := fixtures(t)
	for _, v := range cases {
		t.Run(v.Name, func(t *testing.T) {
			got, err := Validate(v.Recipe, v.Plan)
			if err != nil || got != v.Digests {
				t.Fatalf("got %+v, %v; want %+v", got, err, v.Digests)
			}
			if err := Verify(v.Recipe, v.Plan, v.Digests); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func object(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func encode(t *testing.T, x any) []byte {
	t.Helper()
	b, err := json.Marshal(x)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func reject(t *testing.T, r, p []byte, expected Digests) {
	t.Helper()
	if got, err := Validate(r, p); err == nil || got != (Digests{}) {
		t.Fatalf("got %+v, %v; want no digests and an error", got, err)
	}
	if err := Verify(r, p, expected); err == nil {
		t.Fatal("matched an invalid document")
	}
}

func TestClosedDocuments(t *testing.T) {
	cases, edits := fixtures(t)
	v := cases[0]
	for _, e := range edits {
		t.Run(e.Name, func(t *testing.T) {
			r, p := object(t, v.Recipe), object(t, v.Plan)
			obj := r
			switch e.Document {
			case "plan":
				obj = p
			case "recipe":
			default:
				t.Fatalf("unknown fixture document %q", e.Document)
			}
			for _, k := range e.Path[:len(e.Path)-1] {
				obj = obj[k].(map[string]any)
			}
			obj[e.Path[len(e.Path)-1]] = e.Value
			reject(t, encode(t, r), encode(t, p), v.Digests)
		})
	}
	r, p := object(t, v.Recipe), object(t, v.Plan)
	var missing func(string, map[string]any)
	missing = func(prefix string, obj map[string]any) {
		for k, value := range obj {
			t.Run(prefix+"/"+k, func(t *testing.T) {
				delete(obj, k)
				defer func() { obj[k] = value }()
				reject(t, encode(t, r), encode(t, p), v.Digests)
			})
			if nested, ok := value.(map[string]any); ok {
				missing(prefix+"/"+k, nested)
			}
		}
	}
	missing("missing-recipe-field", r)
	missing("missing-plan-field", p)
}

func TestAmbiguousInput(t *testing.T) {
	cases, _ := fixtures(t)
	v := cases[0]
	for _, tc := range []struct{ name, from, to string }{
		{"duplicate", `"operation":`, `"operation":"assess_namespace","operation":`},
		{"escaped-duplicate", `"mutations":`, `"\u006dutations":0,"mutations":`},
		{"case-alias", `"operations"`, `"Operations"`},
		{"null-zero", `"mutations": 0`, `"mutations": null`},
		{"string-zero", `"mutations": 0`, `"mutations": "0"`},
		{"fraction", `"operations": 1`, `"operations": 1.0`},
		{"exponent", `"operations": 1`, `"operations": 1e0`},
		{"negative-zero", `"mutations": 0`, `"mutations": -0`},
		{"malformed-UTF8", `"audit-west"`, "\"audit-\xff\""},
		{"unpaired-surrogate", `"audit-west"`, `"audit-\ud800"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if bytes.Count(v.Plan, []byte(tc.from)) != 1 {
				t.Fatal("ambiguous test substitution")
			}
			p := bytes.Replace(v.Plan, []byte(tc.from), []byte(tc.to), 1)
			reject(t, v.Recipe, p, v.Digests)
		})
	}
	for _, suffix := range []string{" {}", " null", "\x00", "!"} {
		reject(t, v.Recipe, append(slices.Clone(v.Plan), suffix...), v.Digests)
	}
	for _, invalid := range []string{"", "[", "null", "[]", "\ufeff{}"} {
		reject(t, []byte(invalid), v.Plan, v.Digests)
		reject(t, v.Recipe, []byte(invalid), v.Digests)
	}
}

func TestTargetOutsideSelector(t *testing.T) {
	cases, _ := fixtures(t)
	v := cases[0]
	p := bytes.ReplaceAll(v.Plan, []byte("audit-west"), []byte("not-listed"))
	reject(t, v.Recipe, p, v.Digests)
}

func TestFormattingEquivalence(t *testing.T) {
	cases, _ := fixtures(t)
	v := cases[2]
	r := object(t, v.Recipe)
	slices.Reverse(r["preconditions"].([]any))
	slices.Reverse(r["target_selector"].(map[string]any)["namespaces"].([]any))
	rb := bytes.ReplaceAll(encode(t, r), []byte("read_only"), []byte(`read\u005fonly`))
	pb := append(encode(t, object(t, v.Plan)), '\n')
	if err := Verify(rb, pb, v.Digests); err != nil {
		t.Fatal(err)
	}
}

func TestBoundPairDrift(t *testing.T) {
	cases, _ := fixtures(t)
	original, moved, enhanced := cases[0], cases[1], cases[2]
	if original.Digests.Recipe != moved.Digests.Recipe || original.Digests.Plan == moved.Digests.Plan ||
		original.Digests.Recipe == enhanced.Digests.Recipe || original.Digests.Plan != enhanced.Digests.Plan {
		t.Fatal("reference pairs must independently vary recipe and plan")
	}
	for _, tc := range []struct {
		recipe, plan []byte
		expected     Digests
	}{
		{original.Recipe, moved.Plan, original.Digests},
		{enhanced.Recipe, original.Plan, original.Digests},
		{enhanced.Recipe, moved.Plan, original.Digests},
		{original.Recipe, original.Plan, Digests{}},
		{original.Recipe, original.Plan, Digests{Recipe: original.Digests.Plan, Plan: original.Digests.Recipe}},
		{original.Recipe, original.Plan, Digests{Recipe: strings.ToUpper(original.Digests.Recipe), Plan: original.Digests.Plan}},
	} {
		if _, err := Validate(tc.recipe, tc.plan); err != nil {
			t.Fatal(err)
		}
		if err := Verify(tc.recipe, tc.plan, tc.expected); err == nil {
			t.Fatal("matched a different digest pair")
		}
	}
}

func TestProviderFreeAssessment(t *testing.T) {
	raw, err := os.ReadFile("testdata/provider-free.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	r := object(t, v.Recipe)
	if caps, ok := r["required_capabilities"].([]any); !ok || len(caps) != 0 {
		t.Fatal("provider-free example must declare an empty capability list")
	}
	t.Run("known answer", func(t *testing.T) {
		got, err := Validate(v.Recipe, v.Plan)
		if err != nil || got != v.Digests {
			t.Fatalf("got %+v, %v; want %+v", got, err, v.Digests)
		}
		if err := Verify(v.Recipe, v.Plan, v.Digests); err != nil {
			t.Fatal(err)
		}
		cases, _ := fixtures(t)
		if err := Verify(v.Recipe, v.Plan, cases[0].Digests); err == nil {
			t.Fatal("removing a capability matched the provider-backed recipe digest")
		}
	})
	for _, tc := range []struct {
		name string
		list any
	}{{"missing", nil}, {"null", nil}, {"duplicate", []string{"logs", "logs"}}, {"unknown", []string{"unknown"}}} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "missing" {
				delete(r, "required_capabilities")
			} else {
				r["required_capabilities"] = tc.list
			}
			reject(t, encode(t, r), v.Plan, v.Digests)
		})
	}
}

func withWindow(t *testing.T, recipe json.RawMessage, window any) []byte {
	t.Helper()
	r := object(t, recipe)
	r["observation_window"] = window
	return encode(t, r)
}

func TestObservationWindowMember(t *testing.T) {
	cases, _ := fixtures(t)
	v := cases[0]
	baseline, err := Validate(v.Recipe, v.Plan)
	if err != nil {
		t.Fatal(err)
	}
	withWindowDigest, err := Validate(withWindow(t, v.Recipe, "30m"), v.Plan)
	if err != nil {
		t.Fatalf("valid observation_window rejected: %v", err)
	}
	if withWindowDigest.Recipe == baseline.Recipe {
		t.Fatal("observation_window did not participate in the recipe digest")
	}
	for _, accepted := range []string{"1s", "30m", "24h", "1h30m", "0.5h"} {
		if _, err := Validate(withWindow(t, v.Recipe, accepted), v.Plan); err != nil {
			t.Fatalf("observation_window %q rejected: %v", accepted, err)
		}
	}
	for name, window := range map[string]any{
		"zero":       "0s",
		"negative":   "-5m",
		"malformed":  "not-a-duration",
		"over-24h":   "24h1s",
		"numeric":    30,
		"null":       nil,
		"empty":      "",
		"whitespace": " 30m",
	} {
		t.Run("reject-"+name, func(t *testing.T) {
			reject(t, withWindow(t, v.Recipe, window), v.Plan, v.Digests)
		})
	}
}

func TestObservationWindowEquivalentSpellings(t *testing.T) {
	cases, _ := fixtures(t)
	v := cases[0]
	reference, err := Validate(withWindow(t, v.Recipe, "90m"), v.Plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, spelling := range []string{"1h30m", "5400s", "1.5h"} {
		got, err := Validate(withWindow(t, v.Recipe, spelling), v.Plan)
		if err != nil {
			t.Fatalf("spelling %q rejected: %v", spelling, err)
		}
		if got != reference {
			t.Fatalf("spelling %q digest %v diverges from 90m digest %v", spelling, got, reference)
		}
	}
}
