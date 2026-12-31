package harnesskit

import (
	"errors"
	"os"
	"strings"
	"testing"
)

// testTrustProjectionSeamContract uses synthetic bytes and pins; the pin formats are assumptions
// until the product release format is fixed.
func testTrustProjectionSeamContract(t *testing.T) {
	input := syntheticTrustProjectionInput()
	if err := ValidateTrustProjectionShape(input); err != nil {
		t.Errorf("synthetic complete projection rejected: %v", err)
	} else if err := ValidateTrustProjectionInput(input); !errors.Is(err, ErrTrustProjectionInputAbsent) {
		t.Errorf("synthetic input did not fail closed as absent product input: %v", err)
	}

	cases := map[string]func(*TrustProjectionInput){
		"fourth file": func(input *TrustProjectionInput) {
			input.Files["extra.json"] = []byte("{}")
		},
		"file with directory component": func(input *TrustProjectionInput) {
			input.Files["dir/probe-release.json"] = input.Files["probe-release.json"]
			delete(input.Files, "probe-release.json")
		},
		"fourth env key": func(input *TrustProjectionInput) {
			input.Env["KIMERA_TRUST_BUNDLE_PATH"] = "/etc/kimera/trust/bundle.json"
		},
		"uppercase key sha256": func(input *TrustProjectionInput) {
			input.Env["KIMERA_PROBE_RELEASE_KEY_SHA256"] = strings.Repeat("E", 64)
		},
		"63-char key sha256": func(input *TrustProjectionInput) {
			input.Env["KIMERA_PROBE_RELEASE_KEY_SHA256"] = strings.Repeat("e", 63)
		},
		"uppercase lock sha256": func(input *TrustProjectionInput) {
			input.Env["KIMERA_PROBE_LOCK_SHA256"] = strings.Repeat("9", 63) + "F"
		},
		"empty sequence": func(input *TrustProjectionInput) {
			input.Env["KIMERA_PROBE_RELEASE_SEQUENCE"] = ""
		},
		"zero sequence": func(input *TrustProjectionInput) {
			input.Env["KIMERA_PROBE_RELEASE_SEQUENCE"] = "0"
		},
		"negative sequence": func(input *TrustProjectionInput) {
			input.Env["KIMERA_PROBE_RELEASE_SEQUENCE"] = "-1"
		},
		"leading-zero sequence": func(input *TrustProjectionInput) {
			input.Env["KIMERA_PROBE_RELEASE_SEQUENCE"] = "01"
		},
		"empty file bytes": func(input *TrustProjectionInput) {
			input.Files["probe-release.pub"] = []byte{}
		},
	}
	for _, name := range []string{"probe-release.json", "probe-release.pub", "probe-destinations.json"} {
		cases["missing file "+name] = func(input *TrustProjectionInput) {
			delete(input.Files, name)
		}
	}
	for _, key := range []string{"KIMERA_PROBE_RELEASE_KEY_SHA256", "KIMERA_PROBE_RELEASE_SEQUENCE", "KIMERA_PROBE_LOCK_SHA256"} {
		cases["missing env "+key] = func(input *TrustProjectionInput) {
			delete(input.Env, key)
		}
	}
	for name, mutate := range cases {
		fixture := syntheticTrustProjectionInput()
		mutate(&fixture)
		if err := ValidateTrustProjectionShape(fixture); err == nil {
			t.Errorf("%s passed shape validation", name)
		}
		if err := ValidateTrustProjectionInput(fixture); err == nil || errors.Is(err, ErrTrustProjectionInputAbsent) {
			t.Errorf("%s was not rejected before the product-input absence gate", name)
		}
	}

	empty := TrustProjectionInput{}
	if err := ValidateTrustProjectionShape(empty); err == nil {
		t.Error("empty projection passed shape validation")
	}
	if err := ValidateTrustProjectionInput(empty); err == nil || errors.Is(err, ErrTrustProjectionInputAbsent) {
		t.Errorf("empty projection was not rejected before the product-input absence gate: %v", err)
	}

	source, err := os.ReadFile("trustprojection.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"exec.Command", "kubectl", "kind load", "os.WriteFile", "os.Remove"} {
		if strings.Contains(string(source), forbidden) {
			t.Errorf("trust projection validation source contains mutation path %q", forbidden)
		}
	}
}

func syntheticTrustProjectionInput() TrustProjectionInput {
	return TrustProjectionInput{
		Files: map[string][]byte{
			"probe-release.json":      []byte(`{"synthetic":true}`),
			"probe-release.pub":       []byte("synthetic-public-key"),
			"probe-destinations.json": []byte(`{"synthetic":true}`),
		},
		Env: map[string]string{
			"KIMERA_PROBE_RELEASE_KEY_SHA256": strings.Repeat("e", 64),
			"KIMERA_PROBE_RELEASE_SEQUENCE":   "17",
			"KIMERA_PROBE_LOCK_SHA256":        strings.Repeat("9", 64),
		},
	}
}
