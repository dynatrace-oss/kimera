package auditcompare

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const policyYAML = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: p
spec:
  failurePolicy: Fail
`

const bindingYAML = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: b
spec:
  policyName: p
  validationActions: [Deny]
`

func writeDir(t *testing.T, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i, content := range files {
		if err := os.WriteFile(filepath.Join(dir, string(rune('a'+i))+".yaml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestAdmissionInventory(t *testing.T) {
	inventory, err := ParseAdmissionInventory(writeDir(t, bindingYAML, policyYAML))
	if err != nil || len(inventory.Entries) != 1 {
		t.Fatalf("parse: %+v %v", inventory, err)
	}
	policy := digest([]byte(`{"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingAdmissionPolicy","metadata":{"name":"p"},"spec":{"failurePolicy":"Fail"}}`))
	binding := digest([]byte(`{"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingAdmissionPolicyBinding","metadata":{"name":"b"},"spec":{"policyName":"p","validationActions":["Deny"]}}`))
	entry := inventory.Entries[0]
	if entry.PolicyDigest != policy || entry.BindingDigest != binding || !slices.Equal(entry.ValidationActions, []string{"Deny"}) {
		t.Errorf("entry = %+v", entry)
	}
	want := digest([]byte(`[{"bindingDigest":"` + binding + `","bindingName":"b","policyDigest":"` + policy + `","policyName":"p","validationActions":["Deny"]}]`))
	if inventory.Digest != want {
		t.Errorf("digest = %s, want %s", inventory.Digest, want)
	}
	if entry.CausePrefix() != "ValidatingAdmissionPolicy 'p' with binding 'b' denied request: " {
		t.Errorf("prefix = %q", entry.CausePrefix())
	}
	real := loadInventory(t)
	encoded := []string{}
	for _, e := range real.Entries {
		data, err := json.Marshal(map[string]any{"policyName": e.PolicyName, "bindingName": e.BindingName, "validationActions": e.ValidationActions, "policyDigest": e.PolicyDigest, "bindingDigest": e.BindingDigest})
		if err != nil {
			t.Fatal(err)
		}
		encoded = append(encoded, string(data))
	}
	if !slices.IsSorted(encoded) || real.Digest != digest([]byte("["+strings.Join(encoded, ",")+"]")) {
		t.Errorf("real inventory not sorted or digest mismatch: %v", encoded)
	}
	big, err := CanonicalYAML([]byte("a: 9007199254740993\n"))
	if err != nil || big["a"] != json.Number("9007199254740993") {
		t.Errorf("number = %#v %v", big, err)
	}

	named := func(document, from, to string) string { return strings.Replace(document, from, to, 1) }
	invalid := map[string][]string{
		"empty dir":         {},
		"multi document":    {policyYAML + "---\n" + policyYAML, bindingYAML},
		"alias":             {policyYAML + "x: &a 1\ny: *a\n", bindingYAML},
		"merge key":         {policyYAML + "x:\n  <<: {a: 1}\n", bindingYAML},
		"duplicate key":     {policyYAML + "  failurePolicy: Ignore\n", bindingYAML},
		"foreign kind":      {policyYAML, bindingYAML, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\n"},
		"unbound policy":    {policyYAML},
		"dangling binding":  {bindingYAML},
		"non-Deny binding":  {policyYAML, named(bindingYAML, "[Deny]", "[Audit]")},
		"extra audit":       {policyYAML, bindingYAML, named(named(bindingYAML, "name: b", "name: c"), "[Deny]", "[Audit]")},
		"two Deny bindings": {policyYAML, bindingYAML, named(bindingYAML, "name: b", "name: c")},
		"duplicate policy":  {policyYAML, policyYAML, bindingYAML},
		"no name":           {named(policyYAML, "name: p", "other: p"), bindingYAML},
	}
	for label, files := range invalid {
		if _, err := ParseAdmissionInventory(writeDir(t, files...)); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
}
