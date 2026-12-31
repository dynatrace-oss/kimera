package writeinventory

import "testing"

// The digest excludes human source evidence, so a line shift cannot invalidate a measured pin.
func TestDigestExcludesSourceEvidence(t *testing.T) {
	manifest := Manifest{Entries: []Entry{{Verb: "create", Resource: "leases", Sources: []string{"a.go:1"}}}}
	moved := Manifest{Entries: []Entry{{Verb: "create", Resource: "leases", Sources: []string{"a.go:2"}}}}
	changed := Manifest{Entries: []Entry{{Verb: "delete", Resource: "leases", Sources: []string{"a.go:1"}}}}
	first, errFirst := Digest(manifest)
	second, errSecond := Digest(moved)
	third, errThird := Digest(changed)
	if errFirst != nil || errSecond != nil || errThird != nil || first != second || first == third {
		t.Fatalf("digests %s %s %s", first, second, third)
	}
	if manifest.Entries[0].Sources[0] != "a.go:1" {
		t.Fatal("digest mutated its input")
	}
}
