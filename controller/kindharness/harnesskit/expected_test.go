package harnesskit

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The checked-in manifest makes any matrix or admission generator drift visible at review.
func TestExpectedInventoryMatchesCheckedInManifest(t *testing.T) {
	got, err := ExpectedInventory("../../config")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../config/install-inventory.txt")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Fields(string(raw)); !slices.Equal(got, want) {
		t.Fatalf("install surface drifted:\n%s", strings.Join(got, "\n"))
	}
}
