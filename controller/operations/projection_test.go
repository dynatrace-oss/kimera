package operations

import (
	"os"
	"testing"
)

// TestMetadataProjectionGolden pins the exact canonical projection bytes. The Python
// mirror parity audit reads the same golden artifact, so Go and Python prove equality
// with one another through it. Any intentional registry change regenerates the golden in
// the same reviewed change, never to make incorrect code pass.
func TestMetadataProjectionGolden(t *testing.T) {
	document, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MetadataProjection(document)
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile("testdata/metadata-projection.json")
	if err != nil {
		t.Fatalf("read projection golden: %v", err)
	}
	if string(raw) != string(golden) {
		t.Errorf("metadata projection diverges from the checked-in golden:\n%s\nwant:\n%s", raw, golden)
	}
}

// TestMetadataProjectionDeterministic proves byte equality across repeated renders and
// independence from entry ordering in the source document.
func TestMetadataProjectionDeterministic(t *testing.T) {
	document, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	first, err := MetadataProjection(document)
	if err != nil {
		t.Fatal(err)
	}
	second, err := MetadataProjection(document)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Error("repeated projection renders diverge")
	}
	// Reverse the entry order: the canonical projection sorts by operation type, so the
	// bytes must not move.
	reversed := &Document{
		Version:             document.Version,
		Revision:            document.Revision,
		RiskOrder:           document.RiskOrder,
		AssertionResults:    document.AssertionResults,
		MutationFamilies:    document.MutationFamilies,
		EffectActions:       document.EffectActions,
		DeniedEffectActions: document.DeniedEffectActions,
	}
	for i := len(document.Entries) - 1; i >= 0; i-- {
		reversed.Entries = append(reversed.Entries, document.Entries[i])
	}
	third, err := MetadataProjection(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(third) {
		t.Error("projection depends on source entry order")
	}
}
