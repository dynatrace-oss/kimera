package writeinventory

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestGenerateSurfaceUpstreamOracle(t *testing.T) {
	modules, err := loadModules(context.Background(), controllerDir)
	if err != nil {
		t.Fatal(err)
	}
	surface, raw, err := GenerateSurface(controllerDir, modules)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || len(surface.Entries) == 0 {
		t.Fatal("empty surface")
	}
	if surface.TypedOracle.InterfaceCount != 151 || surface.TypedOracle.PairCount != 1400 || surface.TypedOracle.MutatingPairCount != 979 {
		t.Fatalf("typed oracle %+v", surface.TypedOracle)
	}
	for _, entry := range surface.Entries {
		if entry.DeclaringFile == "" || entry.DeclaringFile[0] == '/' || entry.DeclaringLine == 0 || entry.Signature == "" {
			t.Fatalf("unbound entry %+v", entry)
		}
	}
}

func TestSurfaceDigestBindsModuleContentDigest(t *testing.T) {
	base := SurfaceManifest{SchemaVersion: surfaceSchemaVersion, ModuleResolution: ModuleResolution{ClientGoModuleContentDigest: strings.Repeat("a", 64)}}
	mutated := base
	mutated.ModuleResolution.ClientGoModuleContentDigest = strings.Repeat("b", 64)
	baseDigest, err := DigestSurface(base)
	if err != nil {
		t.Fatal(err)
	}
	mutatedDigest, err := DigestSurface(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if baseDigest == mutatedDigest {
		t.Fatal("surface digest ignores replacement content digest")
	}
}

func TestCensusVocabularyReadsGeneratedSurface(t *testing.T) {
	surface := SurfaceManifest{Entries: []SurfaceEntry{
		{Method: "Create", Mutating: true},
		{Method: "FutureMutate", Mutating: true},
		{Method: "Get", Mutating: false},
	}}
	vocabulary := censusVocabulary(surface)
	if !slices.Contains(vocabulary, "FutureMutate") || slices.Contains(vocabulary, "Get") {
		t.Fatalf("vocabulary = %v", vocabulary)
	}
}
