package settle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func verifyHash(seed byte) string { return strings.Repeat(string(rune('a'+seed%6)), 64) }

func verificationEvidence(minor string, worst time.Duration) Evidence {
	e := bundle(minor, worst)
	e.Digests.AdmissionInventory = verifyHash(1)
	e.Digests.ControllerWriteInventory = verifyHash(2)
	e.Digests.AdmissionLiveInventory = verifyHash(3)
	e.Digests.ClientGoContent = verifyHash(4)
	e.Digests.ClientGoWriteSurface = verifyHash(5)
	e.Digests.ControllerRuntimeContent = verifyHash(6)
	e.Digests.APIServerContent = verifyHash(7)
	e.Digests.SettleMeasurementOracle = verifyHash(8)
	for index := range e.Trials {
		e.Trials[index].AdmissionLiveDigest = e.Digests.AdmissionLiveInventory
	}
	e.InactiveReads = []string{"inactive"}
	slots, err := Schedule(e.Shapes)
	if err != nil {
		panic(err)
	}
	e.Schedule = slots
	e.Workers = []Worker{}
	for index := range e.Trials {
		e.Trials[index].Env = ChildEnvRecord{ChildEnvKeys: []string{}, KubeFeatureEnvKeys: []string{}}
	}
	e.Platform = Platform{OS: "linux", Arch: "amd64", DockerVersion: "29", Rootless: false, RuntimeClass: "linux", NodeImage: requiredNodeImages[minor], KindVersion: requiredKindVersion}
	return e
}

func writeVerificationBundle(t *testing.T, root string, bundle Bundle) (string, string) {
	t.Helper()
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	reference := BundleDir + "/" + BundleName(raw)
	path := filepath.Join(root, filepath.FromSlash(reference))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return reference, digestBytes(raw)
}

func verificationFixture(minorInput time.Duration) (Evidence, Bundle) {
	first, second := verificationEvidence("1.30", minorInput), verificationEvidence("1.35", time.Second)
	newSummary := func(e Evidence, minor string) MinorSummary {
		return Summarize(e, verifyHash(10), verifyHash(11), verifyHash(12))
	}
	tracked := NewBundle(200*time.Second, 0, PreviousEvidence{Transition: TransitionRebaselineZero},
		map[string]MinorSummary{"1.30": newSummary(first, "1.30"), "1.35": newSummary(second, "1.35")})
	return first, tracked
}

func TestVerifyPinSchemaV2(t *testing.T) {
	root := t.TempDir()
	tree, tracked := verificationFixture(100 * time.Second)
	reference, _ := writeVerificationBundle(t, root, tracked)
	entry := PinEntry{Settle: "200s", Evidence: reference, Digests: tree.Digests.Tree().Pins()}
	if _, err := VerifyPin(root, entry, tree); err != nil {
		t.Fatal(err)
	}
}

func verificationChain(t *testing.T, root string) (Evidence, Bundle, Bundle, string, string) {
	t.Helper()
	tree, ancestor := verificationFixture(100 * time.Second)
	ancestorReference, ancestorSHA := writeVerificationBundle(t, root, ancestor)
	_, current := verificationFixture(100 * time.Second)
	current.Previous = ancestor.Selected
	current.PreviousEvidence = PreviousEvidence{Transition: TransitionCarriedVerified, EvidenceReference: ancestorReference, EvidenceSHA256: ancestorSHA}
	return tree, ancestor, current, ancestorReference, ancestorSHA
}

func TestVerifyPinCarriedVerifiedProvenance(t *testing.T) {
	root := t.TempDir()
	tree, _, current, _, _ := verificationChain(t, root)
	reference, _ := writeVerificationBundle(t, root, current)
	entry := PinEntry{Settle: current.Selected, Evidence: reference, Digests: tree.Digests.Tree().Pins()}
	if _, err := VerifyPin(root, entry, tree); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyPinRejectsMalformedProvenance(t *testing.T) {
	cases := map[string]func(root string, current *Bundle, ancestorReference, ancestorSHA string){
		"zero carries reference": func(_ string, current *Bundle, reference, sha string) {
			current.Previous = "0s"
			current.PreviousEvidence = PreviousEvidence{Transition: TransitionRebaselineZero, EvidenceReference: reference, EvidenceSHA256: sha}
		},
		"carried digest mismatch": func(_ string, current *Bundle, _, sha string) {
			replacement := "a"
			if sha[0] == 'a' {
				replacement = "b"
			}
			current.PreviousEvidence.EvidenceSHA256 = replacement + sha[1:]
		},
		"carried linkage mismatch": func(_ string, current *Bundle, _, _ string) {
			current.Previous = "90s"
		},
		"unknown transition": func(_ string, current *Bundle, _, _ string) {
			current.PreviousEvidence.Transition = "carried"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			tree, _, current, reference, sha := verificationChain(t, root)
			mutate(root, &current, reference, sha)
			currentReference, _ := writeVerificationBundle(t, root, current)
			entry := PinEntry{Settle: current.Selected, Evidence: currentReference, Digests: tree.Digests.Tree().Pins()}
			if _, err := VerifyPin(root, entry, tree); err == nil {
				t.Fatal("malformed provenance accepted")
			}
		})
	}
}

func TestVerifyPinRecursivelyRejectsInvalidAncestor(t *testing.T) {
	root := t.TempDir()
	tree, ancestor := verificationFixture(100 * time.Second)
	mutated := ancestor.Minors["1.30"]
	mutated.Platform.OS = "darwin"
	ancestor.Minors["1.30"] = mutated
	ancestorReference, ancestorSHA := writeVerificationBundle(t, root, ancestor)
	_, current := verificationFixture(100 * time.Second)
	current.Previous = ancestor.Selected
	current.PreviousEvidence = PreviousEvidence{Transition: TransitionCarriedVerified, EvidenceReference: ancestorReference, EvidenceSHA256: ancestorSHA}
	currentReference, _ := writeVerificationBundle(t, root, current)
	entry := PinEntry{Settle: current.Selected, Evidence: currentReference, Digests: tree.Digests.Tree().Pins()}
	if _, err := VerifyPin(root, entry, tree); err == nil {
		t.Fatal("invalid ancestor accepted")
	}
}

func TestVerifyPinRejectsCyclicProvenance(t *testing.T) {
	tree, rootBundle := verificationFixture(100 * time.Second)
	ancestor := rootBundle
	rootReference := BundleDir + "/settle-evidence-aaaaaaaaaaaa.json"
	ancestorReference := BundleDir + "/settle-evidence-bbbbbbbbbbbb.json"
	rootSHA256, ancestorSHA256 := verifyHash(1), verifyHash(2)
	rootBundle.Previous = ancestor.Selected
	rootBundle.PreviousEvidence = PreviousEvidence{Transition: TransitionCarriedVerified, EvidenceReference: ancestorReference, EvidenceSHA256: ancestorSHA256}
	ancestor.Previous = rootBundle.Selected
	ancestor.PreviousEvidence = PreviousEvidence{Transition: TransitionCarriedVerified, EvidenceReference: rootReference, EvidenceSHA256: rootSHA256}
	load := func(_, reference string) (Bundle, string, error) {
		switch reference {
		case ancestorReference:
			return ancestor, ancestorSHA256, nil
		case rootReference:
			return rootBundle, rootSHA256, nil
		default:
			t.Fatalf("unexpected reference %s", reference)
			return Bundle{}, "", nil
		}
	}
	_, err := verifyBundleWithLoader(t.TempDir(), rootBundle, tree, map[string]bool{rootSHA256: true}, load)
	if err == nil || !strings.Contains(err.Error(), "cyclic") {
		t.Fatalf("cycle error = %v", err)
	}
}
