package settle

import (
	"testing"
	"time"
)

func TestVerifyTrackedPin(t *testing.T) {
	build := func(t *testing.T) (string, PinEntry, Evidence, Bundle) {
		root := t.TempDir()
		tree, tracked := verificationFixture(100 * time.Second)
		reference, _ := writeVerificationBundle(t, root, tracked)
		return root, PinEntry{Settle: "200s", Evidence: reference, Digests: tree.Digests.Tree().Pins()}, tree, tracked
	}
	write := func(t *testing.T, root string, entry PinEntry, tracked Bundle) PinEntry {
		reference, _ := writeVerificationBundle(t, root, tracked)
		entry.Evidence = reference
		return entry
	}
	root, entry, tree, _ := build(t)
	if _, err := VerifyPin(root, entry, tree); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*PinEntry, *Bundle){
		"lowered pin":   func(e *PinEntry, _ *Bundle) { e.Settle = "90s" },
		"raised pin":    func(e *PinEntry, _ *Bundle) { e.Settle = "900s" },
		"pin digest":    func(e *PinEntry, _ *Bundle) { e.Digests["controllerWriteInventoryDigest"] = "x" },
		"missing minor": func(_ *PinEntry, b *Bundle) { delete(b.Minors, "1.30") },
		"edited trial":  func(_ *PinEntry, b *Bundle) { b.Minors["1.30"].Trials[0].PinInput = time.Hour },
		"edited modules": func(_ *PinEntry, b *Bundle) {
			m := b.Minors["1.30"]
			m.Modules.ClientGo = map[string]any{"module": "other"}
			b.Minors["1.30"] = m
		},
		"dropped trial": func(_ *PinEntry, b *Bundle) {
			m := b.Minors["1.30"]
			m.Trials = m.Trials[1:]
			b.Minors["1.30"] = m
		},
		"recorded linux mismatch": func(_ *PinEntry, b *Bundle) {
			m := b.Minors["1.35"]
			m.Platform.OS = "darwin"
			b.Minors["1.35"] = m
		},
		"recorded node image mismatch": func(_ *PinEntry, b *Bundle) {
			m := b.Minors["1.35"]
			m.Platform.NodeImage = "x"
			b.Minors["1.35"] = m
		},
		"malformed raw hash": func(_ *PinEntry, b *Bundle) {
			m := b.Minors["1.30"]
			m.RawSHA256 = "x"
			b.Minors["1.30"] = m
		},
	}
	for name, mutate := range mutations {
		root, entry, tree, tracked := build(t)
		mutate(&entry, &tracked)
		entry = write(t, root, entry, tracked)
		if _, err := VerifyPin(root, entry, tree); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
