package harnesskit

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestStateSaveIsAtomicUnderConcurrentReader(t *testing.T) {
	rt := Runtime{Dir: t.TempDir()}
	state := &State{ClusterName: "kimera-it-0000aaaa", Phases: map[string]string{}}
	if err := rt.SaveState(state); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rt.Dir, ".state-leftover.tmp"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			if _, err := rt.LoadState(); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for range 200 {
		state.NodeImage += "x"
		if err := rt.SaveState(state); err != nil {
			t.Fatal(err)
		}
	}
	close(done)
	wg.Wait()
	info, err := os.Stat(rt.StatePath())
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode %v %v", info, err)
	}
}

func TestStateRejectsUnknownKeys(t *testing.T) {
	rt := Runtime{Dir: t.TempDir()}
	if err := os.WriteFile(rt.StatePath(), []byte(`{"clusterName":"x","token":"y"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.LoadState(); err == nil {
		t.Fatal("unknown key accepted")
	}
}

func TestSnapshotRetainsEveryStateKeyAndRejectsCredentialKeys(t *testing.T) {
	state := filledState()
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var full map[string]any
	if err := json.Unmarshal(encoded, &full); err != nil {
		t.Fatal(err)
	}
	snapshot, err := Snapshot(state)
	if err != nil {
		t.Fatal(err)
	}
	var retained map[string]any
	if err := json.Unmarshal(snapshot, &retained); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(slices.Sorted(maps.Keys(full)), slices.Sorted(maps.Keys(retained))) {
		t.Fatalf("unclassified state keys: state=%v snapshot=%v", slices.Sorted(maps.Keys(full)), slices.Sorted(maps.Keys(retained)))
	}
	state.InstallInventory = json.RawMessage(`{"nested":{"token":"secret"}}`)
	if _, err := Snapshot(state); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("credential-shaped key accepted: %v", err)
	}
}

func TestResolveClusterExactlyOneLive(t *testing.T) {
	root := t.TempDir()
	save := func(name string, cleaned bool) {
		rt := RuntimeFor(root, name)
		if err := os.MkdirAll(rt.Dir, 0o700); err != nil {
			t.Fatal(err)
		}
		state := &State{ClusterName: name, Phases: map[string]string{}}
		if cleaned {
			state.Phases[PhaseCleaned] = "2026-01-01T00:00:00Z"
		}
		if err := rt.SaveState(state); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ResolveCluster(root, "", ""); err == nil {
		t.Fatal("zero candidates accepted")
	}
	save("kimera-it-00000001", false)
	save("kimera-it-00000002", true)
	if got, err := ResolveCluster(root, "", ""); err != nil || got != "kimera-it-00000001" {
		t.Fatalf("got %q %v", got, err)
	}
	save("kimera-it-00000003", false)
	if _, err := ResolveCluster(root, "", ""); err == nil {
		t.Fatal("ambiguous candidates accepted")
	}
	if got, _ := ResolveCluster(root, "kimera-it-00000009", "kimera-it-00000003"); got != "kimera-it-00000009" {
		t.Fatalf("flag must win, got %q", got)
	}
	if got, _ := ResolveCluster(root, "", "kimera-it-00000003"); got != "kimera-it-00000003" {
		t.Fatalf("env must win over discovery, got %q", got)
	}
	if _, err := ResolveCluster(root, "kimera-guard-test", ""); err == nil {
		t.Fatal("non-harness cluster name accepted")
	}
}
