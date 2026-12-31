package harnesskit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shim writes an executable that logs argv and answers from case arms.
func shim(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	script := "#!/usr/bin/env bash\necho \"" + name + " $*\" >>\"" + filepath.Join(dir, "calls") + "\"\n" + body
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDeleteClusterFallsBackByLabelAndNeverMasksResidue(t *testing.T) {
	for _, stuck := range []bool{false, true} {
		dir := t.TempDir()
		removed := filepath.Join(dir, "removed")
		rm := "touch " + removed
		if stuck {
			rm = "exit 1"
		}
		kind := shim(t, dir, "kind", `case "$1 $2" in "delete cluster") exit 1;; "get clusters") [ -e `+removed+` ] || echo kimera-it-deadbeef;; esac`)
		docker := shim(t, dir, "docker", `case "$1" in
ps) [ -e `+removed+` ] || echo abc123;;
rm) `+rm+`;;
network) case "$2" in ls) [ -e `+removed+` ] || echo kimera-it-deadbeef;; rm) [ -e `+removed+` ] || exit 1;; esac;;
esac`)
		tools := Tools{Kind: kind, Docker: docker, Env: os.Environ()}
		report := tools.DeleteCluster(context.Background(), "kimera-it-deadbeef", filepath.Join(dir, "kubeconfig"))
		if len(report.Errors) == 0 {
			t.Fatal("kind delete failure was not recorded")
		}
		if stuck && len(report.Residue) == 0 {
			t.Fatal("residue masked")
		}
		if !stuck && len(report.Residue) != 0 {
			t.Fatalf("fallback removal left %v", report.Residue)
		}
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		if !strings.Contains(string(calls), "docker rm -f -v abc123") {
			t.Fatalf("no fallback removal: %s", calls)
		}
	}
}

func TestSweepSelectsOnlyExpiredHarnessClusters(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	ages := map[string]time.Time{
		"kimera-it-00000001": now.Add(-4 * time.Hour),
		"kimera-it-00000002": now.Add(-time.Hour),
		"kimera-guard-test":  now.Add(-100 * time.Hour),
		"kind":               now.Add(-100 * time.Hour),
	}
	got := SweepCandidates(ages, now, 3*time.Hour, false)
	if strings.Join(got, ",") != "kimera-it-00000001" {
		t.Fatalf("got %v", got)
	}
	if got := SweepCandidates(ages, now, 3*time.Hour, true); strings.Join(got, ",") != "kimera-it-00000001,kimera-it-00000002" {
		t.Fatalf("all got %v", got)
	}
}

func TestReaperActsOnlyOnDeadSupervisorAndUncleanedState(t *testing.T) {
	rt := Runtime{Dir: t.TempDir()}
	state := &State{ClusterName: "kimera-it-0000aaaa", Phases: map[string]string{}}
	if err := rt.SaveState(state); err != nil {
		t.Fatal(err)
	}
	cleaned := 0
	clean := func(context.Context) error { cleaned++; return nil }
	alive := func(int) bool { return true }
	dead := func(int) bool { return false }
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _ = Reap(ctx, rt, 42, time.Millisecond, alive, clean); cleaned != 0 {
		t.Fatal("reaped under a live supervisor")
	}
	if err := Reap(context.Background(), rt, 42, time.Millisecond, dead, clean); err != nil || cleaned != 1 {
		t.Fatalf("dead supervisor not reaped: %d %v", cleaned, err)
	}
	if _, err := os.Stat(filepath.Join(rt.Artifacts(), "reaper-evidence.json")); err != nil {
		t.Fatal(err)
	}
	state.Phases[PhaseCleaned] = "2026-01-01T00:00:00Z"
	if err := rt.SaveState(state); err != nil {
		t.Fatal(err)
	}
	if err := Reap(context.Background(), rt, 42, time.Millisecond, dead, clean); err != nil || cleaned != 1 {
		t.Fatal("reaped a cleaned runtime")
	}
}
