//go:build envtest

package apimatrix

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

const (
	crdPollInterval = 250 * time.Millisecond
	crdPollTimeout  = 30 * time.Second
	crdRelPath      = "controller/config/crd/bases"
)

// previousCRDSet writes the CRD files as they stood before the newest commit that changed
// them into a temp directory and returns it with the revision used.
func previousCRDSet(t *testing.T) (string, string) {
	t.Helper()
	root := repoRoot(t)
	git := func(args ...string) string {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %s: %v", strings.Join(args, " "), err)
		}
		return strings.TrimSpace(string(out))
	}
	newest := git("log", "-1", "--format=%H", "--", crdRelPath)
	if newest == "" {
		t.Fatal("no commit touches the CRD directory")
	}
	rev := newest + "^"
	files := strings.Fields(git("ls-tree", "--name-only", rev, crdRelPath+"/"))
	if len(files) == 0 {
		t.Fatalf("no CRD files at %s", rev)
	}
	dir := t.TempDir()
	for _, file := range files {
		content := git("show", rev+":"+file)
		check(t, os.WriteFile(filepath.Join(dir, filepath.Base(file)), []byte(content+"\n"), 0o600))
	}
	return dir, rev
}

func applyCRDs(t *testing.T, env *envtest.Environment, dir string) {
	t.Helper()
	_, err := envtest.InstallCRDs(env.Config, envtest.CRDInstallOptions{
		Paths:              []string{dir},
		ErrorIfPathMissing: true,
		PollInterval:       crdPollInterval,
		MaxTime:            crdPollTimeout,
	})
	check(t, err)
}

func specOfStored(t *testing.T, admin caller, s sample) obj {
	t.Helper()
	r := admin("GET", s.path(), jsonType, nil)
	if r.Code != 200 {
		t.Fatalf("get %s: HTTP %d: %v", s.path(), r.Code, r.Body["message"])
	}
	spec, _ := r.Body["spec"].(map[string]any)
	return spec
}

// waitSpec polls until the stored spec equals want.
func waitSpec(t *testing.T, admin caller, s sample, want obj) {
	t.Helper()
	var last obj
	err := wait.PollUntilContextTimeout(t.Context(), crdPollInterval, crdPollTimeout, true, func(context.Context) (bool, error) {
		last = specOfStored(t, admin, s)
		return reflect.DeepEqual(last, want), nil
	})
	if err != nil {
		t.Fatalf("stored spec never matched:\nwant %s\n got %s", encode(t, want), encode(t, last))
	}
}

// withNewestField appends a recipe that sets spec.observationWindow, a field the previous CRD
// set does not define, so rollback has something to prune.
func withNewestField(t *testing.T, samples []sample) []sample {
	t.Helper()
	for _, s := range samples {
		if s.crd.Spec.Names.Kind != "ValidationRecipe" {
			continue
		}
		extra := sample{name: s.name + "_observation-window", object: cloneObj(s.object), crd: s.crd}
		metadataOf(extra.object)["name"] = s.objectName() + "-window"
		extra.object["spec"].(map[string]any)["observationWindow"] = "1h"
		return append(samples, extra)
	}
	t.Fatal("no ValidationRecipe sample")
	return nil
}

func TestUpgradeRollback(t *testing.T) {
	for _, version := range matrixVersions {
		t.Run("v"+version, func(t *testing.T) {
			env, admin := startAPI(t, version)
			currentDir := filepath.Join(repoRoot(t), crdRelPath)
			current := loadCRDs(t, currentDir)
			samples := withNewestField(t, loadSamples(t, current))
			previousDir, rev := previousCRDSet(t)
			previous := loadCRDs(t, previousDir)
			t.Logf("previous CRD set: %s (%d CRDs); current: %d CRDs", rev, len(previous), len(current))
			ensureNamespaces(t, admin, samples)

			seeded := map[string]obj{}
			for _, s := range samples {
				r := admin("POST", s.collection()+strictQuery, jsonType, s.object)
				if r.Code != 201 {
					t.Fatalf("seed %s: HTTP %d: %v", s.name, r.Code, r.Body["message"])
				}
				seeded[s.name] = specOfStored(t, admin, s)
			}

			applyCRDs(t, env, currentDir)
			for _, s := range samples {
				t.Run("upgrade/"+s.name, func(t *testing.T) {
					waitSpec(t, admin, s, seeded[s.name])
				})
			}

			applyCRDs(t, env, previousDir)
			for _, s := range samples {
				t.Run("rollback/"+s.name, func(t *testing.T) {
					old, ok := previous[s.crd.Spec.Names.Kind]
					if !ok {
						waitSpec(t, admin, s, seeded[s.name])
						return
					}
					stored := obj{"spec": cloneObj(seeded[s.name])}
					want, _ := pruned(t, structuralOf(t, old), stored)
					spec, _ := want["spec"].(map[string]any)
					waitSpec(t, admin, s, spec)
				})
			}

			applyCRDs(t, env, currentDir)
			for _, s := range samples {
				t.Run("reupgrade/"+s.name, func(t *testing.T) {
					waitSpec(t, admin, s, seeded[s.name])
				})
				t.Run("unknown-field/"+s.name, func(t *testing.T) {
					probe := cloneObj(s.object)
					metadataOf(probe)["name"] = s.objectName() + "-probe"
					probe["spec"].(map[string]any)["unknownField"] = "dropped"
					created := admin("POST", s.collection(), jsonType, probe)
					if created.Code != 201 {
						t.Fatalf("create probe: HTTP %d: %v", created.Code, created.Body["message"])
					}
					got := admin("GET", s.collection()+"/"+s.objectName()+"-probe", jsonType, nil)
					spec, _ := got.Body["spec"].(map[string]any)
					if _, kept := spec["unknownField"]; kept {
						t.Fatalf("unknown field survived pruning: %v", spec)
					}
				})
			}
		})
	}
}
