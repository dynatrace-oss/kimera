package settle

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func writeRawFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func rawEvidenceFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, rel := range []string{"evidence.json", "oracle-manifest.json", "admission-activation.jsonl", "admission-live-snapshot.json"} {
		writeRawFile(t, root, rel, rel+"\n")
	}
	for _, rel := range []string{
		"trial.json", "operation-journal.jsonl", "audit-first-seen.jsonl", "queries.jsonl",
		"authorization-preflight.jsonl", "probe-config.json", "probe-stderr.log", "fixture-digests.json", "child-env.json", "ready",
	} {
		writeRawFile(t, root, "trials/m-s00-a1/"+rel, rel+"\n")
	}
	return root
}

func TestPrepareChildRecordFiles(t *testing.T) {
	dir := t.TempDir()
	if err := prepareChildRecordFiles(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"queries.jsonl", "authorization-preflight.jsonl", "child-env.json"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() || info.Size() != 0 {
			t.Fatalf("%s mode=%s size=%d", name, info.Mode(), info.Size())
		}
	}
}

func TestWriteEvidenceManifest(t *testing.T) {
	root := rawEvidenceFixture(t)
	manifest, err := WriteEvidenceManifest(root, "1.30")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.SchemaVersion != RawEvidenceManifestSchemaVersion || manifest.KubernetesMinor != "1.30" {
		t.Fatalf("manifest identity = %q %q", manifest.SchemaVersion, manifest.KubernetesMinor)
	}
	recomputed, err := FileSetDigest(manifest.Files)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.FileSetSHA256 != recomputed {
		t.Fatalf("file-set digest = %s, recomputed %s", manifest.FileSetSHA256, recomputed)
	}
	paths := []string{}
	for _, entry := range manifest.Files {
		paths = append(paths, entry.Path)
	}
	if slices.Contains(paths, EvidenceManifestName) {
		t.Fatal("manifest lists itself")
	}
	for _, want := range []string{"evidence.json", "oracle-manifest.json", "trials/m-s00-a1/trial.json", "trials/m-s00-a1/ready"} {
		if !slices.Contains(paths, want) {
			t.Errorf("manifest missing %s", want)
		}
	}
	if len(paths) != 14 {
		t.Fatalf("manifest path count = %d: %v", len(paths), paths)
	}
	if _, err := ValidateEvidenceManifest(root, "1.30"); err != nil {
		t.Fatalf("written manifest did not validate: %v", err)
	}
}

func TestValidateEvidenceManifestRejectsMalformedTrees(t *testing.T) {
	for name, mutate := range map[string]func(t *testing.T, root string){
		"unlisted file": func(t *testing.T, root string) { writeRawFile(t, root, "extra", "extra\n") },
		"empty directory": func(t *testing.T, root string) {
			if err := os.Mkdir(filepath.Join(root, "empty"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, root string) {
			if err := os.Symlink(filepath.Join(root, "evidence.json"), filepath.Join(root, "link")); err != nil {
				t.Fatal(err)
			}
		},
		"missing trials": func(t *testing.T, root string) {
			if err := os.RemoveAll(filepath.Join(root, "trials")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := rawEvidenceFixture(t)
			if _, err := WriteEvidenceManifest(root, "1.30"); err != nil {
				t.Fatal(err)
			}
			mutate(t, root)
			if _, err := ValidateEvidenceManifest(root, "1.30"); err == nil {
				t.Fatal("malformed evidence tree accepted")
			}
		})
	}
}
