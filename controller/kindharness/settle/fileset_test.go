package settle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeFileSetTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFileSetDigestPrimitive(t *testing.T) {
	root := t.TempDir()
	writeFileSetTestFile(t, root, "a/one", "a")
	writeFileSetTestFile(t, root, "b.txt", "bb")
	second, err := HashRegularFile(root, "b.txt")
	if err != nil {
		t.Fatal(err)
	}
	first, err := HashRegularFile(root, "a/one")
	if err != nil {
		t.Fatal(err)
	}
	got, err := FileSetDigest([]FileEntry{second, first})
	if err != nil {
		t.Fatal(err)
	}
	const want = "dca85fdb24672eafd8d9b6b0be5b4934515f0491de2edb837ea25b83c6ac2b84"
	if got != want {
		t.Fatalf("digest = %s, want %s", got, want)
	}
	canonical, err := CanonicalFileEntries([]FileEntry{second, first})
	if err != nil {
		t.Fatal(err)
	}
	if len(canonical) != 2 || canonical[0].Path != "a/one" || canonical[1].Path != "b.txt" {
		t.Fatalf("canonical paths = %+v", canonical)
	}
	encoded, err := json.Marshal(canonical[0])
	if err != nil {
		t.Fatal(err)
	}
	const wantEntry = `{"path":"a/one","sha256":"ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb","sizeBytes":1}`
	if string(encoded) != wantEntry {
		t.Fatalf("entry JSON = %s", encoded)
	}
}

func TestFileSetPathRejection(t *testing.T) {
	invalidUTF8 := string([]byte{0xff})
	for path, name := range map[string]string{
		"":                    "empty",
		"/absolute":           "absolute",
		`back\\slash`:         "backslash",
		"control\x1f":         "control",
		"delete\x7f":          "delete",
		"./dot":               "dot input",
		"a/./dot":             "dot segment",
		"..":                  "dotdot",
		"a/../up":             "dotdot segment",
		"a//empty":            "empty segment",
		"trailing/":           "trailing slash",
		invalidUTF8:           "invalid utf8",
		"valid-name_01/x.y.z": "",
	} {
		err := ValidateFileSetPath(path)
		if name == "" && err != nil {
			t.Errorf("%q rejected: %v", path, err)
		}
		if name != "" && err == nil {
			t.Errorf("%s %q accepted", name, path)
		}
	}
	entry := FileEntry{Path: "a", SHA256: "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb", SizeBytes: 1}
	if _, err := FileSetDigest([]FileEntry{entry, entry}); err == nil {
		t.Error("duplicate path accepted")
	}
	badHash := entry
	badHash.SHA256 = "AA978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
	if _, err := FileSetDigest([]FileEntry{badHash}); err == nil {
		t.Error("non-lowercase hash accepted")
	}
	negative := entry
	negative.SizeBytes = -1
	if _, err := FileSetDigest([]FileEntry{negative}); err == nil {
		t.Error("negative size accepted")
	}
}

func TestHashRegularFileRejectsNonRegular(t *testing.T) {
	root := t.TempDir()
	writeFileSetTestFile(t, root, "target", "x")
	if err := os.Symlink(filepath.Join(root, "target"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := HashRegularFile(root, "link"); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := HashRegularFile(root, "missing"); err == nil {
		t.Fatal("missing file accepted")
	}
}
