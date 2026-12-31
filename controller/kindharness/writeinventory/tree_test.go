package writeinventory

import (
	"os"
	"path/filepath"
	"testing"
)

// A checkout reached through a symlink must yield the same controller-relative file names.
func TestLoadTreeThroughSymlink(t *testing.T) {
	target, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "controller")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(link)
	tree, err := loadTree(link)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range tree.names() {
		if !filepath.IsLocal(name) {
			t.Fatalf("file name %q escapes the controller directory", name)
		}
	}
}
