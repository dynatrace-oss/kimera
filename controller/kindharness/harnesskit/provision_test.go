package harnesskit

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// FM-9: a wrong checksum stops provisioning, for a download and for a cached binary.
func TestProvisionKindRejectsChecksumMismatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("tampered")) }))
	defer server.Close()
	root := t.TempDir()
	name := "kind-" + runtime.GOOS + "-" + runtime.GOARCH
	if err := os.MkdirAll(filepath.Join(root, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	good := sha256.Sum256([]byte("genuine"))
	if err := os.WriteFile(filepath.Join(root, KindArchivePins), []byte(hex.EncodeToString(good[:])+"  "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "tmp/kind-harness/bin/v", name)
	for range 2 {
		if _, err := ProvisionKind(t.Context(), root, server.URL, "v"); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("accepted tampered binary: %v", err)
		}
		if err := os.WriteFile(path, []byte("tampered"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}
