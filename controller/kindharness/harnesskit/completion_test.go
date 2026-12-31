package harnesskit

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// validManifest restates the required rows as literals, independent of completion.go.
const validManifest = `schemaVersion: kimera-kindharness/completion-rows/v1
activeRows:
  - token-usability-boundary
  - networkpolicy-dataplane-deny
  - networkpolicy-dataplane-allow
  - runner-isolation-policy-installed
  - cross-node-placement
  - registered-operation-lifecycle
  - unmanaged-namespace-rejection
  - rbac-denial-surfacing
  - same-namespace-owner-cascade
  - cross-namespace-owner-collection
  - finalizer-ordered-deletion
  - guard-lease-release
  - independent-cleanup-verification
  - default-kubeconfig-isolation
  - digest-pinned-image-resolvable
  - zero-registry-egress
  - exact-install-surface
  - audit-comparison-on-captured-log
  - ephemeral-apiserver-port
`

// mutateManifest replaces the first occurrence of old in validManifest.
func mutateManifest(t *testing.T, old, repl string) string {
	t.Helper()
	if !strings.Contains(validManifest, old) {
		t.Fatalf("fixture lacks %q", old)
	}
	return strings.Replace(validManifest, old, repl, 1)
}

// scanFixture writes the files into a fresh directory and runs ScanRowMarkers on it.
func scanFixture(t *testing.T, files map[string]string) (map[string][]string, error) {
	t.Helper()
	dir := t.TempDir()
	for rel, text := range files {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return ScanRowMarkers(dir)
}

// TestCompletionManifestControl checks the completion manifest and its row registrations.
func TestCompletionManifestControl(t *testing.T) {
	t.Run("manifest-strict", func(t *testing.T) {
		tests := []struct {
			name    string
			raw     string
			wantErr bool
		}{
			{name: "valid", raw: validManifest},
			{name: "unknown top-level key", raw: validManifest + "extra: 1\n", wantErr: true},
			{
				name:    "missing top-level key",
				raw:     mutateManifest(t, "activeRows:", "other:"),
				wantErr: true,
			},
			{
				name:    "wrong schemaVersion",
				raw:     mutateManifest(t, "completion-rows/v1", "completion-rows/v2"),
				wantErr: true,
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				_, err := ParseCompletionManifest([]byte(tt.raw))
				if tt.wantErr && err == nil {
					t.Fatal("manifest accepted")
				}
				if !tt.wantErr && err != nil {
					t.Fatalf("manifest rejected: %v", err)
				}
			})
		}
	})

	t.Run("row-algebra", func(t *testing.T) {
		tests := []struct {
			name string
			raw  string
		}{
			{name: "active order swapped", raw: mutateManifest(t, "  - token-usability-boundary\n  - networkpolicy-dataplane-deny\n", "  - networkpolicy-dataplane-deny\n  - token-usability-boundary\n")},
			{name: "extra active row", raw: mutateManifest(t, "  - ephemeral-apiserver-port\n", "  - ephemeral-apiserver-port\n  - unlisted-row\n")},
			{name: "missing active row", raw: mutateManifest(t, "  - ephemeral-apiserver-port\n", "")},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				if _, err := ParseCompletionManifest([]byte(tt.raw)); err == nil {
					t.Fatal("row algebra violation accepted")
				}
			})
		}
	})

	t.Run("scan-synthetic", func(t *testing.T) {
		tests := []struct {
			name    string
			files   map[string]string
			want    map[string][]string
			wantErr bool
		}{
			{
				name:  "one valid marker",
				files: map[string]string{"a_test.go": "package p\n\n// harness-row: token-usability-boundary\nfunc TestA(t *testing.T) {}\n"},
				want:  map[string][]string{"token-usability-boundary": {"TestA"}},
			},
			{
				name:  "missing marker",
				files: map[string]string{"a_test.go": "package p\n\nfunc TestA(t *testing.T) {}\n"},
				want:  map[string][]string{},
			},
			{
				name: "duplicate marker across tests",
				files: map[string]string{"a_test.go": "package p\n\n" +
					"// harness-row: token-usability-boundary\nfunc TestA(t *testing.T) {}\n\n" +
					"// harness-row: token-usability-boundary\nfunc TestB(t *testing.T) {}\n"},
				want: map[string][]string{"token-usability-boundary": {"TestA", "TestB"}},
			},
			{
				name:    "two markers in one doc",
				files:   map[string]string{"a_test.go": "package p\n\n// harness-row: token-usability-boundary\n// harness-row: networkpolicy-dataplane-deny\nfunc TestA(t *testing.T) {}\n"},
				wantErr: true,
			},
			{
				name:    "malformed marker ID",
				files:   map[string]string{"a_test.go": "package p\n\n// harness-row: Bad_Row\nfunc TestA(t *testing.T) {}\n"},
				wantErr: true,
			},
			{
				name:    "marker without space after slashes",
				files:   map[string]string{"a_test.go": "package p\n\n//harness-row: token-usability-boundary\nfunc TestA(t *testing.T) {}\n"},
				wantErr: true,
			},
			{
				name:    "blank line between marker and function",
				files:   map[string]string{"a_test.go": "package p\n\n// harness-row: token-usability-boundary\n\nfunc TestA(t *testing.T) {}\n"},
				wantErr: true,
			},
			{
				name:    "marker on a helper",
				files:   map[string]string{"a_test.go": "package p\n\n// harness-row: token-usability-boundary\nfunc helper(t *testing.T) {}\n"},
				wantErr: true,
			},
			{
				name:  "unlisted ID marker is reported to the validator",
				files: map[string]string{"a_test.go": "package p\n\n// harness-row: other-row\nfunc TestA(t *testing.T) {}\n"},
				want:  map[string][]string{"other-row": {"TestA"}},
			},
			{
				name:  "non-test file ignored",
				files: map[string]string{"a.go": "package p\n\n// harness-row: token-usability-boundary\nfunc TestA(t *testing.T) {}\n"},
				want:  map[string][]string{},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				got, err := scanFixture(t, tt.files)
				if tt.wantErr {
					if err == nil {
						t.Fatal("scan accepted malformed registration")
					}
					return
				}
				if err != nil {
					t.Fatalf("scan rejected: %v", err)
				}
				if !reflect.DeepEqual(got, tt.want) {
					t.Fatalf("scan = %v, want %v", got, tt.want)
				}
			})
		}
	})

	t.Run("real-tree", func(t *testing.T) {
		dir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		for {
			if _, statErr := os.Stat(filepath.Join(dir, "controller", "go.mod")); statErr == nil {
				break
			}
			if filepath.Dir(dir) == dir {
				t.Fatal("repository root not found")
			}
			dir = filepath.Dir(dir)
		}
		if err := ValidateCompletion(dir); err != nil {
			t.Fatalf("ValidateCompletion(%s): %v", dir, err)
		}
	})
}
