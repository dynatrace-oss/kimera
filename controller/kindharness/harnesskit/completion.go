package harnesskit

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"
)

const (
	completionSchema       = "kimera-kindharness/completion-rows/v1"
	completionManifestPath = "controller/kindharness/config/completion-rows.yaml"
	completionScanDir      = "controller/kindharness"
	completionMarkerText   = "harness-row"
)

// completionActiveRows lists the behaviors the harness must register, in order.
var completionActiveRows = []string{
	"token-usability-boundary",
	"networkpolicy-dataplane-deny",
	"networkpolicy-dataplane-allow",
	"runner-isolation-policy-installed",
	"cross-node-placement",
	"registered-operation-lifecycle",
	"unmanaged-namespace-rejection",
	"rbac-denial-surfacing",
	"same-namespace-owner-cascade",
	"cross-namespace-owner-collection",
	"finalizer-ordered-deletion",
	"guard-lease-release",
	"independent-cleanup-verification",
	"default-kubeconfig-isolation",
	"digest-pinned-image-resolvable",
	"zero-registry-egress",
	"exact-install-surface",
	"audit-comparison-on-captured-log",
	"ephemeral-apiserver-port",
}

var rowMarkerLine = regexp.MustCompile(`^// harness-row: [a-z][a-z0-9-]*$`)

// CompletionManifest is the schema of completion-rows.yaml.
type CompletionManifest struct {
	SchemaVersion string   `json:"schemaVersion"`
	ActiveRows    []string `json:"activeRows"`
}

// ParseCompletionManifest decodes the manifest strictly and checks it against the required row list.
func ParseCompletionManifest(raw []byte) (*CompletionManifest, error) {
	var m CompletionManifest
	if err := yaml.UnmarshalStrict(raw, &m); err != nil {
		return nil, fmt.Errorf("decode completion manifest: %w", err)
	}
	var keys map[string]json.RawMessage
	if err := yaml.Unmarshal(raw, &keys); err != nil {
		return nil, fmt.Errorf("decode completion manifest keys: %w", err)
	}
	for _, k := range []string{"schemaVersion", "activeRows"} {
		if _, ok := keys[k]; !ok {
			return nil, fmt.Errorf("completion manifest lacks key %s", k)
		}
	}
	if m.SchemaVersion != completionSchema {
		return nil, fmt.Errorf("schema version %q, want %q", m.SchemaVersion, completionSchema)
	}
	if !slices.Equal(m.ActiveRows, completionActiveRows) {
		return nil, fmt.Errorf("active rows %v differ from required %v", m.ActiveRows, completionActiveRows)
	}
	return &m, nil
}

// ScanRowMarkers maps each registered row ID to the Test functions that carry its marker.
func ScanRowMarkers(dir string) (map[string][]string, error) {
	out := map[string][]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		testDocs := map[*ast.CommentGroup]string{}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Doc != nil && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") {
				testDocs[fn.Doc] = fn.Name.Name
			}
		}
		for _, group := range file.Comments {
			var markers []string
			for _, c := range group.List {
				if strings.Contains(c.Text, completionMarkerText) {
					markers = append(markers, c.Text)
				}
			}
			if len(markers) == 0 {
				continue
			}
			name, isTest := testDocs[group]
			if !isTest {
				return fmt.Errorf("%s: %s marker outside a Test doc group", path, completionMarkerText)
			}
			if len(markers) != 1 {
				return fmt.Errorf("%s: %s has %d %s markers, want 1", path, name, len(markers), completionMarkerText)
			}
			if !rowMarkerLine.MatchString(markers[0]) {
				return fmt.Errorf("%s: %s malformed marker %q", path, name, markers[0])
			}
			id := strings.TrimPrefix(markers[0], "// harness-row: ")
			out[id] = append(out[id], name)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan row markers: %w", err)
	}
	return out, nil
}

// ValidateCompletion checks the manifest at root against the row registrations under root.
func ValidateCompletion(root string) error {
	raw, err := os.ReadFile(filepath.Join(root, completionManifestPath))
	if err != nil {
		return fmt.Errorf("read completion manifest: %w", err)
	}
	m, err := ParseCompletionManifest(raw)
	if err != nil {
		return err
	}
	regs, err := ScanRowMarkers(filepath.Join(root, completionScanDir))
	if err != nil {
		return err
	}
	for _, id := range m.ActiveRows {
		if n := len(regs[id]); n != 1 {
			return fmt.Errorf("active row %s has %d registrations, want 1", id, n)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(regs)) {
		if !slices.Contains(m.ActiveRows, id) {
			return fmt.Errorf("row %s registered by %v is not active", id, regs[id])
		}
	}
	required := []struct{ dir, name string }{
		{filepath.Join(root, completionScanDir, "behavioral"), "TestAdmissionProbeExemptionPersistingDenied"},
		{filepath.Join(root, completionScanDir, "harnesskit"), "TestHarnessV2SeamContractControl"},
	}
	for _, r := range required {
		ok, err := declaresTest(r.dir, r.name)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("test %s not declared in %s", r.name, r.dir)
		}
	}
	return nil
}

// declaresTest reports whether a _test.go file directly in dir declares the function name.
func declaresTest(dir, name string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			return false, fmt.Errorf("parse %s: %w", e.Name(), err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == name {
				return true, nil
			}
		}
	}
	return false, nil
}
