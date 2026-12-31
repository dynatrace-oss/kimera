package writeinventory

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/token"
	"slices"
)

// frameworkCensusTokens covers controller-runtime writer, REST, sink and transport names outside client-go.
var frameworkCensusTokens = []string{
	"DeleteAllOf", "Post", "Put", "Verb", "RESTClient", "RoundTrip",
	"Event", "Eventf", "AnnotatedEventf", "StartRecordingToSink", "EventSinkImpl",
}

// censusVocabulary reads its client-go mutating methods from the generated surface.
func censusVocabulary(surface SurfaceManifest) []string {
	out := slices.Clone(frameworkCensusTokens)
	for _, entry := range surface.Entries {
		if entry.Mutating {
			out = append(out, entry.Method)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type candidate struct {
	File, Name string
	Line       int
}

func (c candidate) source() string { return fmt.Sprintf("%s:%d:%s", c.File, c.Line, c.Name) }

type disposition struct {
	File, Name string
	Count      int
	Reason     string
}

// The sole forwarding exemption (type, fallback and RoundTrip), bound to the exact bytes of its line range.
const (
	exemptFile   = breakerDir + "roundtripper.go"
	exemptFirst  = 15
	exemptLast   = 55
	exemptDigest = "f9cbce3c770167386aac71f8e04a4ff0d52b90bf3a99d6a3fbd22caa852507d9"
)

// census is syntax-only and receiver-agnostic; it shares no logic with the typed extractor.
func census(t *tree, vocabulary []string) ([]candidate, error) {
	fset := token.NewFileSet()
	files, err := parseFiles(fset, t, t.names())
	if err != nil {
		return nil, err
	}
	var found []candidate
	for _, f := range files {
		add := func(ident *ast.Ident) {
			if slices.Contains(vocabulary, ident.Name) {
				found = append(found, candidate{File: f.name, Name: ident.Name, Line: fset.Position(ident.Pos()).Line})
			}
		}
		ast.Inspect(f.file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.SelectorExpr:
				add(n.Sel)
			case *ast.FuncDecl:
				if n.Name.Name == "RoundTrip" || n.Name.Name == "ServeHTTP" {
					found = append(found, candidate{File: f.name, Name: n.Name.Name, Line: fset.Position(n.Name.Pos()).Line})
				}
			}
			return true
		})
	}
	if err := checkExemption(t); err != nil {
		return nil, err
	}
	return found, nil
}

func checkExemption(t *tree) error {
	lines := bytes.SplitAfter(t.files[exemptFile], []byte("\n"))
	if len(lines) < exemptLast {
		return fmt.Errorf("stale forwarding exemption: %s is too short", exemptFile)
	}
	sum := sha256.Sum256(bytes.Join(lines[exemptFirst-1:exemptLast], nil))
	if got := hex.EncodeToString(sum[:]); got != exemptDigest {
		return fmt.Errorf("stale forwarding exemption: %s lines %d-%d have digest %s", exemptFile, exemptFirst, exemptLast, got)
	}
	return nil
}

// compareCensus checks candidates and inventory evidence against each other in both directions.
func compareCensus(candidates []candidate, entries []Entry, listed []disposition) error {
	evidence := map[string]bool{}
	for _, entry := range entries {
		for _, source := range entry.Sources {
			evidence[source] = false
		}
	}
	remaining := map[[2]string]int{}
	for _, d := range listed {
		remaining[[2]string{d.File, d.Name}] += d.Count
	}
	for _, c := range candidates {
		key := [2]string{c.File, c.Name}
		switch _, isEvidence := evidence[c.source()]; {
		case isEvidence:
			evidence[c.source()] = true
		case c.Name == "RoundTrip" && c.File == exemptFile && c.Line >= exemptFirst && c.Line <= exemptLast:
		case remaining[key] > 0:
			remaining[key]--
		default:
			return fmt.Errorf("unclassified census candidate %s", c.source())
		}
	}
	for source, seen := range evidence {
		if !seen {
			return fmt.Errorf("inventory evidence %s without a census candidate", source)
		}
	}
	for key, count := range remaining {
		if count != 0 {
			return fmt.Errorf("stale disposition %s %s: %d unused", key[0], key[1], count)
		}
	}
	return nil
}
