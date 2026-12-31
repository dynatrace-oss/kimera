package runexec

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

// TestNoOperationTypeDispatchScan is the secondary AST control: the adapter, the output
// evidence evaluator and both reconciler packages contain no operation-type switch and no
// operation-ID dispatch table. Behavior derives from bound registry entries, never from
// dispatch on type tokens. The primary proofs remain the fixture-kind and two-type generic
// behavior tests.
func TestNoOperationTypeDispatchScan(t *testing.T) {
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	typeTokens := map[string]bool{}
	for _, entry := range document.Entries {
		typeTokens[entry.OperationType] = true
	}
	_, source, _, ok := goruntime.Caller(0)
	if !ok {
		t.Fatal("cannot locate scan root")
	}
	runexecDir := filepath.Dir(source)
	targets := []string{
		filepath.Join(runexecDir, "operation_adapter.go"),
		filepath.Join(runexecDir, "registry_production.go"),
		filepath.Join(runexecDir, "..", "..", "operations", "opoutwrite", "evidence.go"),
		filepath.Join(runexecDir, "..", "..", "operations", "binding", "registry.go"),
	}
	for _, reconcilerDir := range []string{"runreconcile", "recoveryreconcile"} {
		entries, err := os.ReadDir(filepath.Join(runexecDir, "..", reconcilerDir))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
				targets = append(targets, filepath.Join(runexecDir, "..", reconcilerDir, name))
			}
		}
	}
	for _, target := range targets {
		scanNoOperationDispatch(t, target, typeTokens)
	}
}

func scanNoOperationDispatch(t *testing.T, path string, typeTokens map[string]bool) {
	t.Helper()
	fileSet := token.NewFileSet()
	parsed, err := parser.ParseFile(fileSet, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	ast.Inspect(parsed, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.BasicLit:
			if typed.Kind == token.STRING {
				value := strings.Trim(typed.Value, `"`)
				if typeTokens[value] {
					t.Errorf("%s: string literal %q is operation-type dispatch evidence; behavior must derive from the bound entry", filepath.Base(path), value)
				}
			}
		case *ast.TypeSwitchStmt:
			t.Errorf("%s: type switch statement is a dispatch-table shape forbidden in generic operation code", filepath.Base(path))
		}
		return true
	})
}
