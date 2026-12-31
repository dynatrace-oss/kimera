package runexec

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

var argvNames = map[string]bool{"argv": true, "args": true, "command": true}

// freeArgv returns the first field named like argv and typed []string, or "".
func freeArgv(list *ast.FieldList) string {
	if list == nil {
		return ""
	}
	for _, field := range list.List {
		arr, ok := field.Type.(*ast.ArrayType)
		if !ok || arr.Len != nil {
			continue
		}
		if elt, ok := arr.Elt.(*ast.Ident); !ok || elt.Name != "string" {
			continue
		}
		for _, name := range field.Names {
			if argvNames[strings.ToLower(name.Name)] {
				return name.Name
			}
		}
	}
	return ""
}

// TestNoFreeArgvSurfaceInRunexec fails when an exported runexec function or struct takes a free argv.
func TestNoFreeArgvSurfaceInRunexec(t *testing.T) {
	fset := token.NewFileSet()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("list runexec sources: %v", err)
	}
	var files []*ast.File
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		files = append(files, file)
	}
	if len(files) == 0 {
		t.Fatal("no runexec sources found")
	}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.FuncDecl:
				if node.Name.IsExported() {
					if name := freeArgv(node.Type.Params); name != "" {
						t.Errorf("%s takes free argv parameter %s", node.Name.Name, name)
					}
				}
			case *ast.TypeSpec:
				if st, ok := node.Type.(*ast.StructType); ok && node.Name.IsExported() {
					if name := freeArgv(st.Fields); name != "" {
						t.Errorf("%s has free argv field %s", node.Name.Name, name)
					}
				}
			}
			return true
		})
	}
}
