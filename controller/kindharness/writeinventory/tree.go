package writeinventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const (
	modulePath      = "github.com/dynatrace-oss/kimera/controller"
	operatorPackage = "./cmd/operator"
)

type sourcePackage struct {
	path, rel string
	compiled  []string // controller-relative files go list compiles
}

// tree is the production source closure of the operator under the certified build context.
type tree struct {
	dir      string
	pkgs     []sourcePackage
	files    map[string][]byte // every build input in the package directories, by controller-relative path
	exports  map[string]string
	overlaid map[string]bool
}

// goEnv drops every GO-prefixed key except the caches and pins the certified build context.
func goEnv(environ []string) []string {
	var env []string
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		switch {
		case key == "GOCACHE" || key == "GOMODCACHE" || key == "GOPATH":
		case strings.HasPrefix(key, "GO") || key == "CGO_ENABLED":
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GO111MODULE=on", "GOENV=off", "GOTOOLCHAIN=go1.27.5", "GOWORK=off",
		"CGO_ENABLED=0", "GOFLAGS=", "GOPROXY=off", "GOOS=linux", "GOARCH=amd64")
}

func goCommand(ctx context.Context, dir string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, goEnv(os.Environ()), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go %s: %w: %s%s", strings.Join(args, " "), err, stderr.String(), stdout.String())
	}
	return stdout.Bytes(), nil
}

func loadTree(controllerDir string) (*tree, error) {
	dir, err := filepath.Abs(controllerDir)
	if err != nil {
		return nil, fmt.Errorf("resolve controller directory: %w", err)
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return nil, fmt.Errorf("resolve controller directory: %w", err)
	}
	out, err := goCommand(context.Background(), dir, "list", "-mod=readonly", "-export", "-deps",
		"-json=ImportPath,Dir,Export,Module,GoFiles,CgoFiles", operatorPackage)
	if err != nil {
		return nil, err
	}
	t := &tree{dir: dir, files: map[string][]byte{}, exports: map[string]string{}}
	decoder := json.NewDecoder(bytes.NewReader(out))
	for {
		var listed struct {
			ImportPath, Dir, Export string
			Module                  *struct{ Path string }
			GoFiles, CgoFiles       []string
		}
		if err := decoder.Decode(&listed); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		t.exports[listed.ImportPath] = listed.Export
		if listed.Module == nil || listed.Module.Path != modulePath {
			continue
		}
		if strings.HasPrefix(listed.ImportPath, modulePath+"/kindharness") {
			return nil, fmt.Errorf("operator depends on harness package %s", listed.ImportPath)
		}
		// go list reports Dir through $PWD, which may keep a symlink that dir no longer has.
		resolved, err := filepath.EvalSymlinks(listed.Dir)
		if err != nil {
			return nil, fmt.Errorf("locate package %s: %w", listed.ImportPath, err)
		}
		rel, err := filepath.Rel(dir, resolved)
		if err != nil {
			return nil, fmt.Errorf("locate package %s: %w", listed.ImportPath, err)
		}
		pkg := sourcePackage{path: listed.ImportPath, rel: filepath.ToSlash(rel)}
		for _, name := range append(listed.GoFiles, listed.CgoFiles...) {
			pkg.compiled = append(pkg.compiled, pkg.rel+"/"+name)
		}
		slices.Sort(pkg.compiled)
		if err := t.scan(pkg); err != nil {
			return nil, err
		}
		t.pkgs = append(t.pkgs, pkg)
	}
	if len(t.pkgs) == 0 {
		return nil, errors.New("operator closure has no in-module packages")
	}
	return t, nil
}

// scan reads the package directory itself so the census does not trust go list's file set.
func (t *tree) scan(pkg sourcePackage) error {
	dir := filepath.Join(t.dir, filepath.FromSlash(pkg.rel))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("scan package %s: %w", pkg.rel, err)
	}
	constraints := build.Default
	constraints.GOOS, constraints.GOARCH, constraints.CgoEnabled, constraints.BuildTags = "linux", "amd64", true, nil
	var found []string
	for _, entry := range entries {
		name := entry.Name()
		switch filepath.Ext(name) {
		case ".go":
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			match, err := constraints.MatchFile(dir, name)
			if err != nil {
				return fmt.Errorf("evaluate build constraints of %s/%s: %w", pkg.rel, name, err)
			}
			if !match {
				continue
			}
			found = append(found, pkg.rel+"/"+name)
		case ".s", ".S", ".sx", ".syso", ".c", ".h", ".cc", ".cpp", ".m", ".f", ".swig", ".swigcxx":
		default:
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("read production input: %w", err)
		}
		t.files[pkg.rel+"/"+name] = raw
	}
	if !slices.Equal(found, pkg.compiled) {
		return fmt.Errorf("package %s: scanned files %v differ from compiled files %v", pkg.rel, found, pkg.compiled)
	}
	return nil
}

// withOverlay returns a copy of the tree with files replaced or added; fixtures use it.
func (t *tree) withOverlay(overlay map[string]string) *tree {
	clone := &tree{dir: t.dir, files: maps.Clone(t.files), exports: t.exports, pkgs: slices.Clone(t.pkgs), overlaid: maps.Clone(t.overlaid)}
	if clone.overlaid == nil {
		clone.overlaid = map[string]bool{}
	}
	for name, content := range overlay {
		if _, ok := clone.files[name]; !ok {
			for i := range clone.pkgs {
				if clone.pkgs[i].rel == filepath.ToSlash(filepath.Dir(name)) {
					clone.pkgs[i].compiled = append(slices.Clone(clone.pkgs[i].compiled), name)
				}
			}
		}
		clone.files[name] = []byte(content)
		clone.overlaid[name] = true
	}
	return clone
}

func (t *tree) names() []string {
	return slices.Sorted(maps.Keys(t.files))
}
