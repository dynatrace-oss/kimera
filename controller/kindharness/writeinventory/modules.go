package writeinventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	clientGoModule          = "k8s.io/client-go"
	controllerRuntimeModule = "sigs.k8s.io/controller-runtime"
	apiServerModule         = "k8s.io/apiserver"
)

// ResolvedModule is the encoded resolution plus its diagnostic local directory.
type ResolvedModule struct {
	Resolution ModuleResolution
	Dir        string
}

// ModuleSet is the internal resolved catalog.
type ModuleSet map[string]ResolvedModule

type listedModule struct {
	Path, Version, GoVersion, Sum, GoModSum, Dir string
	Main, Indirect                               bool
	Replace                                      *listedModule
	Error                                        *struct{ Err string }
}

func (m ModuleResolution) digest() string {
	return m.ClientGoModuleContentDigest + m.ControllerRuntimeModuleContentDigest + m.APIServerModuleContentDigest
}

// loadModules resolves the three catalog modules offline from the pinned module graph.
func loadModules(ctx context.Context, dir string) (ModuleSet, error) {
	list, err := goCommand(ctx, dir, "list", "-mod=readonly", "-m", "-json", "all")
	if err != nil {
		return nil, err
	}
	// go list omits Dir for a module without a go.sum entry; download resolves it from the offline cache.
	return resolveModules(list, func(path, version string) (string, error) {
		out, err := goCommand(ctx, dir, "mod", "download", "-json", path+"@"+version)
		if err != nil {
			return "", err
		}
		var downloaded struct{ Dir string }
		if err := json.Unmarshal(out, &downloaded); err != nil {
			return "", fmt.Errorf("decode go mod download output: %w", err)
		}
		return downloaded.Dir, nil
	})
}

func resolveModules(list []byte, download func(path, version string) (string, error)) (ModuleSet, error) {
	found := map[string][]listedModule{}
	decoder := json.NewDecoder(bytes.NewReader(list))
	for {
		var module listedModule
		if err := decoder.Decode(&module); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode module list: %w", err)
		}
		found[module.Path] = append(found[module.Path], module)
	}
	resolved := ModuleSet{}
	for _, path := range []string{clientGoModule, controllerRuntimeModule, apiServerModule} {
		if len(found[path]) != 1 {
			return nil, fmt.Errorf("module %s: want exactly one resolution, got %d", path, len(found[path]))
		}
		module := found[path][0]
		if module.Error != nil {
			return nil, fmt.Errorf("module %s: %s", path, module.Error.Err)
		}
		record := recordOf(module)
		contentDir := module.Dir
		if replace := module.Replace; replace != nil {
			base := recordOf(*replace)
			replacement := ModuleReplacement{Path: base.Path, Version: base.Version, GoVersion: base.GoVersion, Sum: base.Sum,
				GoModSum: base.GoModSum, Main: base.Main, Indirect: base.Indirect, Local: base.Local}
			if replace.Version == "" {
				replacement.Path, replacement.Local = "", true
			}
			record.Replace, contentDir = &replacement, replace.Dir
		} else if contentDir == "" && module.Version != "" {
			var err error
			if contentDir, err = download(path, module.Version); err != nil {
				return nil, fmt.Errorf("module %s: %w", path, err)
			}
		}
		if contentDir == "" {
			return nil, fmt.Errorf("module %s: empty Dir", path)
		}
		digest, err := contentDigest(contentDir)
		if err != nil {
			return nil, fmt.Errorf("module %s: %w", path, err)
		}
		resolution := ModuleResolution{Module: record, WorkspaceMode: "off", ModuleMode: "readonly"}
		switch path {
		case clientGoModule:
			resolution.ClientGoModuleContentDigest = digest
		case controllerRuntimeModule:
			resolution.ControllerRuntimeModuleContentDigest = digest
		case apiServerModule:
			resolution.APIServerModuleContentDigest = digest
		}
		resolved[path] = ResolvedModule{Resolution: resolution, Dir: contentDir}
	}
	return resolved, nil
}

func recordOf(m listedModule) ModuleRecord {
	return ModuleRecord{Path: m.Path, Version: m.Version, GoVersion: m.GoVersion, Sum: m.Sum, GoModSum: m.GoModSum, Main: m.Main, Indirect: m.Indirect}
}

// contentDigest hashes every regular file below dir; field order matches sorted JSON keys.
func contentDigest(dir string) (string, error) {
	type file struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		Size   int    `json:"size"`
	}
	var files []file
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if slices.Contains(strings.Split(rel, "/"), ".git") {
			return fmt.Errorf("module content has a .git component: %s", rel)
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("module content has a non-regular file: %s", rel)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		files = append(files, file{Path: rel, SHA256: hex.EncodeToString(sum[:]), Size: len(raw)})
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("digest module content: %w", err)
	}
	slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.Path, b.Path) })
	value, err := canonicalValue(files)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode module content: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}
