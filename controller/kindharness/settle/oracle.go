package settle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	modmodule "golang.org/x/mod/module"
)

// OracleSchemaVersion is the per-minor measurement-oracle manifest schema.
const OracleSchemaVersion = "kimera-kindharness/settle-measurement-oracle/v1"

// OracleManifestName is the fixed oracle manifest filename.
const OracleManifestName = "oracle-manifest.json"

const settleControllerModule = "github.com/dynatrace-oss/kimera/controller"

// oraclePinsPath is excluded from every input class: the digest is stored in this file.
const oraclePinsPath = "controller/kindharness/config/pins.yaml"

var oraclePackageListArgs = []string{"list", "-mod=readonly", "-deps", "-json=ImportPath,Dir,Module,GoFiles,CgoFiles,CFiles,CXXFiles,MFiles,HFiles,FFiles,SFiles,SwigFiles,SwigCXXFiles,SysoFiles,EmbedFiles", "./cmd/harnessctl"}
var oracleModuleListArgs = []string{"list", "-mod=readonly", "-m", "-json", "all"}

var oracleContractFiles = []string{
	".github/workflows/kind-harness.yml",
	"makefile",
	"tools/go-checks.sh",
	"tools/go-archives.sha256",
	"tools/kind-archives.sha256",
	"controller/go.mod",
	"controller/go.sum",
}

var oracleDigestBoundModules = map[string]bool{
	"k8s.io/client-go":               true,
	"sigs.k8s.io/controller-runtime": true,
	"k8s.io/apiserver":               true,
}

// OracleManifest is oracle-manifest.json in one per-minor evidence root.
type OracleManifest struct {
	SchemaVersion string      `json:"schemaVersion"`
	Digest        string      `json:"settleMeasurementOracleDigest"`
	Files         []FileEntry `json:"files"`
}

type oracleGoRunner func(ctx context.Context, dir string, args ...string) ([]byte, error)

// oracleGoEnv keeps no uncertified GO-prefixed input in the scan environment.
func oracleGoEnv(environ []string) []string {
	env := []string{}
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "GO") || key == "CGO_ENABLED" {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GO111MODULE=on", "GOENV=off", "GOTOOLCHAIN=local", "GOWORK=off", "CGO_ENABLED=0",
		"GOFLAGS=-mod=readonly", "GOPROXY=off", "GOOS=linux", "GOARCH=amd64")
}

func oracleGoCommand(ctx context.Context, dir string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, oracleGoEnv(os.Environ()), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go %s: %w: %s%s", strings.Join(args, " "), err, stderr.String(), stdout.String())
	}
	return stdout.Bytes(), nil
}

type oracleModule struct {
	Path, Version, Dir string
	Main               bool
	Replace            *oracleModule
	Error              *struct{ Err string }
}

type oraclePackage struct {
	ImportPath, Dir                          string
	Module                                   *oracleModule
	GoFiles, CgoFiles                        []string
	CFiles, CXXFiles, MFiles, HFiles, FFiles []string
	SFiles, SwigFiles, SwigCXXFiles          []string
	SysoFiles, EmbedFiles                    []string
}

func resolveOracleRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve repository root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve repository root: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat repository root: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("repository root %s is not a directory", resolved)
	}
	return resolved, nil
}

func oracleRelative(root, path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve oracle input %s: %w", path, err)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", fmt.Errorf("resolve oracle input parent %s: %w", filepath.Dir(abs), err)
	}
	resolved := filepath.Join(parent, filepath.Base(abs))
	rel, err := filepath.Rel(root, resolved)
	if err != nil {
		return "", fmt.Errorf("locate oracle input %s: %w", path, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("oracle input %s is outside the repository root", path)
	}
	slash := filepath.ToSlash(rel)
	if err := ValidateFileSetPath(slash); err != nil {
		return "", err
	}
	return slash, nil
}

func addOracleFile(root string, inputs map[string]bool, path string) error {
	rel, err := oracleRelative(root, path)
	if err != nil {
		return err
	}
	inputs[rel] = true
	return nil
}

func oracleEvidenceExclusions(root string) (map[string]bool, error) {
	excluded := map[string]bool{}
	dir := filepath.Join(root, "controller", "kindharness", "config", "evidence")
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return excluded, nil
	}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		rel, err := oracleRelative(root, path)
		if err != nil {
			return err
		}
		excluded[rel] = true
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("enumerate evidence exclusions: %w", err)
	}
	return excluded, nil
}

func scanOracleTree(root, relativeRoot string, excluded map[string]bool, inputs map[string]bool) error {
	base := filepath.Join(root, filepath.FromSlash(relativeRoot))
	err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := oracleRelative(root, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if excluded[rel] {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("oracle scan found non-regular entry %s", rel)
		}
		inputs[rel] = true
		return nil
	})
	if err != nil {
		return fmt.Errorf("scan oracle tree %s: %w", relativeRoot, err)
	}
	return nil
}

func scanOracleGoFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("scan package %s: %w", dir, err)
	}
	constraints := build.Default
	constraints.GOOS, constraints.GOARCH, constraints.CgoEnabled, constraints.BuildTags = "linux", "amd64", true, nil
	scanned := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") {
			continue
		}
		match, err := constraints.MatchFile(dir, name)
		if err != nil {
			return nil, fmt.Errorf("evaluate build constraints of %s: %w", filepath.Join(dir, name), err)
		}
		if !match {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, parser.ImportsOnly)
		if err != nil {
			return nil, fmt.Errorf("parse imports of %s: %w", filepath.Join(dir, name), err)
		}
		usesCgo := slices.ContainsFunc(parsed.Imports, func(imp *ast.ImportSpec) bool { return imp.Path.Value == "\"C\"" })
		if !usesCgo {
			scanned = append(scanned, name)
		}
	}
	slices.Sort(scanned)
	return scanned, nil
}

func decodeOraclePackages(raw []byte) ([]oraclePackage, error) {
	packages := []oraclePackage{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for {
		var pkg oraclePackage
		if err := decoder.Decode(&pkg); errors.Is(err, io.EOF) {
			return packages, nil
		} else if err != nil {
			return nil, fmt.Errorf("decode package list: %w", err)
		}
		packages = append(packages, pkg)
	}
}

func oraclePackageInputs(root string, raw []byte, inputs map[string]bool, owners map[string]bool) error {
	packages, err := decodeOraclePackages(raw)
	if err != nil {
		return err
	}
	inModule := 0
	for _, pkg := range packages {
		if pkg.Module != nil && pkg.Module.Path != "" && pkg.Module.Path != settleControllerModule {
			owners[pkg.Module.Path] = true
		}
		if pkg.Module == nil || pkg.Module.Path != settleControllerModule {
			continue
		}
		inModule++
		dir, err := filepath.EvalSymlinks(pkg.Dir)
		if err != nil {
			return fmt.Errorf("locate package %s: %w", pkg.ImportPath, err)
		}
		scanned, err := scanOracleGoFiles(dir)
		if err != nil {
			return err
		}
		reported := append(slices.Clone(pkg.GoFiles), pkg.CgoFiles...)
		slices.Sort(reported)
		if !slices.Equal(scanned, reported) {
			return fmt.Errorf("package %s: scanned Go files %v differ from go list files %v", pkg.ImportPath, scanned, reported)
		}
		for _, field := range [][]string{
			pkg.GoFiles, pkg.CgoFiles, pkg.CFiles, pkg.CXXFiles, pkg.MFiles, pkg.HFiles, pkg.FFiles,
			pkg.SFiles, pkg.SwigFiles, pkg.SwigCXXFiles, pkg.SysoFiles, pkg.EmbedFiles,
		} {
			for _, name := range field {
				full := name
				if !filepath.IsAbs(full) {
					full = filepath.Join(dir, filepath.FromSlash(name))
				}
				if err := addOracleFile(root, inputs, full); err != nil {
					return fmt.Errorf("package %s input %s: %w", pkg.ImportPath, name, err)
				}
			}
		}
	}
	if inModule == 0 {
		return errors.New("harnessctl closure has no in-module packages")
	}
	return nil
}

func decodeOracleModules(raw []byte) (map[string]oracleModule, error) {
	modules := map[string]oracleModule{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for {
		var module oracleModule
		if err := decoder.Decode(&module); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode module list: %w", err)
		}
		if module.Error != nil {
			return nil, fmt.Errorf("module %s: %s", module.Path, module.Error.Err)
		}
		if _, exists := modules[module.Path]; exists {
			return nil, fmt.Errorf("module %s has more than one resolution", module.Path)
		}
		modules[module.Path] = module
	}
	for _, module := range modules {
		if module.Replace != nil && module.Replace.Version == "" && !oracleDigestBoundModules[module.Path] {
			return nil, fmt.Errorf("module %s has a filesystem replacement", module.Path)
		}
	}
	return modules, nil
}

func oracleGoSumEntries(raw []byte) (map[string]bool, error) {
	entries := map[string]bool{}
	for number, line := range bytes.Split(raw, []byte{'\n'}) {
		fields := strings.Fields(string(line))
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return nil, fmt.Errorf("controller/go.sum line %d is not '<module> <version> <hash>'", number+1)
		}
		entries[fields[0]+" "+fields[1]] = true
	}
	return entries, nil
}

func validateOracleModuleSums(root string, modules map[string]oracleModule, owners map[string]bool) error {
	raw, err := os.ReadFile(filepath.Join(root, "controller", "go.sum"))
	if err != nil {
		return fmt.Errorf("read controller/go.sum: %w", err)
	}
	sums, err := oracleGoSumEntries(raw)
	if err != nil {
		return err
	}
	for _, path := range slices.Sorted(maps.Keys(owners)) {
		module, ok := modules[path]
		if !ok {
			return fmt.Errorf("module %s owns a dependency package but is absent from the module list", path)
		}
		filesystemReplacement := module.Replace != nil && module.Replace.Version == ""
		if filesystemReplacement && oracleDigestBoundModules[path] {
			continue
		}
		effectivePath, effectiveVersion := module.Path, module.Version
		if module.Replace != nil {
			effectivePath, effectiveVersion = module.Replace.Path, module.Replace.Version
		}
		if effectivePath == "" || effectiveVersion == "" {
			return fmt.Errorf("module %s has no effective module version", path)
		}
		escaped, err := modmodule.EscapePath(effectivePath)
		if err != nil {
			return fmt.Errorf("module %s: %w", effectivePath, err)
		}
		if !sums[escaped+" "+effectiveVersion] {
			return fmt.Errorf("module %s %s has no content sum in controller/go.sum", effectivePath, effectiveVersion)
		}
		if !sums[escaped+" "+effectiveVersion+"/go.mod"] {
			return fmt.Errorf("module %s %s has no go.mod sum in controller/go.sum", effectivePath, effectiveVersion)
		}
	}
	return nil
}

func scanSettleOracle(root string, run oracleGoRunner) (OracleManifest, error) {
	resolved, err := resolveOracleRoot(root)
	if err != nil {
		return OracleManifest{}, err
	}
	controller := filepath.Join(resolved, "controller")
	ctx := context.Background()
	packageList, err := run(ctx, controller, oraclePackageListArgs...)
	if err != nil {
		return OracleManifest{}, err
	}
	moduleList, err := run(ctx, controller, oracleModuleListArgs...)
	if err != nil {
		return OracleManifest{}, err
	}
	inputs := map[string]bool{}
	owners := map[string]bool{}
	if err := oraclePackageInputs(resolved, packageList, inputs, owners); err != nil {
		return OracleManifest{}, err
	}
	modules, err := decodeOracleModules(moduleList)
	if err != nil {
		return OracleManifest{}, err
	}
	if err := validateOracleModuleSums(resolved, modules, owners); err != nil {
		return OracleManifest{}, err
	}
	excluded, err := oracleEvidenceExclusions(resolved)
	if err != nil {
		return OracleManifest{}, err
	}
	for _, relativeRoot := range []string{"controller/kindharness/config", "tools/kind-harness"} {
		if err := scanOracleTree(resolved, relativeRoot, excluded, inputs); err != nil {
			return OracleManifest{}, err
		}
	}
	for _, rel := range oracleContractFiles {
		if err := addOracleFile(resolved, inputs, filepath.Join(resolved, filepath.FromSlash(rel))); err != nil {
			return OracleManifest{}, err
		}
	}
	delete(inputs, oraclePinsPath)
	entries := make([]FileEntry, 0, len(inputs))
	for rel := range inputs {
		entry, err := HashRegularFile(resolved, rel)
		if err != nil {
			return OracleManifest{}, err
		}
		entries = append(entries, entry)
	}
	canonical, err := CanonicalFileEntries(entries)
	if err != nil {
		return OracleManifest{}, err
	}
	digest, err := FileSetDigest(canonical)
	if err != nil {
		return OracleManifest{}, err
	}
	return OracleManifest{SchemaVersion: OracleSchemaVersion, Digest: digest, Files: canonical}, nil
}

// ScanSettleOracle scans and hashes the certified measurement-oracle input closure.
func ScanSettleOracle(root string) (OracleManifest, error) {
	return scanSettleOracle(root, oracleGoCommand)
}

// ValidateOracleManifest verifies one recorded oracle manifest against checkout bytes and the recomputed closure.
func ValidateOracleManifest(root, path string, expected OracleManifest) (OracleManifest, error) {
	resolved, err := resolveOracleRoot(root)
	if err != nil {
		return OracleManifest{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return OracleManifest{}, fmt.Errorf("read oracle manifest: %w", err)
	}
	var manifest OracleManifest
	if err := DecodeStrictJSON(raw, &manifest); err != nil {
		return OracleManifest{}, fmt.Errorf("decode oracle manifest: %w", err)
	}
	if manifest.SchemaVersion != OracleSchemaVersion {
		return OracleManifest{}, fmt.Errorf("oracle manifest schema %q", manifest.SchemaVersion)
	}
	canonical, err := CanonicalFileEntries(manifest.Files)
	if err != nil {
		return OracleManifest{}, err
	}
	if !slices.Equal(canonical, manifest.Files) {
		return OracleManifest{}, fmt.Errorf("oracle manifest files are not in canonical order")
	}
	digest, err := FileSetDigest(manifest.Files)
	if err != nil {
		return OracleManifest{}, err
	}
	if manifest.Digest != digest {
		return OracleManifest{}, fmt.Errorf("oracle manifest digest %s, recomputed %s", manifest.Digest, digest)
	}
	actual := make([]FileEntry, 0, len(manifest.Files))
	for _, listed := range manifest.Files {
		entry, err := HashRegularFile(resolved, listed.Path)
		if err != nil {
			return OracleManifest{}, err
		}
		actual = append(actual, entry)
	}
	if !slices.Equal(actual, manifest.Files) {
		return OracleManifest{}, fmt.Errorf("oracle manifest file bytes do not match the checkout")
	}
	if expected.SchemaVersion != OracleSchemaVersion || expected.Digest != manifest.Digest || !slices.Equal(expected.Files, manifest.Files) {
		return OracleManifest{}, fmt.Errorf("oracle manifest does not match the recomputed checkout closure")
	}
	return manifest, nil
}
