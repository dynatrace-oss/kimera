package writeinventory

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"
)

// SurfacePath is the checked-in client-go write surface below controller/.
const SurfacePath = "kindharness/config/clientgo-write-surface.yaml"

const surfaceSchemaVersion = "kimera-kindharness/clientgo-write-surface/v1"

// SurfaceEntry is one client-go interface method binding.
type SurfaceEntry struct {
	SurfaceClass           string `json:"surfaceClass"`
	OwnerPackage           string `json:"ownerPackage"`
	OwnerInterface         string `json:"ownerInterface"`
	Method                 string `json:"method"`
	Signature              string `json:"signature"`
	DeclaringFile          string `json:"declaringFile"`
	DeclaringLine          int    `json:"declaringLine"`
	ExpansionOrigin        string `json:"expansionOrigin"`
	Mutating               bool   `json:"mutating"`
	ImplementationEvidence string `json:"implementationEvidence"`
}

// SurfaceOracle is the closed-world typed-client count oracle.
type SurfaceOracle struct {
	Binding                string `json:"binding"`
	InterfaceCount         int    `json:"interfaceCount"`
	PairCount              int    `json:"pairCount"`
	MutatingPairCount      int    `json:"mutatingPairCount"`
	NonmutatingPairCount   int    `json:"nonmutatingPairCount"`
	UniqueMethodCount      int    `json:"uniqueMethodCount"`
	MutatingMethodCount    int    `json:"mutatingMethodCount"`
	NonmutatingMethodCount int    `json:"nonmutatingMethodCount"`
}

// SurfaceManifest is the generated client-go surface artifact.
type SurfaceManifest struct {
	SchemaVersion               string           `json:"schemaVersion"`
	ModuleResolution            ModuleResolution `json:"moduleResolution"`
	ClientGoModuleContentDigest string           `json:"clientGoModuleContentDigest"`
	TypedOracle                 SurfaceOracle    `json:"typedOracle"`
	Entries                     []SurfaceEntry   `json:"entries"`
}

type sourceInterface struct {
	name string
	node *ast.InterfaceType
	file string
	line int
}

type clientGoPackage struct {
	importPath string
	rel        string
	fset       *token.FileSet
	interfaces map[string]sourceInterface
	methods    map[string][]*ast.FuncDecl
}

func parseSourcePackage(root, dir, importPath string) (*clientGoPackage, error) {
	pkg := &clientGoPackage{importPath: importPath, rel: dir, fset: token.NewFileSet(), interfaces: map[string]sourceInterface{}, methods: map[string][]*ast.FuncDecl{}}
	full := filepath.Join(root, filepath.FromSlash(dir))
	entries, err := os.ReadDir(full)
	if err != nil {
		return nil, fmt.Errorf("read source package %s: %w", dir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		rel := dir + "/" + name
		file, err := parser.ParseFile(pkg.fset, filepath.Join(full, name), nil, 0)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", rel, err)
		}
		for _, decl := range file.Decls {
			switch typed := decl.(type) {
			case *ast.GenDecl:
				if typed.Tok != token.TYPE {
					continue
				}
				for _, spec := range typed.Specs {
					typeSpec, ok := spec.(*ast.TypeSpec)
					if !ok || !typeSpec.Name.IsExported() {
						continue
					}
					iface, ok := typeSpec.Type.(*ast.InterfaceType)
					if !ok {
						continue
					}
					position := pkg.fset.Position(typeSpec.Pos())
					pkg.interfaces[typeSpec.Name.Name] = sourceInterface{name: typeSpec.Name.Name, node: iface, file: rel, line: position.Line}
				}
			case *ast.FuncDecl:
				if typed.Recv != nil {
					pkg.methods[typed.Name.Name] = append(pkg.methods[typed.Name.Name], typed)
				}
			}
		}
	}
	return pkg, nil
}

func parsePackages(root, baseRel, baseImport string) (map[string]*clientGoPackage, error) {
	packages := map[string]*clientGoPackage{}
	base := filepath.Join(root, filepath.FromSlash(baseRel))
	err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return fmt.Errorf("resolve package path: %w", err)
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if slices.Contains(parts, "fake") {
			return filepath.SkipDir
		}
		slash := baseRel
		if rel != "." {
			slash += "/" + filepath.ToSlash(rel)
		}
		pkg, err := parseSourcePackage(root, slash, baseImport+"/"+slash)
		if err != nil {
			return err
		}
		if len(pkg.interfaces) != 0 || len(pkg.methods) != 0 {
			packages[pkg.importPath] = pkg
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk typed client tree: %w", err)
	}
	return packages, nil
}

func printType(fset *token.FileSet, node ast.Node) (string, error) {
	var out bytes.Buffer
	if err := printer.Fprint(&out, fset, node); err != nil {
		return "", fmt.Errorf("print method type: %w", err)
	}
	return out.String(), nil
}

func identName(expr ast.Expr) string {
	switch typed := expr.(type) {
	case *ast.Ident:
		return typed.Name
	case *ast.SelectorExpr:
		return typed.Sel.Name
	case *ast.StarExpr:
		return identName(typed.X)
	case *ast.IndexExpr:
		return identName(typed.X)
	case *ast.IndexListExpr:
		return identName(typed.X)
	}
	return ""
}

var standardMutatingMethods = map[string]bool{
	"Create": true, "Update": true, "UpdateStatus": true, "Delete": true, "DeleteCollection": true,
	"Patch": true, "Apply": true, "ApplyStatus": true,
}

var standardNonmutatingMethods = map[string]bool{"Get": true, "List": true, "Watch": true}

func terminalCalls(fn *ast.FuncDecl) (mutating, nonmutating map[string]bool, delegates []string) {
	mutating, nonmutating = map[string]bool{}, map[string]bool{}
	receiver := ""
	if len(fn.Recv.List) != 0 && len(fn.Recv.List[0].Names) != 0 {
		receiver = fn.Recv.List[0].Names[0].Name
	}
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch selector.Sel.Name {
		case "Post", "Put", "Patch", "Delete":
			mutating[strings.ToLower(selector.Sel.Name)] = true
		case "Get":
			nonmutating["get"] = true
		case "NewRequest":
			if object, ok := selector.X.(*ast.Ident); ok && object.Name == "apply" {
				mutating["patch"] = true
			}
		}
		if receiver != "" {
			if object, ok := selector.X.(*ast.Ident); ok && object.Name == receiver && selector.Sel.Name != fn.Name.Name {
				delegates = append(delegates, selector.Sel.Name)
			}
		}
		return true
	})
	slices.Sort(delegates)
	return mutating, nonmutating, slices.Compact(delegates)
}

func classifyImplementation(pkg *clientGoPackage, method string) (bool, string, error) {
	if standardMutatingMethods[method] {
		return true, "generated-standard", nil
	}
	if standardNonmutatingMethods[method] {
		return false, "generated-standard", nil
	}
	implementations := pkg.methods[method]
	if len(implementations) == 0 {
		return false, "", fmt.Errorf("%s.%s has no local implementation evidence", pkg.importPath, method)
	}
	type verdict struct {
		mutating bool
		evidence string
	}
	var classify func(name string, visiting map[string]bool) (verdict, error)
	classify = func(name string, visiting map[string]bool) (verdict, error) {
		if visiting[name] {
			return verdict{}, fmt.Errorf("%s.%s delegates cyclically", pkg.importPath, name)
		}
		visiting[name] = true
		defer delete(visiting, name)
		implementations := pkg.methods[name]
		if len(implementations) == 0 {
			return verdict{}, fmt.Errorf("%s.%s delegate has no implementation", pkg.importPath, name)
		}
		mutating, nonmutating := map[string]bool{}, map[string]bool{}
		delegates := []string{}
		for _, implementation := range implementations {
			m, n, d := terminalCalls(implementation)
			for key := range m {
				mutating[key] = true
			}
			for key := range n {
				nonmutating[key] = true
			}
			delegates = append(delegates, d...)
		}
		for _, terminal := range []string{"post", "put", "patch", "delete"} {
			if mutating[terminal] {
				return verdict{true, "implementation-terminal-" + terminal}, nil
			}
		}
		for _, delegate := range slices.Compact(slices.Clone(delegates)) {
			if len(pkg.methods[delegate]) == 0 {
				continue
			}
			outcome, err := classify(delegate, visiting)
			if err != nil {
				return verdict{}, err
			}
			return verdict{outcome.mutating, "implementation-delegates-" + delegate + "-" + outcome.evidence}, nil
		}
		if nonmutating["get"] {
			return verdict{false, "implementation-terminal-get"}, nil
		}
		return verdict{false, "implementation-local"}, nil
	}
	outcome, err := classify(method, map[string]bool{})
	return outcome.mutating, outcome.evidence, err
}

type surfaceCollector struct {
	packages map[string]*clientGoPackage
	entries  []SurfaceEntry
	seen     map[string]bool
	visited  map[string]bool
}

func (c *surfaceCollector) add(pkg *clientGoPackage, owner sourceInterface, method *ast.Field, expansionOrigin string) error {
	if len(method.Names) == 0 {
		return fmt.Errorf("%s: embedded interface passed as a method", pkg.importPath)
	}
	name := method.Names[0].Name
	signature, err := printType(pkg.fset, method.Type)
	if err != nil {
		return err
	}
	mutating, evidence, err := classifyImplementation(pkg, name)
	if err != nil {
		return err
	}
	position := pkg.fset.Position(method.Pos())
	key := pkg.importPath + "." + owner.name + "." + name
	if c.seen[key] {
		return fmt.Errorf("duplicate typed method %s", key)
	}
	c.seen[key] = true
	c.entries = append(c.entries, SurfaceEntry{
		SurfaceClass: "typed-resource", OwnerPackage: pkg.importPath, OwnerInterface: owner.name, Method: name,
		Signature: signature, DeclaringFile: position.Filename, DeclaringLine: position.Line, ExpansionOrigin: expansionOrigin,
		Mutating: mutating, ImplementationEvidence: evidence,
	})
	return nil
}

func (c *surfaceCollector) expandResource(pkg *clientGoPackage, owner sourceInterface) error {
	key := pkg.importPath + "." + owner.name
	if c.visited[key] {
		return nil
	}
	c.visited[key] = true
	for _, field := range owner.node.Methods.List {
		if len(field.Names) != 0 {
			if err := c.add(pkg, owner, field, ""); err != nil {
				return err
			}
			continue
		}
		embeddedName := identName(field.Type)
		embedded, ok := pkg.interfaces[embeddedName]
		if !ok {
			return fmt.Errorf("%s embeds uncatalogued interface %s", owner.name, embeddedName)
		}
		for _, embeddedField := range embedded.node.Methods.List {
			if len(embeddedField.Names) == 0 {
				return fmt.Errorf("%s embeds nested interface %s", embeddedName, identName(embeddedField.Type))
			}
			if err := c.add(pkg, owner, embeddedField, embeddedName); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *surfaceCollector) expandGroup(pkg *clientGoPackage, group sourceInterface) error {
	for _, field := range group.node.Methods.List {
		if len(field.Names) != 0 {
			continue
		}
		getterName := identName(field.Type)
		getter, ok := pkg.interfaces[getterName]
		if !ok || !strings.HasSuffix(getterName, "Getter") {
			return fmt.Errorf("%s embeds uncatalogued getter %s", group.name, getterName)
		}
		for _, getterMethod := range getter.node.Methods.List {
			if len(getterMethod.Names) == 0 {
				return fmt.Errorf("%s embeds another interface", getterName)
			}
			function, ok := getterMethod.Type.(*ast.FuncType)
			if !ok || function.Results == nil || len(function.Results.List) != 1 {
				return fmt.Errorf("%s.%s has no single resource-interface result", getterName, getterMethod.Names[0].Name)
			}
			resourceName := identName(function.Results.List[0].Type)
			resource, ok := pkg.interfaces[resourceName]
			if !ok || !strings.HasSuffix(resourceName, "Interface") {
				return fmt.Errorf("%s.%s returns uncatalogued interface %s", getterName, getterMethod.Names[0].Name, resourceName)
			}
			if err := c.expandResource(pkg, resource); err != nil {
				return err
			}
		}
	}
	return nil
}

func collectTypedSurface(packages map[string]*clientGoPackage) ([]SurfaceEntry, error) {
	collector := &surfaceCollector{packages: packages, seen: map[string]bool{}, visited: map[string]bool{}}
	groups := []sourceInterface{}
	owners := map[string]*clientGoPackage{}
	for path, pkg := range packages {
		if !strings.HasPrefix(path, clientGoModule+"/kubernetes/typed/") {
			continue
		}
		for _, iface := range pkg.interfaces {
			// Group-client interfaces are declared in the generated *_client.go files.
			if strings.HasSuffix(iface.name, "Interface") && strings.HasSuffix(filepath.Base(iface.file), "_client.go") {
				groups = append(groups, iface)
				owners[iface.name+"\x00"+iface.file] = pkg
			}
		}
	}
	slices.SortFunc(groups, func(a, b sourceInterface) int { return strings.Compare(a.file+" "+a.name, b.file+" "+b.name) })
	for _, group := range groups {
		pkg := owners[group.name+"\x00"+group.file]
		if err := collector.expandGroup(pkg, group); err != nil {
			return nil, fmt.Errorf("%s.%s: %w", pkg.importPath, group.name, err)
		}
	}
	return collector.entries, nil
}

func typedOracle(entries []SurfaceEntry, upstream bool) SurfaceOracle {
	oracle := SurfaceOracle{Binding: "replacement-content-bound"}
	if upstream {
		oracle.Binding = "upstream-oracle-enforced"
	}
	interfaces, methods, mutatingMethods := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, entry := range entries {
		if entry.SurfaceClass != "typed-resource" {
			continue
		}
		interfaces[entry.OwnerPackage+"."+entry.OwnerInterface] = true
		methods[entry.Method] = true
		oracle.PairCount++
		if entry.Mutating {
			oracle.MutatingPairCount++
			mutatingMethods[entry.Method] = true
		} else {
			oracle.NonmutatingPairCount++
		}
	}
	oracle.InterfaceCount = len(interfaces)
	oracle.UniqueMethodCount = len(methods)
	oracle.MutatingMethodCount = len(mutatingMethods)
	oracle.NonmutatingMethodCount = oracle.UniqueMethodCount - oracle.MutatingMethodCount
	return oracle
}

func enforceUpstreamOracle(oracle SurfaceOracle) error {
	if oracle.InterfaceCount != 151 || oracle.PairCount != 1400 || oracle.MutatingPairCount != 979 || oracle.NonmutatingPairCount != 421 || oracle.UniqueMethodCount != 36 || oracle.MutatingMethodCount != 27 {
		return fmt.Errorf("client-go v0.35.0 typed oracle interfaces=%d pairs=%d mutating=%d nonmutating=%d methods=%d mutatingMethods=%d", oracle.InterfaceCount, oracle.PairCount, oracle.MutatingPairCount, oracle.NonmutatingPairCount, oracle.UniqueMethodCount, oracle.MutatingMethodCount)
	}
	return nil
}

func sortSurfaceEntries(entries []SurfaceEntry) {
	slices.SortFunc(entries, func(a, b SurfaceEntry) int {
		left := strings.Join([]string{a.SurfaceClass, a.OwnerPackage, a.OwnerInterface, a.Method, a.DeclaringFile, fmt.Sprint(a.DeclaringLine)}, "\x00")
		right := strings.Join([]string{b.SurfaceClass, b.OwnerPackage, b.OwnerInterface, b.Method, b.DeclaringFile, fmt.Sprint(b.DeclaringLine)}, "\x00")
		return strings.Compare(left, right)
	})
}

func sourcePositionFile(position token.Position, root string) (string, error) {
	rel, err := filepath.Rel(root, position.Filename)
	if err != nil {
		return "", fmt.Errorf("resolve source position: %w", err)
	}
	return filepath.ToSlash(rel), nil
}

// GenerateSurface derives the client-go surface from the effective module content.
func GenerateSurface(controllerDir string, modules ModuleSet) (SurfaceManifest, []byte, error) {
	clientGo, ok := modules[clientGoModule]
	if !ok || clientGo.Dir == "" {
		return SurfaceManifest{}, nil, errors.New("client-go module directory missing")
	}
	packages, err := parsePackages(clientGo.Dir, "kubernetes/typed", clientGoModule)
	if err != nil {
		return SurfaceManifest{}, nil, err
	}
	entries, err := collectTypedSurface(packages)
	if err != nil {
		return SurfaceManifest{}, nil, err
	}
	for index := range entries {
		// Positions were parsed through absolute paths; make them module-relative.
		if filepath.IsAbs(entries[index].DeclaringFile) {
			entries[index].DeclaringFile, err = sourcePositionFile(token.Position{Filename: entries[index].DeclaringFile}, clientGo.Dir)
			if err != nil {
				return SurfaceManifest{}, nil, err
			}
		}
	}
	record := clientGo.Resolution.Module
	upstream := record.Path == clientGoModule && record.Version == "v0.35.0" && record.Replace == nil && !record.Main && !record.Local
	oracle := typedOracle(entries, upstream)
	if upstream {
		if err := enforceUpstreamOracle(oracle); err != nil {
			return SurfaceManifest{}, nil, err
		}
	}
	if err := appendSatelliteSurface(&entries, clientGo.Dir); err != nil {
		return SurfaceManifest{}, nil, err
	}
	sortSurfaceEntries(entries)
	manifest := SurfaceManifest{
		SchemaVersion: surfaceSchemaVersion, ModuleResolution: clientGo.Resolution, ClientGoModuleContentDigest: clientGo.Resolution.ClientGoModuleContentDigest,
		TypedOracle: oracle, Entries: entries,
	}
	raw, err := marshalArtifact(manifest)
	if err != nil {
		return SurfaceManifest{}, nil, err
	}
	return manifest, raw, nil
}

func appendInterfaceEntries(entries *[]SurfaceEntry, root, dir, importPath, interfaceName, class string, classify func(*clientGoPackage, string) (bool, string, error)) error {
	pkg, err := parseSourcePackage(root, dir, importPath)
	if err != nil {
		return err
	}
	iface, ok := pkg.interfaces[interfaceName]
	if !ok {
		return fmt.Errorf("%s lacks interface %s", importPath, interfaceName)
	}
	for _, field := range iface.node.Methods.List {
		if len(field.Names) == 0 {
			return fmt.Errorf("%s.%s embeds %s", importPath, interfaceName, identName(field.Type))
		}
		method := field.Names[0].Name
		mutating, evidence, err := classify(pkg, method)
		if err != nil {
			return fmt.Errorf("%s.%s.%s: %w", importPath, interfaceName, method, err)
		}
		signature, err := printType(pkg.fset, field.Type)
		if err != nil {
			return err
		}
		position := pkg.fset.Position(field.Pos())
		file, err := filepath.Rel(root, position.Filename)
		if err != nil {
			return fmt.Errorf("resolve %s position: %w", importPath, err)
		}
		*entries = append(*entries, SurfaceEntry{
			SurfaceClass: class, OwnerPackage: importPath, OwnerInterface: interfaceName, Method: method, Signature: signature,
			DeclaringFile: filepath.ToSlash(file), DeclaringLine: position.Line, Mutating: mutating, ImplementationEvidence: evidence,
		})
	}
	return nil
}

func standardClassifier(pkg *clientGoPackage, method string) (bool, string, error) {
	return classifyImplementation(pkg, method)
}

func restClassifier(_ *clientGoPackage, method string) (bool, string, error) {
	switch method {
	case "Post", "Put", "Patch", "Delete", "Verb":
		return true, "request-builder", nil
	case "Get", "GetRateLimiter", "APIVersion":
		return false, "request-builder", nil
	}
	return false, "", fmt.Errorf("uncatalogued REST method %s", method)
}

func appendSatelliteSurface(entries *[]SurfaceEntry, root string) error {
	type spec struct {
		dir, path, iface, class string
		classify                func(*clientGoPackage, string) (bool, string, error)
	}
	for _, spec := range []spec{
		{"dynamic", clientGoModule + "/dynamic", "ResourceInterface", "dynamic-resource", standardClassifier},
		{"metadata", clientGoModule + "/metadata", "ResourceInterface", "metadata-resource", standardClassifier},
		{"scale", clientGoModule + "/scale", "ScaleInterface", "scale-resource", standardClassifier},
		{"tools/record", clientGoModule + "/tools/record", "EventSink", "event-sink-core", standardClassifier},
		{"tools/events", clientGoModule + "/tools/events", "EventSink", "event-sink-events", standardClassifier},
		{"rest", clientGoModule + "/rest", "Interface", "rest-client", restClassifier},
	} {
		if err := appendInterfaceEntries(entries, root, spec.dir, spec.path, spec.iface, spec.class, spec.classify); err != nil {
			return err
		}
	}
	return nil
}

func marshalArtifact(value any) ([]byte, error) {
	raw, err := yaml.Marshal(value)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		raw = append(raw, '\n')
	}
	return raw, nil
}

// DigestSurface is the canonical semantic digest of the surface artifact.
func DigestSurface(surface SurfaceManifest) (string, error) {
	value, err := canonicalValue(surface)
	if err != nil {
		return "", err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return "", errors.New("surface is not a JSON object")
	}
	entries, ok := object["entries"].([]any)
	if ok {
		if object["entries"], err = sortedCanonicalArray(entries); err != nil {
			return "", err
		}
	}
	canonical, err := json.Marshal(object)
	if err != nil {
		return "", fmt.Errorf("encode canonical client-go surface: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// LoadSurface reads and strictly validates the surface artifact.
func LoadSurface(path string) (SurfaceManifest, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return SurfaceManifest{}, "", fmt.Errorf("read client-go write surface: %w", err)
	}
	canonical, err := canonicalYAML(raw)
	if err != nil {
		return SurfaceManifest{}, "", fmt.Errorf("decode client-go write surface: %w", err)
	}
	var surface SurfaceManifest
	if err := strictDecode(canonical, &surface); err != nil {
		return SurfaceManifest{}, "", fmt.Errorf("decode client-go write surface: %w", err)
	}
	digest, err := DigestSurface(surface)
	return surface, digest, err
}
