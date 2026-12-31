package writeinventory

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
	"sigs.k8s.io/yaml"
)

const (
	active, inactive     = "active", "inactive"
	scopeCluster         = "cluster"
	scopeNamespaced      = "namespaced"
	mergePatch           = "application/merge-patch+json"
	strategicMergePatch  = "application/strategic-merge-patch+json"
	defaultFieldOwner    = "(default)"
	subresourceStatus    = "status"
	runnerJobExecution   = "runner_job"
	eventSinkType        = typedCorePkg + ".EventSinkImpl"
	eventSinkActivation  = "StartRecordingToSink"
	operationRegistryRel = "operations/registry.v1.json"
	crdRel               = "config/crd/bases"
)

var mutatingMethods = []string{"Apply", "ApplyStatus", "Create", "Delete", "DeleteAllOf", "DeleteCollection", "Patch", "Post", "Put", "Update", "UpdateStatus", "Verb"}

type resource struct{ group, plural, scope string }

// builtins covers exactly the built-in kinds the operator writes.
var builtins = map[string]resource{
	"k8s.io/api/authorization/v1.SelfSubjectAccessReview": {"authorization.k8s.io", "selfsubjectaccessreviews", scopeCluster},
	"k8s.io/api/batch/v1.Job":                             {"batch", "jobs", scopeNamespaced},
	"k8s.io/api/coordination/v1.Lease":                    {"coordination.k8s.io", "leases", scopeNamespaced},
	"k8s.io/api/core/v1.Event":                            {"", "events", scopeNamespaced},
	"k8s.io/api/core/v1.Pod":                              {"", "pods", scopeNamespaced},
}

type write struct {
	verb, subresource, dryRun, patchType, owner, source string
	deletePreconditions, propagationPolicy              string
	resource                                            resource
}

type checked struct {
	path  string
	dir   string
	fset  *token.FileSet
	files []*ast.File
	info  *types.Info
}

func (c *checked) position(pos token.Pos) token.Position {
	position := c.fset.Position(pos)
	if rel, err := filepath.Rel(c.dir, position.Filename); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
		position.Filename = filepath.ToSlash(rel)
	}
	return position
}

// typeCheck uses go/packages in the same certified offline module context as go list.
func typeCheck(t *tree) ([]*checked, error) {
	fset := token.NewFileSet()
	overlay := map[string][]byte{}
	for name := range t.overlaid {
		if strings.HasSuffix(name, ".go") {
			overlay[filepath.Join(t.dir, filepath.FromSlash(name))] = t.files[name]
		}
	}
	patterns := []string{}
	for _, pkg := range t.pkgs {
		patterns = append(patterns, "./"+pkg.rel)
	}
	loaded, err := packages.Load(&packages.Config{
		Context: context.Background(), Dir: t.dir, Env: goEnv(os.Environ()), BuildFlags: []string{"-mod=readonly"},
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedDeps |
			packages.NeedTypes | packages.NeedTypesInfo | packages.NeedTypesSizes | packages.NeedSyntax,
		Fset: fset, Overlay: overlay, Tests: false,
	}, patterns...)
	if err != nil {
		return nil, fmt.Errorf("load go packages: %w", err)
	}
	byPath := map[string]*packages.Package{}
	problems := []string{}
	for _, pkg := range loaded {
		byPath[pkg.PkgPath] = pkg
		for _, problem := range pkg.Errors {
			problems = append(problems, problem.Pos+": "+problem.Msg)
		}
	}
	if len(problems) != 0 {
		return nil, fmt.Errorf("type-check packages: %s", strings.Join(problems, "; "))
	}
	if len(byPath) != len(t.pkgs) {
		return nil, fmt.Errorf("go/packages loaded %d packages for %d production packages", len(byPath), len(t.pkgs))
	}
	out := []*checked{}
	for _, source := range t.pkgs {
		pkg := byPath[source.path]
		if pkg == nil || pkg.TypesInfo == nil {
			return nil, fmt.Errorf("go/packages lacks type information for %s", source.path)
		}
		compiled := []string{}
		for _, name := range pkg.CompiledGoFiles {
			rel, err := filepath.Rel(t.dir, name)
			if err != nil {
				return nil, fmt.Errorf("locate compiled file %s: %w", name, err)
			}
			compiled = append(compiled, filepath.ToSlash(rel))
		}
		slices.Sort(compiled)
		if !slices.Equal(compiled, source.compiled) {
			return nil, fmt.Errorf("package %s: go/packages files %v differ from scanned files %v", source.path, compiled, source.compiled)
		}
		out = append(out, &checked{path: source.path, dir: t.dir, fset: fset, files: pkg.Syntax, info: pkg.TypesInfo})
	}
	return out, nil
}

// crdResources maps group/Kind to the served resource declared by the CRD manifests.
func crdResources(dir string) (map[string]resource, error) {
	paths, err := filepath.Glob(filepath.Join(dir, crdRel, "*.yaml"))
	if err != nil || len(paths) == 0 {
		return nil, fmt.Errorf("list CRD manifests in %s: found %d: %v", crdRel, len(paths), err)
	}
	resources := map[string]resource{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read CRD manifest: %w", err)
		}
		var crd struct {
			Spec struct {
				Group, Scope string
				Names        struct{ Kind, Plural string }
			}
		}
		if err := yaml.Unmarshal(raw, &crd); err != nil {
			return nil, fmt.Errorf("decode CRD manifest %s: %w", path, err)
		}
		scope := map[string]string{"Cluster": scopeCluster, "Namespaced": scopeNamespaced}[crd.Spec.Scope]
		if crd.Spec.Group == "" || crd.Spec.Names.Kind == "" || crd.Spec.Names.Plural == "" || scope == "" {
			return nil, fmt.Errorf("incomplete CRD manifest %s", path)
		}
		resources[crd.Spec.Group+"/"+crd.Spec.Names.Kind] = resource{crd.Spec.Group, crd.Spec.Names.Plural, scope}
	}
	return resources, nil
}

// jobsActive reports whether any registry operation executes through a runner Job.
func jobsActive(dir string) (bool, error) {
	raw, err := os.ReadFile(filepath.Join(dir, operationRegistryRel))
	if err != nil {
		return false, fmt.Errorf("read operation registry: %w", err)
	}
	var registry struct {
		Entries []struct {
			Execution struct{ Mode string } `json:"execution"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &registry); err != nil {
		return false, fmt.Errorf("decode operation registry: %w", err)
	}
	if len(registry.Entries) == 0 {
		return false, fmt.Errorf("operation registry has no entries")
	}
	for _, entry := range registry.Entries {
		if entry.Execution.Mode == runnerJobExecution {
			return true, nil
		}
	}
	return false, nil
}

type extractor struct {
	crds   map[string]resource
	writes []write
}

// extractWrites resolves every typed client write and activated event sink; anything unresolved fails.
func extractWrites(packages []*checked, crds map[string]resource) ([]write, error) {
	x := &extractor{crds: crds}
	sinks, activations := 0, 0
	for _, c := range packages {
		for _, file := range c.files {
			err := walk(file, func(node ast.Node, stack []ast.Node) error {
				switch n := node.(type) {
				case *ast.SelectorExpr:
					if n.Sel.Name == eventSinkActivation {
						activations++
					}
					return x.selector(c, n, stack)
				case *ast.CompositeLit:
					path := namedPath(c.info.TypeOf(n))
					if !strings.HasSuffix(path, ".EventSinkImpl") {
						return nil
					}
					sinks++
					return x.sink(c, n, path, stack)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
	}
	if activations != sinks {
		return nil, fmt.Errorf("event sink activation: %d %s uses for %d sinks", activations, eventSinkActivation, sinks)
	}
	return x.writes, nil
}

func (c *checked) source(ident *ast.Ident) string {
	position := c.position(ident.Pos())
	return fmt.Sprintf("%s:%d:%s", position.Filename, position.Line, ident.Name)
}

// sink accepts only a core sink passed directly to StartRecordingToSink.
func (x *extractor) sink(c *checked, literal *ast.CompositeLit, path string, stack []ast.Node) error {
	position := c.position(literal.Pos())
	if path != eventSinkType || len(stack) < 2 {
		return fmt.Errorf("%s: unresolved event sink activation of %s", position, path)
	}
	address, isAddress := stack[len(stack)-1].(*ast.UnaryExpr)
	call, isCall := stack[len(stack)-2].(*ast.CallExpr)
	if !isAddress || !isCall || len(call.Args) != 1 || call.Args[0] != address {
		return fmt.Errorf("%s: unresolved event sink activation: sink is not a direct argument", position)
	}
	activation, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || activation.Sel.Name != eventSinkActivation {
		return fmt.Errorf("%s: unresolved event sink activation", position)
	}
	var constructed *ast.Ident
	switch t := literal.Type.(type) {
	case *ast.SelectorExpr:
		constructed = t.Sel
	case *ast.Ident:
		constructed = t
	default:
		return fmt.Errorf("%s: unresolved event sink type", position)
	}
	for verb, patchType := range map[string]string{"create": "", "patch": strategicMergePatch} {
		for _, source := range []string{c.source(activation.Sel), c.source(constructed)} {
			x.writes = append(x.writes, write{verb: verb, patchType: patchType, resource: builtins["k8s.io/api/core/v1.Event"], source: source})
		}
	}
	return nil
}

func (x *extractor) selector(c *checked, selector *ast.SelectorExpr, stack []ast.Node) error {
	selection := c.info.Selections[selector]
	if selection == nil || selection.Kind() == types.FieldVal || !slices.Contains(mutatingMethods, selector.Sel.Name) {
		return nil
	}
	method := selection.Obj()
	if method.Pkg() == nil {
		return nil
	}
	pkg := method.Pkg().Path()
	runtimeWriter := pkg == ctrlClientPkg
	// Other in-module or library methods are the census's to disposition.
	if !runtimeWriter && !strings.HasPrefix(pkg, "k8s.io/client-go/") && !strings.HasPrefix(pkg, ctrlPkg) {
		return nil
	}
	position := c.position(selector.Pos())
	call, ok := stack[len(stack)-1].(*ast.CallExpr)
	if !ok || call.Fun != selector {
		return fmt.Errorf("%s: unresolved write: write method value %s", position, selector.Sel.Name)
	}
	if call.Ellipsis.IsValid() {
		return fmt.Errorf("%s: unresolved write option: spread options", position)
	}
	w := write{verb: strings.ToLower(selector.Sel.Name), source: c.source(selector.Sel)}
	var options []ast.Expr
	switch {
	case runtimeWriter && slices.Contains([]string{"Create", "Update", "Delete"}, selector.Sel.Name) && len(call.Args) >= 2:
		options = call.Args[2:]
	case runtimeWriter && selector.Sel.Name == "Patch" && len(call.Args) >= 3:
		patchType, err := c.patchType(call.Args[2])
		if err != nil {
			return err
		}
		w.patchType, options = patchType, call.Args[3:]
	case strings.HasPrefix(pkg, typedPrefix) && slices.Contains([]string{"Create", "Update", "UpdateStatus"}, selector.Sel.Name) && len(call.Args) == 3:
		if selector.Sel.Name == "UpdateStatus" {
			w.verb, w.subresource = "update", subresourceStatus
		}
		options = call.Args[2:]
	default:
		return fmt.Errorf("%s: unresolved write: unsupported method %s.%s", position, pkg, selector.Sel.Name)
	}
	if receiver := namedPath(selection.Recv()); strings.HasPrefix(receiver, ctrlClientPkg+".SubResource") {
		subresource, err := c.subresource(selector.X)
		if err != nil {
			return err
		}
		w.subresource = subresource
	}
	resolved, err := x.resource(c.info.TypeOf(call.Args[1]))
	if err != nil {
		return fmt.Errorf("%s: unresolved write: %w", position, err)
	}
	w.resource = resolved
	for _, option := range options {
		if err := c.option(option, &w); err != nil {
			return err
		}
	}
	x.writes = append(x.writes, w)
	return nil
}

func (x *extractor) resource(t types.Type) (resource, error) {
	pointer, ok := types.Unalias(t).(*types.Pointer)
	if !ok {
		return resource{}, fmt.Errorf("object type %s is not a concrete pointer", t)
	}
	named, ok := types.Unalias(pointer.Elem()).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return resource{}, fmt.Errorf("object type %s is not named", t)
	}
	if found, ok := builtins[namedPath(named)]; ok {
		return found, nil
	}
	if strings.HasPrefix(named.Obj().Pkg().Path(), modulePath+"/api/") {
		if group, ok := named.Obj().Pkg().Scope().Lookup("Group").(*types.Const); ok {
			if found, ok := x.crds[constant.StringVal(group.Val())+"/"+named.Obj().Name()]; ok {
				return found, nil
			}
		}
	}
	return resource{}, fmt.Errorf("no resource mapping for %s", t)
}

func (c *checked) subresource(receiver ast.Expr) (string, error) {
	if call, ok := receiver.(*ast.CallExpr); ok {
		if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
			if selector.Sel.Name == "Status" && len(call.Args) == 0 {
				return subresourceStatus, nil
			}
			if selector.Sel.Name == "SubResource" && len(call.Args) == 1 {
				if value := c.info.Types[call.Args[0]].Value; value != nil {
					return constant.StringVal(value), nil
				}
			}
		}
	}
	return "", fmt.Errorf("%s: unresolved write: subresource writer is not a direct Status or SubResource chain", c.position(receiver.Pos()))
}

func (c *checked) patchType(expr ast.Expr) (string, error) {
	if call, ok := expr.(*ast.CallExpr); ok {
		switch c.calleeName(call.Fun) {
		case ctrlClientPkg + ".MergeFrom", ctrlClientPkg + ".MergeFromWithOptions":
			return mergePatch, nil
		case ctrlClientPkg + ".StrategicMergeFrom":
			return strategicMergePatch, nil
		}
	}
	return "", fmt.Errorf("%s: unresolved write: patch type", c.position(expr.Pos()))
}

// preconditions records the exact shape of delete preconditions, not object runtime values.
func (c *checked) preconditions(expr ast.Expr) (string, error) {
	unresolved := fmt.Errorf("%s: unresolved write delete preconditions", c.position(expr.Pos()))
	if address, ok := expr.(*ast.UnaryExpr); ok {
		expr = address.X
	}
	fields, ok := literalFields(expr)
	if !ok {
		return "", unresolved
	}
	found := []string{}
	for key, value := range fields {
		if key != "UID" && key != "ResourceVersion" {
			return "", unresolved
		}
		if ident, ok := value.(*ast.Ident); ok && ident.Name == "nil" {
			return "", unresolved
		}
		found = append(found, strings.ToLower(key))
	}
	if len(found) == 0 {
		return "", unresolved
	}
	slices.Sort(found)
	return strings.Join(found, ","), nil
}

// option folds one write option into the wire shape; unknown forms fail.
func (c *checked) option(expr ast.Expr, w *write) error {
	unresolved := fmt.Errorf("%s: unresolved write option", c.position(expr.Pos()))
	value := c.info.Types[expr]
	if c.calleeName(expr) == ctrlClientPkg+".DryRunAll" {
		w.dryRun = "All"
		return nil
	}
	switch namedPath(value.Type) {
	case ctrlClientPkg + ".FieldOwner":
		if value.Value == nil {
			return unresolved
		}
		w.owner = constant.StringVal(value.Value)
		return nil
	case ctrlClientPkg + ".PropagationPolicy":
		if value.Value == nil {
			return unresolved
		}
		w.propagationPolicy = constant.StringVal(value.Value)
		return nil
	}
	if address, ok := expr.(*ast.UnaryExpr); ok {
		expr = address.X
	}
	fields, ok := literalFields(expr)
	if !ok {
		return unresolved
	}
	switch namedPath(value.Type) {
	case ctrlClientPkg + ".Preconditions":
		preconditions, err := c.preconditions(expr)
		if err != nil {
			return err
		}
		w.deletePreconditions = preconditions
		return nil
	case ctrlClientPkg + ".DeleteOptions":
		for key, field := range fields {
			switch key {
			case "Preconditions":
				preconditions, err := c.preconditions(field)
				if err != nil {
					return err
				}
				w.deletePreconditions = preconditions
			case "PropagationPolicy":
				policy := c.info.Types[field].Value
				if policy == nil {
					return unresolved
				}
				w.propagationPolicy = constant.StringVal(policy)
			default:
				return unresolved
			}
		}
		return nil
	case "k8s.io/apimachinery/pkg/apis/meta/v1.CreateOptions", "k8s.io/apimachinery/pkg/apis/meta/v1.UpdateOptions":
		for key, field := range fields {
			switch key {
			case "FieldManager":
				owner := c.info.Types[field].Value
				if owner == nil {
					return unresolved
				}
				w.owner = constant.StringVal(owner)
			case "DryRun":
				list, ok := field.(*ast.CompositeLit)
				if !ok || len(list.Elts) != 1 {
					return unresolved
				}
				mode := c.info.Types[list.Elts[0]].Value
				if mode == nil || constant.StringVal(mode) != "All" {
					return unresolved
				}
				w.dryRun = "All"
			default:
				return unresolved
			}
		}
		return nil
	}
	return unresolved
}
