package writeinventory

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
)

const breakerDir = "internal/apibreaker/"

// externalImports is the reviewed direct external import closure of the operator.
var externalImports = []string{
	"github.com/prometheus/client_golang/prometheus",
	"k8s.io/api/authorization/v1",
	"k8s.io/api/batch/v1",
	"k8s.io/api/coordination/v1",
	"k8s.io/api/core/v1",
	"k8s.io/apimachinery/pkg/api/equality",
	"k8s.io/apimachinery/pkg/api/errors",
	"k8s.io/apimachinery/pkg/api/resource",
	"k8s.io/apimachinery/pkg/apis/meta/v1",
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured",
	"k8s.io/apimachinery/pkg/runtime",
	"k8s.io/apimachinery/pkg/runtime/schema",
	"k8s.io/apimachinery/pkg/types",
	"k8s.io/apimachinery/pkg/util/validation",
	"k8s.io/apimachinery/pkg/watch",
	"k8s.io/client-go/kubernetes",
	"k8s.io/client-go/kubernetes/scheme",
	"k8s.io/client-go/kubernetes/typed/core/v1",
	"k8s.io/client-go/rest",
	"k8s.io/client-go/tools/events",
	"k8s.io/client-go/tools/record",
	"k8s.io/client-go/util/retry",
	"sigs.k8s.io/controller-runtime",
	"sigs.k8s.io/controller-runtime/pkg/cache",
	"sigs.k8s.io/controller-runtime/pkg/client",
	"sigs.k8s.io/controller-runtime/pkg/controller",
	"sigs.k8s.io/controller-runtime/pkg/handler",
	"sigs.k8s.io/controller-runtime/pkg/manager",
	"sigs.k8s.io/controller-runtime/pkg/metrics",
	"sigs.k8s.io/controller-runtime/pkg/metrics/server",
	"sigs.k8s.io/controller-runtime/pkg/reconcile",
}

// reviewedConditionalImports may appear only for cataloged activation fixtures or implementations.
var reviewedConditionalImports = []string{
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters",
}

var prohibitedImports = []string{
	"C", "expvar", "log/syslog", "net/http/cgi", "net/http/fcgi", "net/http/httptest", "net/http/httputil", "net/http/pprof",
	"net/rpc", "net/rpc/jsonrpc", "net/smtp", "net/textproto", "os/exec", "plugin", "reflect", "syscall", "unsafe",
	"golang.org/x/sys/unix", "k8s.io/client-go/transport",
}

var prohibitedDirectives = []string{
	"//go:cgo_", "//go:linkname", "//go:noescape", "//go:noinline", "//go:norace", "//go:nosplit",
	"//go:uintptrescapes", "//go:uintptrkeepalive", "//export ",
}

// allowedSelectors closes these packages: any other selector fails.
var allowedSelectors = map[string][]string{
	"net":                           {"Error"},
	"k8s.io/client-go/rest":         {"Config"},
	"k8s.io/client-go/tools/events": {"EventRecorder"},
	"k8s.io/client-go/tools/record": {"EventBroadcaster", "EventRecorder", "NewBroadcaster", "NewEventRecorderAdapter"},
}

var deniedSelectors = map[string][]string{
	"crypto/tls":                     {"Client", "Conn", "Dial", "DialWithDialer", "Dialer", "Listen", "NewListener", "Server"},
	"os":                             {"Clearenv", "NewFile", "Setenv", "StartProcess", "Unsetenv"},
	"flag":                           {"CommandLine", "Parse", "Set"},
	"sigs.k8s.io/controller-runtime": {"CreateOrPatch", "CreateOrUpdate", "GetConfigOrDie", "NewWebhookManagedBy", "NewWebhookServer", "RegisterFlags"},
	"sigs.k8s.io/controller-runtime/pkg/client": {"NewDryRunClient", "NewNamespacedClient", "NewWithWatch", "WithFieldOwner", "WithFieldValidation", "WithSubResource"},
}

var deniedMethods = []string{
	"Accept", "AcceptTCP", "AcceptUnix", "Dial", "DialContext", "DialIP", "DialTCP", "DialUDP", "DialUnix", "File",
	"Handle", "HandleFunc", "Listen", "ListenAndServe", "ListenAndServeTLS", "ListenPacket", "LookupAddr", "LookupCNAME",
	"LookupHost", "LookupIP", "LookupIPAddr", "LookupMX", "LookupNS", "LookupNetIP", "LookupPort", "LookupSRV", "LookupTXT",
	"NetConn", "RegisterFlags", "Serve", "ServeHTTP", "ServeTLS", "SyscallConn", "TransportConfig", "Wrap",
}

type parsedFile struct {
	name    string
	file    *ast.File
	imports map[string]string // local name to import path
}

func parseFiles(fset *token.FileSet, t *tree, names []string) ([]parsedFile, error) {
	var parsed []parsedFile
	for _, name := range names {
		file, err := parser.ParseFile(fset, name, t.files[name], parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		imports := map[string]string{}
		for _, spec := range file.Imports {
			target, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", name, err)
			}
			local := localName(target)
			if spec.Name != nil {
				local = spec.Name.Name
			}
			if local == "." {
				return nil, fmt.Errorf("%s: dot import of %q", name, target)
			}
			if local == "_" {
				local = "_ " + target
			}
			imports[local] = target
		}
		parsed = append(parsed, parsedFile{name: name, file: file, imports: imports})
	}
	return parsed, nil
}

// localName is the conventional qualifier of an import path.
func localName(target string) string {
	if target == "sigs.k8s.io/controller-runtime" {
		return "controllerruntime"
	}
	if base := path.Base(target); !isVersion(base) {
		return base
	}
	return path.Base(path.Dir(target))
}

func isVersion(element string) bool {
	return len(element) > 1 && element[0] == 'v' && element[1] >= '0' && element[1] <= '9'
}

// checkClosure rejects prohibited inputs and requires the exact external import list.
func checkClosure(t *tree) (ImportClosure, error) {
	for _, name := range t.names() {
		if !strings.HasSuffix(name, ".go") {
			return ImportClosure{}, fmt.Errorf("prohibited production input %s", name)
		}
	}
	fset := token.NewFileSet()
	files, err := parseFiles(fset, t, t.names())
	if err != nil {
		return ImportClosure{}, err
	}
	external := map[string]bool{}
	for _, f := range files {
		for _, target := range f.imports {
			if slices.Contains(prohibitedImports, target) {
				return ImportClosure{}, fmt.Errorf("%s: prohibited import %q", f.name, target)
			}
			first, _, _ := strings.Cut(target, "/")
			if strings.Contains(first, ".") && !strings.HasPrefix(target, modulePath+"/") {
				external[target] = true
			}
		}
		if err := checkConstructs(fset, f); err != nil {
			return ImportClosure{}, err
		}
	}
	allowed := append(slices.Clone(externalImports), reviewedConditionalImports...)
	for target := range external {
		if !slices.Contains(allowed, target) {
			return ImportClosure{}, fmt.Errorf("external import closure rejects %q", target)
		}
	}
	got := slices.Sorted(maps.Keys(external))
	return ImportClosure{SchemaVersion: "kimera-kindharness/external-import-closure/v1", ImportCount: len(got), Imports: got}, nil
}

func checkConstructs(fset *token.FileSet, f parsedFile) error {
	for _, group := range f.file.Comments {
		for _, comment := range group.List {
			for _, directive := range prohibitedDirectives {
				if strings.HasPrefix(comment.Text, directive) {
					return fmt.Errorf("%s: prohibited compiler directive %q", f.name, comment.Text)
				}
			}
		}
	}
	return walk(f.file, func(node ast.Node, stack []ast.Node) error {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok {
			return nil
		}
		name := selector.Sel.Name
		qualifier, isIdent := selector.X.(*ast.Ident)
		if isIdent && qualifier.Obj == nil && f.imports[qualifier.Name] != "" {
			target := f.imports[qualifier.Name]
			allowed, closed := allowedSelectors[target]
			if target == "net/http" {
				// HTTP status constants carry no composition authority.
				if strings.HasPrefix(name, "Status") {
					return nil
				}
				// The breaker forwards constructed requests, so it may name their types.
				if strings.HasPrefix(f.name, breakerDir) && slices.Contains([]string{"Request", "Response", "RoundTripper"}, name) {
					return nil
				}
				// The sole non-breaker RoundTripper reference is the reviewed WrapTransport seam.
				if f.name == "cmd/operator/main.go" && name == "RoundTripper" && enclosingFunc(stack) == "instrumentRESTConfig" {
					return nil
				}
				// DefaultTransport exists only inside the digest-bound exemption.
				if name == "DefaultTransport" && f.name == exemptFile {
					if line := fset.Position(selector.Pos()).Line; line >= exemptFirst && line <= exemptLast {
						return nil
					}
				}
				return fmt.Errorf("%s: prohibited construct %s.%s", fset.Position(selector.Pos()), localName(target), name)
			}
			if (closed && !slices.Contains(allowed, name)) || slices.Contains(deniedSelectors[target], name) {
				return fmt.Errorf("%s: prohibited construct %s.%s", fset.Position(selector.Pos()), localName(target), name)
			}
			return nil
		}
		if slices.Contains(deniedMethods, name) {
			return fmt.Errorf("%s: prohibited construct .%s", fset.Position(selector.Pos()), name)
		}
		return nil
	})
}
