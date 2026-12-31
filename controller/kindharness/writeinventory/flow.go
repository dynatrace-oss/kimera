package writeinventory

import (
	"fmt"
	"go/ast"
	"go/types"
	"slices"
)

const (
	restPkg        = "k8s.io/client-go/rest"
	ctrlPkg        = "sigs.k8s.io/controller-runtime"
	ctrlClientPkg  = ctrlPkg + "/pkg/client"
	ctrlManagerPkg = ctrlPkg + "/pkg/manager"
	typedPrefix    = "k8s.io/client-go/kubernetes/typed/"
	typedCorePkg   = typedPrefix + "core/v1"
	operatorPath   = modulePath + "/cmd/operator"
	optionsFunc    = "managerOptions"
)

// configFlow lists, per operator function, the only callees that may receive a rest.Config.
var configFlow = map[string][]string{
	"run":                    {operatorPath + ".runWithRESTConfig"},
	"runWithRESTConfig":      {operatorPath + ".instrumentRESTConfig", operatorPath + ".newManager", operatorPath + ".configureOperator"},
	"newManager":             {ctrlPkg + ".NewManager"},
	"configureOperator":      {operatorPath + ".newLegacyEventRecorder", operatorPath + ".productionExecutors"},
	"newLegacyEventRecorder": {typedCorePkg + ".NewForConfig"},
	"productionExecutors":    {"k8s.io/client-go/kubernetes.NewForConfig", ctrlClientPkg + ".New"},
}

var activationMethods = []string{
	"AddHealthzCheck", "AddMetricsServerExtraHandler", "AddReadyzCheck", "GetConfig", "GetEventRecorder",
	"GetEventRecorderFor", "GetHTTPClient", "GetWebhookServer", "WebhookManagedBy",
}

// managerKeys closes each options literal of the single manager construction seam.
var managerKeys = map[string][]string{
	"manager":    managerOptionCatalog,
	"Metrics":    nestedOptionCatalog["Metrics"],
	"Cache":      nestedOptionCatalog["Cache"],
	"Client":     nestedOptionCatalog["Client"],
	"Controller": nestedOptionCatalog["Controller"],
}

// walk visits every node with its ancestors, innermost last.
func walk(root ast.Node, visit func(node ast.Node, stack []ast.Node) error) error {
	var stack []ast.Node
	var failure error
	ast.Inspect(root, func(node ast.Node) bool {
		if node == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if failure != nil {
			return false
		}
		if failure = visit(node, stack); failure != nil {
			return false
		}
		stack = append(stack, node)
		return true
	})
	return failure
}

func enclosingFunc(stack []ast.Node) string {
	for _, node := range stack {
		if decl, ok := node.(*ast.FuncDecl); ok {
			return decl.Name.Name
		}
	}
	return ""
}

// objectOf returns the package-level object an identifier or qualified identifier names.
func (c *checked) objectOf(expr ast.Expr) types.Object {
	var ident *ast.Ident
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		ident = e
	case *ast.SelectorExpr:
		ident = e.Sel
	default:
		return nil
	}
	object := c.info.Uses[ident]
	if object == nil || object.Pkg() == nil || object.Parent() != object.Pkg().Scope() {
		return nil
	}
	return object
}

func (c *checked) calleeName(expr ast.Expr) string {
	if object := c.objectOf(expr); object != nil {
		return object.Pkg().Path() + "." + object.Name()
	}
	return ""
}

func namedPath(t types.Type) string {
	if pointer, ok := types.Unalias(t).(*types.Pointer); ok {
		t = pointer.Elem()
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return ""
	}
	return named.Obj().Pkg().Path() + "." + named.Obj().Name()
}

func isConfig(t types.Type) bool {
	switch namedPath(t) {
	case restPkg + ".Config", restPkg + ".ContentConfig", restPkg + ".TLSClientConfig", restPkg + ".ImpersonationConfig":
		return true
	}
	return false
}

// allowedConfigFields are the rest.Config fields the operator may set: the transport wrapper and the client rate limits.
var allowedConfigFields = []string{"WrapTransport", "QPS", "Burst"}

// checkConfigFlow allows a rest.Config only along the reviewed seam and its reviewed field mutations.
func checkConfigFlow(packages []*checked) error {
	loads := 0
	for _, c := range packages {
		for _, file := range c.files {
			err := walk(file, func(node ast.Node, stack []ast.Node) error {
				position := c.position(node.Pos())
				if spec, ok := node.(*ast.TypeSpec); ok {
					if object := c.info.Defs[spec.Name]; object != nil && isConfig(object.Type()) {
						return fmt.Errorf("%s: rest.Config flow: type declaration", position)
					}
				}
				expr, ok := node.(ast.Expr)
				if !ok {
					return nil
				}
				if c.calleeName(expr) == ctrlPkg+".GetConfig" {
					if _, qualified := expr.(*ast.SelectorExpr); qualified {
						loads++
						if c.path != operatorPath || enclosingFunc(stack) != "run" {
							return fmt.Errorf("%s: rest.Config flow: GetConfig outside run", position)
						}
					}
				}
				value, ok := c.info.Types[expr]
				if !ok || !value.IsValue() || !isConfig(value.Type) {
					return nil
				}
				function := enclosingFunc(stack)
				switch parent := stack[len(stack)-1].(type) {
				case *ast.CallExpr:
					if c.path == operatorPath && slices.Contains(parent.Args, expr) && slices.Contains(configFlow[function], c.calleeName(parent.Fun)) {
						return nil
					}
				case *ast.SelectorExpr:
					if c.path == operatorPath && function == "instrumentRESTConfig" && slices.Contains(allowedConfigFields, parent.Sel.Name) {
						return nil
					}
				}
				return fmt.Errorf("%s: rest.Config flow is not allowlisted", position)
			})
			if err != nil {
				return err
			}
		}
	}
	if loads != 1 {
		return fmt.Errorf("rest.Config flow: want one GetConfig seam, got %d", loads)
	}
	return nil
}

// checkActivation requires the single manager seam with no framework-mediated write enabled.
func checkActivation(packages []*checked) error {
	constructors, seams := 0, 0
	for _, c := range packages {
		for _, file := range c.files {
			err := walk(file, func(node ast.Node, stack []ast.Node) error {
				switch n := node.(type) {
				case *ast.SelectorExpr:
					if slices.Contains(activationMethods, n.Sel.Name) && c.info.Selections[n] != nil {
						return fmt.Errorf("%s: framework activation %s", c.position(n.Pos()), n.Sel.Name)
					}
					name := c.calleeName(n)
					if name != ctrlPkg+".NewManager" && name != ctrlManagerPkg+".New" {
						return nil
					}
					constructors++
					call, ok := stack[len(stack)-1].(*ast.CallExpr)
					if !ok || call.Fun != n || len(call.Args) != 2 || c.path != operatorPath {
						return fmt.Errorf("%s: unreviewed manager constructor use", c.position(n.Pos()))
					}
					options, ok := call.Args[1].(*ast.CallExpr)
					if !ok || c.calleeName(options.Fun) != operatorPath+"."+optionsFunc {
						return fmt.Errorf("%s: manager options seam must be a direct %s call", c.position(n.Pos()), optionsFunc)
					}
				case *ast.FuncDecl:
					if c.path == operatorPath && n.Recv == nil && n.Name.Name == optionsFunc {
						seams++
						return c.checkManagerOptions(n)
					}
				case *ast.CallExpr:
					if c.calleeName(n.Fun) == ctrlClientPkg+".New" {
						return c.checkClientOptions(n)
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
	}
	if constructors != 1 || seams != 1 {
		return fmt.Errorf("want one manager constructor and options seam, got %d and %d", constructors, seams)
	}
	return nil
}

func literalFields(expr ast.Expr) (map[string]ast.Expr, bool) {
	literal, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil, false
	}
	fields := map[string]ast.Expr{}
	for _, element := range literal.Elts {
		pair, ok := element.(*ast.KeyValueExpr)
		if !ok {
			return nil, false
		}
		key, ok := pair.Key.(*ast.Ident)
		if !ok {
			return nil, false
		}
		fields[key.Name] = pair.Value
	}
	return fields, true
}

func (c *checked) checkClientOptions(call *ast.CallExpr) error {
	if len(call.Args) != 2 {
		return fmt.Errorf("%s: unresolved client constructor shape", c.position(call.Pos()))
	}
	config, ok := ast.Unparen(call.Args[0]).(*ast.Ident)
	if !ok || config.Name != "restConfig" {
		return fmt.Errorf("%s: client constructor config is not the reviewed restConfig seam", c.position(call.Pos()))
	}
	fields, ok := literalFields(call.Args[1])
	if !ok {
		return fmt.Errorf("%s: unresolved client option literal", c.position(call.Pos()))
	}
	if len(fields) != 1 || fields["Scheme"] == nil {
		return fmt.Errorf("%s: client constructor options must contain exactly Scheme", c.position(call.Pos()))
	}
	scheme, ok := ast.Unparen(fields["Scheme"]).(*ast.CallExpr)
	if !ok || len(scheme.Args) != 0 {
		return fmt.Errorf("%s: client constructor scheme is not mgr.GetScheme()", c.position(call.Pos()))
	}
	selector, ok := ast.Unparen(scheme.Fun).(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "GetScheme" {
		return fmt.Errorf("%s: client constructor scheme is not mgr.GetScheme()", c.position(call.Pos()))
	}
	if receiver, ok := ast.Unparen(selector.X).(*ast.Ident); !ok || receiver.Name != "mgr" {
		return fmt.Errorf("%s: client constructor scheme is not mgr.GetScheme()", c.position(call.Pos()))
	}
	return nil
}

func (c *checked) checkManagerOptions(decl *ast.FuncDecl) error {
	position := c.position(decl.Pos())
	var result ast.Expr
	if len(decl.Body.List) == 1 {
		if statement, ok := decl.Body.List[0].(*ast.ReturnStmt); ok && len(statement.Results) == 1 {
			result = statement.Results[0]
		}
	}
	fields, ok := literalFields(result)
	if !ok {
		return fmt.Errorf("%s: manager options seam must return one composite literal", position)
	}
	nested := map[string]map[string]ast.Expr{"manager": fields}
	for _, name := range []string{"Metrics", "Cache", "Client", "Controller"} {
		if value, present := fields[name]; present {
			if nested[name], ok = literalFields(value); !ok {
				return fmt.Errorf("%s: manager option %s must be a literal", position, name)
			}
		}
	}
	for scope, values := range nested {
		for key := range values {
			if !slices.Contains(managerKeys[scope], key) {
				return fmt.Errorf("%s: unreviewed %s option %s", position, scope, key)
			}
		}
	}
	for _, value := range []ast.Expr{fields["HealthProbeBindAddress"], nested["Metrics"]["BindAddress"], nested["Metrics"]["SecureServing"], nested["Cache"]["ReaderFailOnMissingInformer"]} {
		if value != nil && c.info.Types[value].Value == nil {
			return fmt.Errorf("%s: manager option must be constant", position)
		}
	}
	return nil
}
