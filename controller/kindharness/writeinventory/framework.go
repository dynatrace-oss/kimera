package writeinventory

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/printer"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

// ZeroCandidateProof binds a zero-use activation claim to the census file set.
type ZeroCandidateProof struct {
	ProofState          string `json:"proofState"`
	ImportCount         int    `json:"importCount"`
	ConstructorCount    int    `json:"constructorCount"`
	UseCount            int    `json:"useCount"`
	CandidateCount      int    `json:"candidateCount"`
	ScannedFileCount    int    `json:"scannedFileCount"`
	CensusFileSetDigest string `json:"censusFileSetDigest"`
}

// ConditionalWrite is one object-write shape a framework activation would add.
type ConditionalWrite struct {
	Verb                string `json:"verb"`
	APIGroup            string `json:"apiGroup"`
	Resource            string `json:"resource"`
	Subresource         string `json:"subresource"`
	Scope               string `json:"scope"`
	DryRun              string `json:"dryRun"`
	PatchType           string `json:"patchType"`
	FieldOwner          string `json:"fieldOwner"`
	DeletePreconditions string `json:"deletePreconditions"`
	PropagationPolicy   string `json:"propagationPolicy"`
	PersistenceFamily   string `json:"persistenceFamily"`
	Instance            string `json:"instance"`
	InvolvedObject      string `json:"involvedObject"`
}

// FrameworkEntry is one cataloged framework activation class.
type FrameworkEntry struct {
	Class                     string              `json:"class"`
	FrameworkModule           string              `json:"frameworkModule"`
	FrameworkVersion          string              `json:"frameworkVersion"`
	ActivationCondition       string              `json:"activationCondition"`
	State                     string              `json:"state"`
	Disposition               string              `json:"disposition"`
	Writes                    []ConditionalWrite  `json:"writes"`
	WireOptions               map[string]string   `json:"wireOptions"`
	SourceEvidence            []string            `json:"sourceEvidence"`
	MeasurementActivationRule string              `json:"measurementActivationRule"`
	ZeroCandidateProof        *ZeroCandidateProof `json:"zeroCandidateProof,omitempty"`
}

// ConfigField is one effective framework configuration leaf.
type ConfigField struct {
	Path       string `json:"path"`
	Provenance string `json:"provenance"`
	Value      any    `json:"value"`
	Class      string `json:"class"`
}

// SchemeProjection binds local scheme registration inputs.
type SchemeProjection struct {
	Registrations []string          `json:"registrations"`
	FileSHA256    map[string]string `json:"fileSHA256"`
}

// FrameworkConfigurationProjection is the digest input for framework behavior.
type FrameworkConfigurationProjection struct {
	SchemaVersion      string           `json:"schemaVersion"`
	ManagerOptionCount int              `json:"managerOptionCount"`
	Fields             []ConfigField    `json:"fields"`
	Scheme             SchemeProjection `json:"scheme"`
	Runnables          []string         `json:"runnables"`
}

var managerOptionCatalog = []string{
	"Scheme", "MapperProvider", "Cache", "NewCache", "Client", "NewClient", "Logger",
	"LeaderElection", "LeaderElectionResourceLock", "LeaderElectionNamespace", "LeaderElectionID",
	"LeaderElectionConfig", "LeaderElectionReleaseOnCancel", "LeaderElectionLabels", "LeaderElectionResourceLockInterface",
	"LeaseDuration", "RenewDeadline", "RetryPeriod", "Metrics", "HealthProbeBindAddress", "ReadinessEndpointName",
	"LivenessEndpointName", "PprofBindAddress", "WebhookServer", "BaseContext", "EventBroadcaster",
	"GracefulShutdownTimeout", "Controller",
}

var nestedOptionCatalog = map[string][]string{
	"Metrics": {
		"SecureServing", "BindAddress", "ExtraHandlers", "FilterProvider", "CertDir", "CertName", "KeyName", "TLSOpts", "ListenConfig",
	},
	"Cache": {
		"HTTPClient", "Scheme", "Mapper", "SyncPeriod", "ReaderFailOnMissingInformer", "DefaultNamespaces", "DefaultLabelSelector", "DefaultFieldSelector",
		"DefaultTransform", "DefaultWatchErrorHandler", "DefaultUnsafeDisableDeepCopy", "DefaultEnableWatchBookmarks", "ByObject", "NewInformer",
	},
	"Client":       {"HTTPClient", "Scheme", "Mapper", "Cache", "DryRun", "FieldOwner", "FieldValidation"},
	"Client.Cache": {"Reader", "DisableFor", "Unstructured"},
	"Controller": {
		"SkipNameValidation", "GroupKindConcurrency", "MaxConcurrentReconciles", "CacheSyncTimeout", "RecoverPanic",
		"NeedLeaderElection", "EnableWarmup", "UsePriorityQueue", "Logger", "ReconciliationTimeout",
	},
}

func sortedExported(fields []string) []string {
	out := slices.Clone(fields)
	slices.Sort(out)
	return out
}

func exportedStructFields(path, typeName string) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse framework catalog %s: %w", path, err)
	}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, item := range gen.Specs {
			spec, ok := item.(*ast.TypeSpec)
			if !ok || spec.Name.Name != typeName {
				continue
			}
			st, ok := spec.Type.(*ast.StructType)
			if !ok {
				return nil, fmt.Errorf("%s.%s is not a struct", path, typeName)
			}
			var fields []string
			for _, field := range st.Fields.List {
				for _, name := range field.Names {
					if name.IsExported() {
						fields = append(fields, name.Name)
					}
				}
			}
			return sortedExported(fields), nil
		}
	}
	return nil, fmt.Errorf("%s lacks type %s", path, typeName)
}

// checkFrameworkModuleCatalog compares the effective framework field sets with the catalog.
func checkFrameworkModuleCatalog(moduleDir string) error {
	type spec struct {
		file, typeName string
		want           []string
	}
	specs := []spec{
		{"pkg/manager/manager.go", "Options", managerOptionCatalog},
		{"pkg/metrics/server/server.go", "Options", nestedOptionCatalog["Metrics"]},
		{"pkg/cache/cache.go", "Options", nestedOptionCatalog["Cache"]},
		{"pkg/client/client.go", "Options", nestedOptionCatalog["Client"]},
		{"pkg/client/client.go", "CacheOptions", nestedOptionCatalog["Client.Cache"]},
		{"pkg/config/controller.go", "Controller", nestedOptionCatalog["Controller"]},
	}
	for _, spec := range specs {
		got, err := exportedStructFields(filepath.Join(moduleDir, filepath.FromSlash(spec.file)), spec.typeName)
		if err != nil {
			return err
		}
		if !slices.Equal(got, sortedExported(spec.want)) {
			return fmt.Errorf("framework catalog %s.%s fields %v, want %v", spec.file, spec.typeName, got, sortedExported(spec.want))
		}
	}
	return nil
}

func printExpr(fset *token.FileSet, expr ast.Expr) string {
	var out strings.Builder
	if err := printer.Fprint(&out, fset, expr); err != nil {
		return "<unprintable>"
	}
	return out.String()
}

type optionLiterals struct {
	manager, metrics, cache, client, clientCache, controller map[string]ast.Expr
}

func managerOptionLiterals(c *checked, decl *ast.FuncDecl) (optionLiterals, error) {
	position := c.position(decl.Pos())
	var result ast.Expr
	if len(decl.Body.List) == 1 {
		if statement, ok := decl.Body.List[0].(*ast.ReturnStmt); ok && len(statement.Results) == 1 {
			result = statement.Results[0]
		}
	}
	fields, ok := literalFields(result)
	if !ok {
		return optionLiterals{}, fmt.Errorf("%s: manager options seam must return one composite literal", position)
	}
	out := optionLiterals{manager: fields, metrics: map[string]ast.Expr{}, cache: map[string]ast.Expr{}, client: map[string]ast.Expr{}, clientCache: map[string]ast.Expr{}, controller: map[string]ast.Expr{}}
	for key := range fields {
		if !slices.Contains(managerOptionCatalog, key) {
			return out, fmt.Errorf("%s: unreviewed manager option %s", position, key)
		}
	}
	nested := []struct {
		key    string
		target *map[string]ast.Expr
	}{
		{"Metrics", &out.metrics}, {"Cache", &out.cache}, {"Client", &out.client}, {"Controller", &out.controller},
	}
	for _, item := range nested {
		value, present := fields[item.key]
		if !present {
			continue
		}
		literal, ok := literalFields(value)
		if !ok {
			return out, fmt.Errorf("%s: manager option %s must be a literal", position, item.key)
		}
		*item.target = literal
		for key := range literal {
			if !slices.Contains(nestedOptionCatalog[item.key], key) {
				return out, fmt.Errorf("%s: unreviewed %s option %s", position, item.key, key)
			}
		}
	}
	if value, present := out.client["Cache"]; present {
		literal, ok := literalFields(value)
		if !ok {
			return out, fmt.Errorf("%s: manager option Client.Cache must be a literal", position)
		}
		out.clientCache = literal
		for key := range literal {
			if !slices.Contains(nestedOptionCatalog["Client.Cache"], key) {
				return out, fmt.Errorf("%s: unreviewed Client.Cache option %s", position, key)
			}
		}
	}
	return out, nil
}

func findManagerOptions(packages []*checked) (*checked, *ast.FuncDecl, error) {
	var foundC *checked
	var found *ast.FuncDecl
	count := 0
	for _, c := range packages {
		if c.path != operatorPath {
			continue
		}
		for _, file := range c.files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if ok && fn.Recv == nil && fn.Name.Name == optionsFunc {
					foundC, found, count = c, fn, count+1
				}
			}
		}
	}
	if count != 1 || found == nil {
		return nil, nil, fmt.Errorf("want one manager options seam, got %d", count)
	}
	return foundC, found, nil
}

func nilOrZero(expr ast.Expr) bool {
	switch typed := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return typed.Name == "nil"
	case *ast.CompositeLit:
		return len(typed.Elts) == 0
	}
	return false
}

func validateInjectionOptions(literals optionLiterals, position fmt.Stringer) error {
	catalog := map[string]string{
		"MapperProvider": "manager", "NewCache": "manager", "NewClient": "manager", "Logger": "manager",
		"LeaderElectionConfig": "manager", "LeaderElectionResourceLockInterface": "manager", "WebhookServer": "manager",
		"BaseContext": "manager", "EventBroadcaster": "manager",
	}
	for key, scope := range catalog {
		if expr, present := literals.manager[key]; present && !nilOrZero(expr) {
			return fmt.Errorf("%s: manager option %s is an unsupported injection", position, key)
		}
		_ = scope
	}
	for key, expr := range literals.metrics {
		switch key {
		case "ExtraHandlers", "TLSOpts", "ListenConfig":
			if !nilOrZero(expr) {
				return fmt.Errorf("%s: Metrics option %s is an unsupported injection", position, key)
			}
		}
	}
	for key, expr := range literals.cache {
		switch key {
		case "HTTPClient", "Scheme", "Mapper", "NewInformer", "DefaultTransform", "DefaultWatchErrorHandler":
			if !nilOrZero(expr) {
				return fmt.Errorf("%s: Cache option %s is an unsupported injection", position, key)
			}
		}
	}
	for key, expr := range literals.client {
		switch key {
		case "HTTPClient", "Scheme", "Mapper":
			if !nilOrZero(expr) {
				return fmt.Errorf("%s: Client option %s is an unsupported injection", position, key)
			}
		}
	}
	for key, expr := range literals.clientCache {
		if key == "Reader" && !nilOrZero(expr) {
			return fmt.Errorf("%s: Client.Cache option Reader is an unsupported injection", position)
		}
	}
	if expr, present := literals.controller["Logger"]; present && !nilOrZero(expr) {
		return fmt.Errorf("%s: Controller option Logger is an unsupported injection", position)
	}
	return nil
}

type configDefault struct {
	class      string
	provenance string
	value      any
}

func frameworkDefaults() map[string]configDefault {
	nilDefault := func(class string) configDefault { return configDefault{class, "zero", nil} }
	zeroDefault := func(class string) configDefault { return configDefault{class, "zero", ""} }
	falseDefault := func(class string) configDefault { return configDefault{class, "zero", false} }
	out := map[string]configDefault{
		"Scheme":                     {class: "write-shape", provenance: "zero", value: nil},
		"MapperProvider":             nilDefault("injection"),
		"NewCache":                   nilDefault("injection"),
		"NewClient":                  nilDefault("injection"),
		"Logger":                     {class: "injection", provenance: "default", value: "sigs.k8s.io/controller-runtime/pkg/log.Log"},
		"LeaderElection":             falseDefault("leader-election"),
		"LeaderElectionResourceLock": {class: "leader-election", provenance: "default", value: "leases"},
		"LeaderElectionNamespace":    zeroDefault("leader-election"), "LeaderElectionID": zeroDefault("leader-election"),
		"LeaderElectionConfig": nilDefault("injection"), "LeaderElectionReleaseOnCancel": falseDefault("leader-election"),
		"LeaderElectionLabels": nilDefault("leader-election"), "LeaderElectionResourceLockInterface": nilDefault("injection"),
		"LeaseDuration":           {class: "leader-election", provenance: "default", value: 15000000000},
		"RenewDeadline":           {class: "leader-election", provenance: "default", value: 10000000000},
		"RetryPeriod":             {class: "leader-election", provenance: "default", value: 2000000000},
		"HealthProbeBindAddress":  zeroDefault("local-serving"),
		"ReadinessEndpointName":   {class: "local-serving", provenance: "default", value: "/readyz"},
		"LivenessEndpointName":    {class: "local-serving", provenance: "default", value: "/healthz"},
		"PprofBindAddress":        zeroDefault("local-serving"),
		"WebhookServer":           {class: "injection", provenance: "default", value: "webhook.NewServer(webhook.Options{})"},
		"BaseContext":             {class: "injection", provenance: "default", value: "manager.defaultBaseContext"},
		"EventBroadcaster":        {class: "injection", provenance: "default", value: "manager.default-event-broadcasters"},
		"GracefulShutdownTimeout": {class: "shutdown", provenance: "default", value: 30000000000},
	}
	for _, key := range nestedOptionCatalog["Metrics"] {
		out["Metrics."+key] = nilDefault("metrics")
	}
	out["Metrics.BindAddress"] = configDefault{"metrics", "default", ":8080"}
	out["Metrics.SecureServing"] = falseDefault("metrics")
	out["Metrics.CertDir"] = configDefault{"metrics", "default", "os.TempDir()/k8s-metrics-server/serving-certs"}
	out["Metrics.CertName"] = configDefault{"metrics", "default", "tls.crt"}
	out["Metrics.KeyName"] = configDefault{"metrics", "default", "tls.key"}
	for _, key := range nestedOptionCatalog["Cache"] {
		out["Cache."+key] = nilDefault("cache")
	}
	out["Cache.ReaderFailOnMissingInformer"] = falseDefault("cache")
	out["Cache.SyncPeriod"] = configDefault{"cache", "default", 36000000000000}
	out["Cache.DefaultEnableWatchBookmarks"] = configDefault{"cache", "default", true}
	for _, key := range nestedOptionCatalog["Client"] {
		out["Client."+key] = nilDefault("client-wire")
	}
	out["Client.DryRun"] = nilDefault("client-wire")
	out["Client.FieldOwner"] = zeroDefault("client-wire")
	out["Client.FieldValidation"] = zeroDefault("client-wire")
	for _, key := range nestedOptionCatalog["Client.Cache"] {
		out["Client.Cache."+key] = nilDefault("client-cache")
	}
	out["Client.Cache.Unstructured"] = falseDefault("client-cache")
	for _, key := range nestedOptionCatalog["Controller"] {
		out["Controller."+key] = nilDefault("controller-execution")
	}
	out["Controller.SkipNameValidation"] = configDefault{"controller-execution", "default", false}
	out["Controller.MaxConcurrentReconciles"] = configDefault{"controller-execution", "default", 1}
	out["Controller.CacheSyncTimeout"] = configDefault{"controller-execution", "default", 120000000000}
	out["Controller.RecoverPanic"] = configDefault{"controller-execution", "default", true}
	out["Controller.NeedLeaderElection"] = configDefault{"controller-execution", "default", true}
	out["Controller.EnableWarmup"] = configDefault{"controller-execution", "default", false}
	out["Controller.UsePriorityQueue"] = configDefault{"controller-execution", "default", true}
	out["Controller.Logger"] = configDefault{"controller-execution", "default", "manager-logger"}
	out["Controller.ReconciliationTimeout"] = configDefault{"controller-execution", "zero", 0}
	return out
}

func lookupOption(literals optionLiterals, path string) (ast.Expr, bool) {
	parts := strings.Split(path, ".")
	if len(parts) == 1 {
		value, ok := literals.manager[path]
		return value, ok
	}
	switch parts[0] {
	case "Metrics":
		value, ok := literals.metrics[parts[1]]
		return value, ok
	case "Cache":
		value, ok := literals.cache[parts[1]]
		return value, ok
	case "Client":
		if len(parts) == 3 && parts[1] == "Cache" {
			value, ok := literals.clientCache[parts[2]]
			return value, ok
		}
		if len(parts) == 2 {
			value, ok := literals.client[parts[1]]
			return value, ok
		}
	case "Controller":
		value, ok := literals.controller[parts[1]]
		return value, ok
	}
	return nil, false
}

func constantValue(c *checked, expr ast.Expr) (any, bool) {
	value := c.info.Types[expr].Value
	if value == nil {
		return nil, false
	}
	switch value.Kind() {
	case constant.Bool:
		return constant.BoolVal(value), true
	case constant.String:
		return constant.StringVal(value), true
	case constant.Int:
		out, exact := constant.Int64Val(value)
		return out, exact
	}
	return nil, false
}

func semanticOptionValue(c *checked, path string, expr ast.Expr) (any, error) {
	if ident, ok := ast.Unparen(expr).(*ast.Ident); ok && ident.Name == "nil" {
		return nil, nil
	}
	if path == "Scheme" {
		if ident, ok := ast.Unparen(expr).(*ast.Ident); ok && ident.Name == "scheme" {
			return map[string]any{"expression": "scheme"}, nil
		}
		return nil, fmt.Errorf("%s: manager option Scheme is unresolved", c.position(expr.Pos()))
	}
	if path == "Cache.DefaultNamespaces" {
		return defaultNamespacesValue(c, expr)
	}
	if path == "Metrics.FilterProvider" {
		if selector, ok := ast.Unparen(expr).(*ast.SelectorExpr); ok && c.calleeName(selector) == ctrlPkg+"/pkg/metrics/filters.WithAuthenticationAndAuthorization" {
			return map[string]any{"package": ctrlPkg + "/pkg/metrics/filters", "name": "WithAuthenticationAndAuthorization"}, nil
		}
		return nil, fmt.Errorf("%s: Metrics option FilterProvider is unknown", c.position(expr.Pos()))
	}
	if value, ok := constantValue(c, expr); ok {
		return value, nil
	}
	if literal, ok := ast.Unparen(expr).(*ast.CompositeLit); ok && len(literal.Elts) == 0 {
		return "zero", nil
	}
	return nil, fmt.Errorf("%s: manager option %s must be constant or cataloged", c.position(expr.Pos()), path)
}

func defaultNamespacesValue(c *checked, expr ast.Expr) (any, error) {
	literal, ok := ast.Unparen(expr).(*ast.CompositeLit)
	if !ok || len(literal.Elts) != 1 {
		return nil, fmt.Errorf("%s: Cache.DefaultNamespaces must have exactly one namespace", c.position(expr.Pos()))
	}
	pair, ok := literal.Elts[0].(*ast.KeyValueExpr)
	if !ok {
		return nil, fmt.Errorf("%s: Cache.DefaultNamespaces must be keyed", c.position(expr.Pos()))
	}
	key, ok := pair.Key.(*ast.Ident)
	if !ok || key.Name != "operatorNamespace" {
		return nil, fmt.Errorf("%s: Cache.DefaultNamespaces key must be operatorNamespace", c.position(expr.Pos()))
	}
	value, ok := ast.Unparen(pair.Value).(*ast.CompositeLit)
	if !ok || len(value.Elts) != 0 {
		return nil, fmt.Errorf("%s: Cache.DefaultNamespaces value must be empty", c.position(expr.Pos()))
	}
	return map[string]any{"expression": printExpr(c.fset, expr), "key": "operatorNamespace", "value": map[string]any{}}, nil
}

func frameworkConfiguration(c *checked, literals optionLiterals) (FrameworkConfigurationProjection, bool, bool, error) {
	position := c.fset.Position
	if err := validateInjectionOptions(literals, stringerFunc(func() string { return position(c.files[0].Pos()).String() })); err != nil {
		return FrameworkConfigurationProjection{}, false, false, err
	}
	defaults := frameworkDefaults()
	paths := make([]string, 0, len(defaults))
	for path := range defaults {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	fields := []ConfigField{}
	for _, path := range paths {
		classified := defaults[path]
		value, provenance := classified.value, classified.provenance
		if expr, present := lookupOption(literals, path); present {
			resolved, err := semanticOptionValue(c, path, expr)
			if err != nil {
				return FrameworkConfigurationProjection{}, false, false, err
			}
			value, provenance = resolved, "explicit"
			if path == "Scheme" || path == "Cache.DefaultNamespaces" {
				provenance = "symbolic"
			}
		}
		fields = append(fields, ConfigField{Path: path, Provenance: provenance, Value: value, Class: classified.class})
	}
	leader, _ := lookupOption(literals, "LeaderElection")
	leaderActive := false
	if leader != nil {
		if value, ok := constantValue(c, leader); ok && value == true {
			leaderActive = true
		}
	}
	filter, filterPresent := lookupOption(literals, "Metrics.FilterProvider")
	metricsAuthActive := filterPresent && filter != nil && !nilOrZero(filter)
	if leaderActive {
		for _, path := range []string{"LeaderElectionNamespace", "LeaderElectionID"} {
			expr, present := lookupOption(literals, path)
			value, ok := constantValue(c, expr)
			text, isText := value.(string)
			if !present || !ok || !isText || text == "" {
				return FrameworkConfigurationProjection{}, false, false, fmt.Errorf("%s: active LeaderElection requires constant nonempty %s", c.position(c.files[0].Pos()), path)
			}
		}
		if expr, present := lookupOption(literals, "LeaderElectionResourceLock"); present {
			value, ok := constantValue(c, expr)
			if ok && value != "" && value != "leases" {
				return FrameworkConfigurationProjection{}, false, false, fmt.Errorf("%s: LeaderElectionResourceLock must be leases", c.position(expr.Pos()))
			}
		}
	}
	return FrameworkConfigurationProjection{SchemaVersion: "kimera-kindharness/framework-configuration/v1", ManagerOptionCount: len(managerOptionCatalog), Fields: fields}, leaderActive, metricsAuthActive, nil
}

type stringerFunc func() string

func (f stringerFunc) String() string { return f() }

func schemeProjection(t *tree) (SchemeProjection, error) {
	fset := token.NewFileSet()
	files, err := parseFiles(fset, t, t.names())
	if err != nil {
		return SchemeProjection{}, err
	}
	var schemeFile *parsedFile
	registrations := []string{}
	seen := map[string]bool{}
	for index := range files {
		file := &files[index]
		if file.name == "cmd/operator/scheme.go" {
			schemeFile = file
			continue
		}
		allowedRegistrationFile := strings.HasPrefix(file.name, "api/") && strings.HasSuffix(file.name, "/groupversion_info.go")
		var scanErr error
		ast.Inspect(file.file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok || allowedRegistrationFile {
				return true
			}
			if slices.Contains([]string{"AddToScheme", "AddKnownTypes", "AddUnversionedTypes", "AddToGroupVersion", "NewSchemeBuilder"}, selector.Sel.Name) {
				scanErr = fmt.Errorf("%s:%d: scheme mutation outside buildScheme", file.name, fset.Position(selector.Pos()).Line)
				return false
			}
			return true
		})
		if scanErr != nil {
			return SchemeProjection{}, scanErr
		}
	}
	if schemeFile == nil {
		return SchemeProjection{}, fmt.Errorf("scheme registration input cmd/operator/scheme.go missing")
	}
	var build *ast.FuncDecl
	for _, decl := range schemeFile.file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "buildScheme" {
			if build != nil {
				return SchemeProjection{}, fmt.Errorf("multiple buildScheme seams")
			}
			build = fn
		}
	}
	if build == nil {
		return SchemeProjection{}, fmt.Errorf("buildScheme seam missing")
	}
	newSchemeCalls := 0
	var scanErr error
	ast.Inspect(build, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.CallExpr:
			if selector, ok := n.Fun.(*ast.SelectorExpr); ok {
				if selector.Sel.Name == "AddToScheme" {
					scanErr = fmt.Errorf("%s: direct scheme registration call is not the static registration map", fset.Position(n.Pos()))
					return false
				}
				if ident, ok := selector.X.(*ast.Ident); ok && schemeFile.imports[ident.Name] == "k8s.io/apimachinery/pkg/runtime" && selector.Sel.Name == "NewScheme" {
					newSchemeCalls++
				}
			}
		case *ast.CompositeLit:
			mapType, ok := n.Type.(*ast.MapType)
			if !ok {
				return true
			}
			_ = mapType
			for _, element := range n.Elts {
				pair, ok := element.(*ast.KeyValueExpr)
				if !ok {
					scanErr = fmt.Errorf("%s: scheme registration map is not keyed", fset.Position(n.Pos()))
					return false
				}
				selector, ok := ast.Unparen(pair.Value).(*ast.SelectorExpr)
				if !ok {
					scanErr = fmt.Errorf("%s: scheme registration is not a package-level function", fset.Position(pair.Value.Pos()))
					return false
				}
				qualifier, ok := selector.X.(*ast.Ident)
				if !ok || schemeFile.imports[qualifier.Name] == "" {
					scanErr = fmt.Errorf("%s: scheme registration package unresolved", fset.Position(selector.Pos()))
					return false
				}
				identity := schemeFile.imports[qualifier.Name] + "." + selector.Sel.Name
				if seen[identity] {
					scanErr = fmt.Errorf("%s: duplicate scheme registration %s", fset.Position(selector.Pos()), identity)
					return false
				}
				seen[identity] = true
				registrations = append(registrations, identity)
			}
		}
		return scanErr == nil
	})
	if scanErr != nil {
		return SchemeProjection{}, scanErr
	}
	if newSchemeCalls != 1 {
		return SchemeProjection{}, fmt.Errorf("buildScheme has %d runtime.NewScheme calls", newSchemeCalls)
	}
	if len(registrations) != 4 {
		return SchemeProjection{}, fmt.Errorf("buildScheme has %d static registrations, want exactly 4", len(registrations))
	}
	for _, identity := range registrations {
		if !strings.HasSuffix(identity, ".AddToScheme") {
			return SchemeProjection{}, fmt.Errorf("scheme registration %s is not AddToScheme", identity)
		}
	}
	slices.Sort(registrations)
	paths := []string{"cmd/operator/scheme.go"}
	for _, identity := range registrations {
		pkg := strings.TrimSuffix(identity, ".AddToScheme")
		if strings.HasPrefix(pkg, modulePath+"/api/") {
			paths = append(paths, strings.TrimPrefix(pkg, modulePath+"/")+"/groupversion_info.go")
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	hashes := map[string]string{}
	for _, path := range paths {
		raw, ok := t.files[path]
		if !ok {
			return SchemeProjection{}, fmt.Errorf("scheme registration input %s missing", path)
		}
		sum := sha256.Sum256(raw)
		hashes[path] = hex.EncodeToString(sum[:])
	}
	return SchemeProjection{Registrations: registrations, FileSHA256: hashes}, nil
}

func scanRunnables(packages []*checked) ([]string, error) {
	found := map[string]bool{}
	for _, c := range packages {
		if !strings.HasPrefix(c.path, modulePath+"/") {
			continue
		}
		for _, file := range c.files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				assigned := map[string]string{}
				for _, statement := range fn.Body.List {
					assign, ok := statement.(*ast.AssignStmt)
					if !ok {
						continue
					}
					if len(assign.Rhs) == 1 && len(assign.Lhs) > 1 {
						if call, ok := ast.Unparen(assign.Rhs[0]).(*ast.CallExpr); ok {
							if name := c.calleeName(call.Fun); strings.HasPrefix(name, modulePath+"/") {
								for _, lhs := range assign.Lhs {
									if ident, ok := lhs.(*ast.Ident); ok {
										assigned[ident.Name] = name
									}
								}
							}
						}
						continue
					}
					for index, lhs := range assign.Lhs {
						ident, ok := lhs.(*ast.Ident)
						if !ok || index >= len(assign.Rhs) {
							continue
						}
						if call, ok := ast.Unparen(assign.Rhs[index]).(*ast.CallExpr); ok {
							if name := c.calleeName(call.Fun); strings.HasPrefix(name, modulePath+"/") {
								assigned[ident.Name] = name
							}
						}
					}
				}
				var scanErr error
				ast.Inspect(fn, func(node ast.Node) bool {
					call, ok := node.(*ast.CallExpr)
					if !ok {
						return true
					}
					selector, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || selector.Sel.Name != "Add" || len(call.Args) != 1 {
						return true
					}
					selection := c.info.Selections[selector]
					if selection == nil || !strings.HasPrefix(namedPath(selection.Recv()), ctrlManagerPkg+".Manager") {
						return true
					}
					var constructor string
					switch arg := ast.Unparen(call.Args[0]).(type) {
					case *ast.Ident:
						constructor = assigned[arg.Name]
					case *ast.CallExpr:
						constructor = c.calleeName(arg.Fun)
					}
					if constructor == "" || !strings.HasPrefix(constructor, modulePath+"/") {
						scanErr = fmt.Errorf("%s: manager Runnable provenance unresolved", c.position(call.Pos()))
						return false
					}
					found[constructor] = true
					return true
				})
				if scanErr != nil {
					return nil, scanErr
				}
			}
		}
	}
	out := slices.Sorted(maps.Keys(found))
	if len(out) == 0 {
		return nil, fmt.Errorf("manager Runnable audit found no runnable")
	}
	return out, nil
}

func zeroProof(fileSet CensusFileSet) *ZeroCandidateProof {
	return &ZeroCandidateProof{ProofState: "zero-candidates", ScannedFileCount: fileSet.PathCount, CensusFileSetDigest: fileSet.SHA256}
}

func conditional(verb, group, resource, subresource, scope, family, instance, involved string) ConditionalWrite {
	deletePreconditions, propagation := "not-applicable", "not-applicable"
	if verb == "delete" {
		deletePreconditions, propagation = "none", "absent"
	}
	return ConditionalWrite{Verb: verb, APIGroup: group, Resource: resource, Subresource: subresource, Scope: scope,
		FieldOwner: "framework-default", DeletePreconditions: deletePreconditions, PropagationPolicy: propagation,
		PersistenceFamily: family, Instance: instance, InvolvedObject: involved}
}

func leaderWrites(literals optionLiterals, c *checked, active bool) []ConditionalWrite {
	if !active {
		return nil
	}
	namespaceExpr, _ := lookupOption(literals, "LeaderElectionNamespace")
	idExpr, _ := lookupOption(literals, "LeaderElectionID")
	namespace, _ := constantValue(c, namespaceExpr)
	id, _ := constantValue(c, idExpr)
	instance := fmt.Sprintf("namespace=%s name=%s", namespace, id)
	return []ConditionalWrite{
		conditional("create", "coordination.k8s.io", "leases", "", scopeNamespaced, "persistent", instance, "self"),
		conditional("update", "coordination.k8s.io", "leases", "", scopeNamespaced, "persistent", instance, "self"),
		conditional("create", "", "events", "", scopeNamespaced, "persistent", fmt.Sprintf("namespace=%s generated-name", namespace), instance),
		conditional("patch", "", "events", "", scopeNamespaced, "persistent", fmt.Sprintf("namespace=%s generated-name", namespace), instance),
	}
}

func metricsWrites(active bool) []ConditionalWrite {
	if !active {
		return nil
	}
	return []ConditionalWrite{
		conditional("create", "authentication.k8s.io", "tokenreviews", "", scopeCluster, "nonpersistent", "cluster", ""),
		conditional("create", "authorization.k8s.io", "subjectaccessreviews", "", scopeCluster, "nonpersistent", "cluster", ""),
	}
}

func frameworkEntry(class, disposition string, proof *ZeroCandidateProof, writes []ConditionalWrite, enabled bool) FrameworkEntry {
	state := inactive
	if enabled {
		state = active
	}
	module, version := clientGoModule, ""
	if strings.HasPrefix(class, "cr.") {
		module = controllerRuntimeModule
	}
	if class == "framework.test-double" {
		module = "sigs.k8s.io/controller-runtime+k8s.io/client-go"
		version = "v0.23.2+v0.35.0"
	}
	condition := activationConditions[class]
	if condition == "" {
		condition = "cataloged activation input occurs"
	}
	evidence := frameworkEvidence[class]
	if len(evidence) == 0 {
		evidence = defaultFrameworkEvidence(class)
	}
	return FrameworkEntry{Class: class, FrameworkModule: module, FrameworkVersion: version, ActivationCondition: condition,
		State: state, Disposition: disposition, Writes: writes, WireOptions: map[string]string{"dryRun": "absent", "fieldOwner": "framework-default", "fieldValidation": "default"},
		SourceEvidence: evidence, MeasurementActivationRule: "activation changes the write-inventory digest, invalidates prior measurement evidence and requires measurement construction before evidence counts",
		ZeroCandidateProof: proof}
}

var activationConditions = map[string]string{
	"cr.manager.leader-election.lease-lock":               "LeaderElection=true with statically resolved namespace and ID, leases lock and no custom lock or alternate configuration",
	"cr.manager.events.core":                              "production use of a manager legacy event recorder outside the reviewed explicit sink",
	"cr.manager.events.v1":                                "production use of a manager events.k8s.io recorder",
	"cr.manager.metrics.authn-authz":                      "exact filters.WithAuthenticationAndAuthorization installed on an enabled metrics server",
	"cr.manager.scheme-registration":                      "scheme registration drift or an unresolved registration",
	"cr.manager.client-wire":                              "nonzero manager client DryRun, FieldOwner or FieldValidation",
	"cr.manager.cache-populate":                           "cache configuration drift affecting list/watch behavior",
	"cr.manager.add-runnable":                             "external or unresolved manager Runnable provenance",
	"cr.manager.local-serving-controller":                 "serving or controller configuration drift",
	"clientgo.leader-election":                            "direct client-go leader-election import, constructor, method or type use",
	"clientgo.certificate-csr":                            "direct certificate helper import, constructor, method or type use",
	"clientgo.event-sink":                                 "custom or hidden event sink construction",
	"clientgo.streaming":                                  "remotecommand or portforward import, constructor, method or type use",
	"clientgo.config-construction":                        "rest or clientcmd construction outside the single reviewed seam",
	"cr.controllerutil.write-helper":                      "controllerutil or ctrl CreateOrUpdate/CreateOrPatch use",
	"cr.client.constructor-wrapper":                       "uncataloged client constructor or write-wire wrapper use",
	"cr.client-interceptor":                               "client interceptor import or constructor use",
	"cr.webhook.admission-conversion":                     "webhook registration or WebhookManagedBy use",
	"cr.leaderelection.direct-lock":                       "direct controller-runtime leader lock construction",
	"cr.envtest.test-helper":                              "envtest or komega production use",
	"framework.test-double":                               "fake client or client-go testing production use",
	"cr.manager.injection.mapper-provider":                "nonzero MapperProvider",
	"cr.manager.injection.new-cache":                      "nonzero NewCache or cache constructor input",
	"cr.manager.injection.new-client":                     "nonzero NewClient",
	"cr.manager.injection.client-scheme":                  "nonzero Client.Scheme other than the cataloged manager scheme",
	"cr.manager.injection.client-http-client":             "nonzero Client.HTTPClient",
	"cr.manager.injection.client-mapper":                  "nonzero Client.Mapper",
	"cr.manager.injection.leader-election-config":         "nonzero LeaderElectionConfig",
	"cr.manager.injection.leader-election-lock-interface": "nonzero LeaderElectionResourceLockInterface",
	"cr.manager.injection.event-broadcaster":              "nonzero EventBroadcaster",
	"cr.manager.injection.webhook-server":                 "nonzero WebhookServer",
	"cr.manager.injection.base-context":                   "nonzero BaseContext",
	"cr.manager.injection.logger-sink":                    "nonzero manager logger sink",
	"cr.manager.injection.metrics-extra-handlers":         "nonzero Metrics.ExtraHandlers or AddMetricsServerExtraHandler registration",
	"cr.manager.injection.metrics-unknown-filter":         "nonnil metrics filter other than filters.WithAuthenticationAndAuthorization",
	"cr.manager.injection.metrics-tlsopts":                "nonzero Metrics.TLSOpts",
	"cr.manager.injection.metrics-listen-control":         "nonzero Metrics.ListenConfig",
	"cr.manager.injection.cache-new-informer":             "nonzero Cache.NewInformer",
	"cr.manager.injection.cache-transform":                "nonzero Cache.DefaultTransform",
	"cr.manager.injection.cache-watch-error-handler":      "nonzero Cache.DefaultWatchErrorHandler",
	"cr.manager.injection.client-cache-reader":            "nonzero Client.Cache.Reader",
	"cr.manager.injection.controller-logger-sink":         "nonzero Controller.Logger sink",
	"cr.manager.injection.probe-checks":                   "AddHealthzCheck or AddReadyzCheck registration",
}

var frameworkEvidence = map[string][]string{
	"cr.manager.leader-election.lease-lock": {"pkg/manager/manager.go", "pkg/leaderelection/leader_election.go"},
	"cr.manager.events.core":                {"pkg/internal/recorder/recorder.go", "pkg/manager/manager.go"},
	"cr.manager.events.v1":                  {"pkg/internal/recorder/recorder.go", "pkg/manager/manager.go"},
	"cr.manager.metrics.authn-authz":        {"pkg/metrics/server/server.go", "pkg/metrics/filters/filters.go"},
	"cr.manager.scheme-registration":        {"cmd/operator/scheme.go"},
	"cr.manager.client-wire":                {"pkg/client/client.go"},
	"cr.manager.cache-populate":             {"pkg/cache/cache.go"},
	"cr.manager.add-runnable":               {"pkg/manager/manager.go"},
	"cr.manager.local-serving-controller":   {"pkg/manager/manager.go", "pkg/config/controller.go"},
}

func defaultFrameworkEvidence(class string) []string {
	switch {
	case strings.HasPrefix(class, "cr.manager.injection.metrics"):
		return []string{"pkg/metrics/server/server.go", "pkg/manager/manager.go"}
	case strings.HasPrefix(class, "cr.manager.injection.cache"):
		return []string{"pkg/cache/cache.go", "pkg/manager/manager.go"}
	case strings.HasPrefix(class, "cr.manager.injection.client"):
		return []string{"pkg/client/client.go", "pkg/manager/manager.go"}
	case strings.HasPrefix(class, "cr.manager.injection.controller"):
		return []string{"pkg/config/controller.go", "pkg/manager/manager.go"}
	case strings.HasPrefix(class, "cr.manager.injection.probe"):
		return []string{"pkg/manager/manager.go"}
	case strings.HasPrefix(class, "cr.manager.injection"):
		return []string{"pkg/manager/manager.go"}
	case strings.HasPrefix(class, "clientgo.leader-election"):
		return []string{"tools/leaderelection/leaderelection.go", "tools/leaderelection/resourcelock/leaselock.go"}
	case class == "clientgo.certificate-csr":
		return []string{"util/certificate/csr/csr.go"}
	case class == "clientgo.event-sink":
		return []string{"tools/record/event.go", "tools/events/event_broadcaster.go"}
	case class == "clientgo.streaming":
		return []string{"tools/remotecommand/spdy.go", "tools/remotecommand/websocket.go", "tools/portforward/portforward.go"}
	case class == "clientgo.config-construction":
		return []string{"rest/config.go", "tools/clientcmd/loader.go"}
	case class == "cr.controllerutil.write-helper":
		return []string{"pkg/controller/controllerutil/controllerutil.go", "alias.go"}
	case class == "cr.client.constructor-wrapper":
		return []string{"pkg/client/client.go", "pkg/client/dryrun.go", "pkg/client/fieldowner.go", "pkg/client/fieldvalidation.go"}
	case class == "cr.client-interceptor":
		return []string{"pkg/client/interceptor/intercept.go"}
	case class == "cr.webhook.admission-conversion":
		return []string{"pkg/webhook/server.go", "pkg/builder/webhook.go"}
	case class == "cr.leaderelection.direct-lock":
		return []string{"pkg/leaderelection/leader_election.go"}
	case class == "cr.envtest.test-helper":
		return []string{"pkg/envtest/crd.go", "pkg/envtest/webhook.go"}
	case class == "framework.test-double":
		return []string{"pkg/client/fake/client.go", "testing/fixture.go"}
	default:
		return []string{"module-content-bound"}
	}
}

func buildFrameworkEntries(literals optionLiterals, c *checked, fileSet CensusFileSet, leaderActive, metricsAuthActive bool, clientConstructorEvidence string) []FrameworkEntry {
	proof := zeroProof(fileSet)
	leader := leaderWrites(literals, c, leaderActive)
	metrics := metricsWrites(metricsAuthActive)
	entries := []FrameworkEntry{
		frameworkEntry("cr.manager.leader-election.lease-lock", "leader-election configuration", nil, leader, leaderActive),
		frameworkEntry("cr.manager.events.core", "manager provider absent; explicit legacy recorder is direct event write shapes", nil, nil, false),
		frameworkEntry("cr.manager.events.v1", "manager events.k8s.io recorder absent", proof, nil, false),
		frameworkEntry("cr.manager.metrics.authn-authz", "cataloged authentication filter", nil, metrics, metricsAuthActive),
		frameworkEntry("cr.manager.scheme-registration", "exact buildScheme seam", nil, nil, false),
		frameworkEntry("cr.manager.client-wire", "manager client wire options", nil, nil, false),
		frameworkEntry("cr.manager.cache-populate", "namespace-restricted fail-closed cache", nil, nil, false),
		frameworkEntry("cr.manager.add-runnable", "in-module runnable constructors", nil, nil, false),
		frameworkEntry("cr.manager.local-serving-controller", "local serving and controller configuration", nil, nil, false),
		frameworkEntry("clientgo.leader-election", "no direct production use", proof, nil, false),
		frameworkEntry("clientgo.certificate-csr", "no production use", proof, nil, false),
		frameworkEntry("clientgo.event-sink", "explicit core sink is direct event write shapes", nil, nil, false),
		frameworkEntry("clientgo.streaming", "no production use", proof, nil, false),
		frameworkEntry("clientgo.config-construction", "single ctrl.GetConfig seam", nil, nil, false),
		frameworkEntry("cr.controllerutil.write-helper", "no production use", proof, nil, false),
		frameworkEntry("cr.client.constructor-wrapper", "one exact direct uncached evidence client; wrappers remain unsupported", nil, nil, false),
		frameworkEntry("cr.client-interceptor", "no production use", proof, nil, false),
		frameworkEntry("cr.webhook.admission-conversion", "no production registration", proof, nil, false),
		frameworkEntry("cr.leaderelection.direct-lock", "no production use", proof, nil, false),
		frameworkEntry("cr.envtest.test-helper", "no production use", proof, nil, false),
		frameworkEntry("framework.test-double", "no production use", proof, nil, false),
	}
	injections := []string{
		"mapper-provider", "new-cache", "new-client", "client-scheme", "client-http-client", "client-mapper",
		"leader-election-config", "leader-election-lock-interface", "event-broadcaster", "webhook-server", "base-context", "logger-sink",
		"metrics-extra-handlers", "metrics-unknown-filter", "metrics-tlsopts", "metrics-listen-control", "cache-new-informer",
		"cache-transform", "cache-watch-error-handler", "client-cache-reader", "controller-logger-sink", "probe-checks",
	}
	for _, name := range injections {
		entries = append(entries, frameworkEntry("cr.manager.injection."+name, "zero in production manager seam", proof, nil, false))
	}
	for index := range entries {
		if entries[index].Class == "cr.client.constructor-wrapper" && clientConstructorEvidence != "" {
			entries[index].SourceEvidence = append(slices.Clone(entries[index].SourceEvidence), clientConstructorEvidence)
		}
	}
	slices.SortFunc(entries, func(a, b FrameworkEntry) int { return strings.Compare(a.Class, b.Class) })
	return entries
}

func scanForbiddenFrameworkUses(t *tree) error {
	fset := token.NewFileSet()
	files, err := parseFiles(fset, t, t.names())
	if err != nil {
		return err
	}
	for _, file := range files {
		for _, spec := range file.file.Imports {
			path := strings.Trim(spec.Path.Value, "\"")
			switch {
			case strings.HasPrefix(path, "k8s.io/client-go/tools/leaderelection"),
				strings.HasPrefix(path, "k8s.io/client-go/util/certificate"),
				strings.HasPrefix(path, "k8s.io/client-go/tools/remotecommand"),
				strings.HasPrefix(path, "k8s.io/client-go/tools/portforward"),
				path == "k8s.io/client-go/tools/clientcmd" || strings.HasPrefix(path, "k8s.io/client-go/tools/clientcmd/"),
				path == ctrlPkg+"/pkg/controller/controllerutil",
				path == ctrlPkg+"/pkg/client/interceptor",
				path == ctrlPkg+"/pkg/envtest" || strings.HasPrefix(path, ctrlPkg+"/pkg/envtest/"),
				path == ctrlPkg+"/pkg/client/fake",
				path == "k8s.io/client-go/testing",
				strings.Contains(path, "/fake"):
				return fmt.Errorf("%s: framework activation import %s", file.name, path)
			}
		}
		var scanErr error
		ast.Inspect(file.file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			name := selector.Sel.Name
			if slices.Contains([]string{"CopyConfig", "InClusterConfig", "RESTClientFor", "NewWithWatch", "NewNamespacedClient", "NewDryRunClient", "WithFieldOwner", "WithFieldValidation", "CreateOrUpdate", "CreateOrPatch", "NewClient", "NewResourceLock"}, name) {
				if name == "NewClient" {
					return true
				}
				scanErr = fmt.Errorf("%s:%d: framework activation %s", file.name, fset.Position(selector.Pos()).Line, name)
				return false
			}
			return true
		})
		if scanErr != nil {
			return scanErr
		}
	}
	return nil
}

// scanDirectClientConstructor binds the one reviewed direct evidence-client constructor.
func scanDirectClientConstructor(packages []*checked) (string, error) {
	occurrences := []string{}
	for _, c := range packages {
		for _, file := range c.files {
			err := walk(file, func(node ast.Node, stack []ast.Node) error {
				selector, ok := node.(*ast.SelectorExpr)
				if !ok || c.calleeName(selector) != ctrlClientPkg+".New" {
					return nil
				}
				position := c.position(selector.Pos())
				if enclosingFunc(stack) != "productionExecutors" {
					return fmt.Errorf("%s: direct client constructor outside productionExecutors", position)
				}
				call, ok := stack[len(stack)-1].(*ast.CallExpr)
				if !ok || call.Fun != selector {
					return fmt.Errorf("%s: direct client constructor function value is unsupported", position)
				}
				occurrences = append(occurrences, fmt.Sprintf("%s:%d:client.New", position.Filename, position.Line))
				return nil
			})
			if err != nil {
				return "", err
			}
		}
	}
	if len(occurrences) != 1 {
		return "", fmt.Errorf("want one reviewed direct client constructor, got %d", len(occurrences))
	}
	return occurrences[0], nil
}

// analyzeFramework derives the effective framework projection and activation entries.
func analyzeFramework(t *tree, packages []*checked, modules ModuleSet, fileSet CensusFileSet) (FrameworkConfigurationProjection, []FrameworkEntry, error) {
	runtimeModule := modules[controllerRuntimeModule]
	if runtimeModule.Dir == "" {
		return FrameworkConfigurationProjection{}, nil, fmt.Errorf("controller-runtime module directory missing")
	}
	if err := checkFrameworkModuleCatalog(runtimeModule.Dir); err != nil {
		return FrameworkConfigurationProjection{}, nil, err
	}
	c, decl, err := findManagerOptions(packages)
	if err != nil {
		return FrameworkConfigurationProjection{}, nil, err
	}
	literals, err := managerOptionLiterals(c, decl)
	if err != nil {
		return FrameworkConfigurationProjection{}, nil, err
	}
	projection, leaderActive, metricsAuthActive, err := frameworkConfiguration(c, literals)
	if err != nil {
		return FrameworkConfigurationProjection{}, nil, err
	}
	scheme, err := schemeProjection(t)
	if err != nil {
		return FrameworkConfigurationProjection{}, nil, err
	}
	projection.Scheme = scheme
	runnables, err := scanRunnables(packages)
	if err != nil {
		return FrameworkConfigurationProjection{}, nil, err
	}
	projection.Runnables = runnables
	if err := scanForbiddenFrameworkUses(t); err != nil {
		return FrameworkConfigurationProjection{}, nil, err
	}
	clientConstructorEvidence, err := scanDirectClientConstructor(packages)
	if err != nil {
		return FrameworkConfigurationProjection{}, nil, err
	}
	entries := buildFrameworkEntries(literals, c, fileSet, leaderActive, metricsAuthActive, clientConstructorEvidence)
	for index := range entries {
		switch entries[index].FrameworkModule {
		case controllerRuntimeModule:
			entries[index].FrameworkVersion = modules[controllerRuntimeModule].Resolution.Module.Version
		case clientGoModule:
			entries[index].FrameworkVersion = modules[clientGoModule].Resolution.Module.Version
		}
	}
	return projection, entries, nil
}
