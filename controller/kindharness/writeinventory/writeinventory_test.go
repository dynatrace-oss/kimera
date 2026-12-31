package writeinventory

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

const controllerDir = "../.."

var realTree = sync.OnceValues(func() (*tree, error) { return loadTree(controllerDir) })
var realSurface = sync.OnceValues(func() (SurfaceManifest, error) {
	modules, err := loadModules(tContext(), controllerDir)
	if err != nil {
		return SurfaceManifest{}, err
	}
	surface, _, err := GenerateSurface(controllerDir, modules)
	return surface, err
})

func testCensus(t *testing.T, tree *tree) ([]candidate, error) {
	t.Helper()
	surface, err := realSurface()
	if err != nil {
		t.Fatal(err)
	}
	return census(tree, censusVocabulary(surface))
}

func tContext() context.Context { return context.Background() }

func fixtureTree(t *testing.T, overlay map[string]string) *tree {
	t.Helper()
	base, err := realTree()
	if err != nil {
		t.Fatalf("load tree: %v", err)
	}
	return base.withOverlay(overlay)
}

// patched returns the named production file with exactly one occurrence of old replaced.
func patched(t *testing.T, file, old, replacement string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(controllerDir, file))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), old) != 1 {
		t.Fatalf("%s: %q is not unique", file, old)
	}
	return strings.Replace(string(raw), old, replacement, 1)
}

func mustSurface(t *testing.T) SurfaceManifest {
	t.Helper()
	surface, err := realSurface()
	if err != nil {
		t.Fatal(err)
	}
	return surface
}

func requireError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want substring %q", err, want)
	}
}

var realModules = sync.OnceValues(func() (ModuleSet, error) { return loadModules(tContext(), controllerDir) })

func analyzeFixture(t *testing.T, overlay map[string]string) (analysis, error) {
	t.Helper()
	modules, err := realModules()
	if err != nil {
		t.Fatal(err)
	}
	return analyzeWithModules(fixtureTree(t, overlay), censusVocabularySurface(t), modules)
}

func censusVocabularySurface(t *testing.T) SurfaceManifest {
	t.Helper()
	return mustSurface(t)
}

func frameworkEntryByClass(entries []FrameworkEntry, class string) FrameworkEntry {
	for _, entry := range entries {
		if entry.Class == class {
			return entry
		}
	}
	return FrameworkEntry{}
}

func TestFrameworkActivationPositiveControls(t *testing.T) {
	const main = "cmd/operator/main.go"
	t.Run("leader election", func(t *testing.T) {
		overlay := map[string]string{main: patched(t, main,
			"LeaderElectionID:              leaderElectionID,",
			"LeaderElectionID: \"kimera-leader\",")}
		result, err := analyzeFixture(t, overlay)
		if err != nil {
			t.Fatalf("active leader election fixture: %v", err)
		}
		entry := frameworkEntryByClass(result.FrameworkEntries, "cr.manager.leader-election.lease-lock")
		if entry.State != active {
			t.Fatalf("leader election state = %q", entry.State)
		}
		var shapes []string
		for _, write := range entry.Writes {
			shapes = append(shapes, write.Verb+" "+write.APIGroup+"/"+write.Resource+" "+write.Instance)
		}
		want := []string{
			"create coordination.k8s.io/leases namespace=kimera-system name=kimera-leader",
			"update coordination.k8s.io/leases namespace=kimera-system name=kimera-leader",
			"create /events namespace=kimera-system generated-name",
			"patch /events namespace=kimera-system generated-name",
		}
		if !slices.Equal(shapes, want) {
			t.Fatalf("leader shapes = %v, want %v", shapes, want)
		}
	})

	t.Run("metrics authentication filter", func(t *testing.T) {
		source := patched(t, main,
			"ctrlmetrics \"sigs.k8s.io/controller-runtime/pkg/metrics\"\n",
			"ctrlmetrics \"sigs.k8s.io/controller-runtime/pkg/metrics\"\n\t\"sigs.k8s.io/controller-runtime/pkg/metrics/filters\"\n")
		source = strings.Replace(source, "SecureServing: true}", "SecureServing: true, FilterProvider: filters.WithAuthenticationAndAuthorization}", 1)
		result, err := analyzeFixture(t, map[string]string{main: source})
		if err != nil {
			t.Fatalf("active metrics filter fixture: %v", err)
		}
		entry := frameworkEntryByClass(result.FrameworkEntries, "cr.manager.metrics.authn-authz")
		if entry.State != active || len(entry.Writes) != 2 {
			t.Fatalf("metrics entry = state %q writes %v", entry.State, entry.Writes)
		}
	})

	t.Run("client wire options", func(t *testing.T) {
		overlay := map[string]string{main: patched(t, main,
			"LeaderElection:                true,",
			"LeaderElection:                true, Client: client.Options{FieldOwner: \"kimera-controller\", FieldValidation: \"Strict\"},")}
		result, err := analyzeFixture(t, overlay)
		if err != nil {
			t.Fatalf("client wire fixture: %v", err)
		}
		values := map[string]any{}
		for _, field := range result.FrameworkConfigurationProjection.Fields {
			values[field.Path] = field.Value
		}
		if values["Client.FieldOwner"] != "kimera-controller" || values["Client.FieldValidation"] != "Strict" {
			t.Fatalf("client wire projection = %v, %v", values["Client.FieldOwner"], values["Client.FieldValidation"])
		}
	})
}

func TestGenerateInventory(t *testing.T) {
	result, err := Generate(controllerDir)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	var got []string
	for _, e := range result.Manifest.Entries {
		if e.Activation != "active" {
			continue
		}
		var instances []string
		for _, i := range e.Instances {
			instances = append(instances, i.Namespace+"/"+i.NamePrefix)
		}
		got = append(got, strings.Join([]string{e.ShapeID, e.Verb, e.APIGroup, e.Resource, e.Subresource, e.Scope, e.DryRun, strings.Join(instances, ",")}, " "))
	}
	const v, ks, cl = "validation.kimera.dev", "kimera-system/", "cluster absent /"
	want := []string{
		"W01 create  events  namespaced absent kimera-system/,unguard/",
		"W02 create  pods  namespaced All unguard/",
		"W03 create authorization.k8s.io selfsubjectaccessreviews  " + cl,
		"W04 create coordination.k8s.io leases  namespaced absent kimera-system/kimera-ms-,unguard/kimera-tl-w-",
		"W05 create " + v + " approvalnonces  " + cl,
		"W06 create " + v + " operationoutputs  namespaced absent " + ks,
		"W07 create " + v + " targetquarantines  " + cl,
		"W08 delete coordination.k8s.io leases  namespaced absent kimera-system/kimera-ms-,unguard/kimera-tl-w-",
		"W09 delete " + v + " approvalnonces  " + cl,
		"W10 delete " + v + " targetquarantines  " + cl,
		"W11 patch  events  namespaced absent kimera-system/,unguard/",
		"W12 patch " + v + " runrecoveryrecords status " + cl,
		"W13 patch " + v + " validationruns status namespaced absent " + ks,
		"W14 update " + v + " emergencycontrols status " + cl,
		"W15 update " + v + " targetquarantines status " + cl,
		"W16 update " + v + " validationapprovals status namespaced absent " + ks,
		"W17 update " + v + " validationruns  namespaced absent " + ks,
		"W18 update coordination.k8s.io leases  namespaced absent " + ks,
		" create  events  namespaced absent kimera-system/kimera-controller-leader.",
		" create coordination.k8s.io leases  namespaced absent " + ks,
		" patch  events  namespaced absent kimera-system/kimera-controller-leader.",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("active entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	var inactive []string
	for _, e := range result.Manifest.Entries {
		if e.Activation == "inactive" {
			if e.ShapeID != "" {
				t.Errorf("inactive entry carries shape ID %s", e.ShapeID)
			}
			inactive = append(inactive, strings.TrimSpace(e.Verb+" "+e.APIGroup+"/"+e.Resource+" "+e.DryRun))
		}
	}
	if want := []string{"create batch/jobs All", "create batch/jobs absent", "delete batch/jobs absent"}; !slices.Equal(inactive, want) {
		t.Fatalf("inactive = %v, want %v", inactive, want)
	}
	if n := result.Manifest.ExternalImportClosure.ImportCount; n != 31 {
		t.Fatalf("external imports = %d, want 31", n)
	}
}

func TestActiveFrameworkWritesMaterializeExactlyOnce(t *testing.T) {
	const main = "cmd/operator/main.go"
	source := patched(t, main, "LeaderElectionID:              leaderElectionID,", "LeaderElectionID: \"kimera-leader\",")
	analysis, err := analyzeFixture(t, map[string]string{main: source})
	if err != nil {
		t.Fatal(err)
	}
	continuous, startup := 0, 0
	var electionUpdate *Entry
	for index := range analysis.Entries {
		entry := &analysis.Entries[index]
		if entry.Class != "framework.controller-runtime" {
			continue
		}
		switch entry.CoverageClass {
		case "continuous-runtime":
			continuous++
			if entry.Verb == "update" && entry.Resource == "leases" {
				electionUpdate = entry
			}
		case "startup-transition":
			startup++
			if entry.ShapeID != "" {
				t.Errorf("startup %s %s carries shape %s", entry.Verb, entry.Resource, entry.ShapeID)
			}
		}
	}
	if continuous != 1 || startup != 3 {
		t.Fatalf("framework coverage cardinality continuous=%d startup=%d", continuous, startup)
	}
	if electionUpdate == nil {
		t.Fatal("election Lease update was not materialized")
	}
	if electionUpdate.ShapeID != "W18" || len(electionUpdate.Instances) != 1 || electionUpdate.Instances[0].Name != "kimera-leader" {
		t.Fatalf("election Lease update = %+v", electionUpdate)
	}
	seen := map[string]int{}
	for _, entry := range analysis.Entries {
		if entry.Class == "framework.controller-runtime" {
			seen[entry.Verb+" "+entry.Resource+" "+entry.CoverageClass]++
		}
	}
	for key, count := range seen {
		if count != 1 {
			t.Errorf("framework write %s materialized %d times", key, count)
		}
	}
}

func TestShapesRejectWireVariability(t *testing.T) {
	base := write{verb: "delete", resource: resource{group: "validation.kimera.dev", plural: "approvalnonces", scope: scopeCluster}}
	missing := base
	explicit := base
	explicit.deletePreconditions = "uid"
	if _, err := shapes([]write{missing, explicit}, false); err == nil || !strings.Contains(err.Error(), "delete precondition") {
		t.Fatalf("mixed delete preconditions err = %v", err)
	}
	background := base
	background.propagationPolicy = "Background"
	if _, err := shapes([]write{missing, background}, false); err == nil || !strings.Contains(err.Error(), "propagation") {
		t.Fatalf("mixed propagation policies err = %v", err)
	}
}

func TestVerifyCheckedInManifest(t *testing.T) {
	digest, projection, err := Verify(controllerDir)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	_, loaded, err := Load(filepath.Join(controllerDir, ManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	if digest != loaded || len(digest) != 64 {
		t.Fatalf("digest = %q, loaded %q", digest, loaded)
	}
	if projection.ControllerRuntimeModuleContentDigest != "4d1e40c47a6f0b7d766dfc89356899d299187cb87021d135413c726cae6856c9" {
		t.Errorf("controller-runtime digest = %s", projection.ControllerRuntimeModuleContentDigest)
	}
	if projection.APIServerModuleContentDigest != "aa213c670f863ec9bc1a88066a554375db88d4df3d7c4a1e503314509d7d503c" {
		t.Errorf("apiserver digest = %s", projection.APIServerModuleContentDigest)
	}
	if len(projection.ClientGoModuleContentDigest) != 64 {
		t.Errorf("client-go digest = %q", projection.ClientGoModuleContentDigest)
	}
}

func TestWriteCandidateCensusControl(t *testing.T) {
	const fixture = "internal/runcontrol/zz_fixture.go"
	header := func(imports, body string) string {
		return "package runcontrol\n\nimport (\n" + imports + "\n)\n\n" + body + "\n"
	}
	ctxClient := "\"context\"\n\"sigs.k8s.io/controller-runtime/pkg/client\""
	cases := []struct {
		name, want string
		overlay    map[string]string
	}{
		{"unresolved object type", "unresolved write", map[string]string{fixture: header(ctxClient,
			"func f(ctx context.Context, w client.Client, o client.Object) error { return w.Create(ctx, o) }")}},
		{"write method value", "write method value", map[string]string{fixture: header(ctxClient,
			"func f(w client.Client, _ context.Context) any { return w.Delete }")}},
		{"spread options", "unresolved write option", map[string]string{fixture: header(ctxClient+"\ncoordinationv1 \"k8s.io/api/coordination/v1\"",
			"func f(ctx context.Context, w client.Client, o ...client.CreateOption) error { return w.Create(ctx, &coordinationv1.Lease{}, o...) }")}},
		{"undispositioned non-API hit", "unclassified census candidate", map[string]string{fixture: header("\"context\"",
			"type local struct{}\n\nfunc (local) Evict(context.Context) {}\n\nfunc f(ctx context.Context) { local{}.Evict(ctx) }")}},
		{"undispositioned recorder emission", "unclassified census candidate", map[string]string{fixture: header("",
			"type recorder struct{}\n\nfunc (recorder) Eventf() {}\n\nfunc f(v recorder) any { return v.Eventf }")}},
		{"os/exec", "prohibited import \"os/exec\"", map[string]string{fixture: header("\"os/exec\"", "var _ = exec.Command")}},
		{"syscall", "prohibited import \"syscall\"", map[string]string{fixture: header("\"syscall\"", "var _ = syscall.Exec")}},
		{"x/sys/unix", "prohibited import \"golang.org/x/sys/unix\"", map[string]string{fixture: header("u \"golang.org/x/sys/unix\"", "var _ = u.Syscall")}},
		{"unsafe", "prohibited import \"unsafe\"", map[string]string{fixture: header("\"unsafe\"", "var _ unsafe.Pointer")}},
		{"reflect", "prohibited import \"reflect\"", map[string]string{fixture: header("\"reflect\"", "var _ = reflect.ValueOf")}},
		{"plugin", "prohibited import \"plugin\"", map[string]string{fixture: header("p \"plugin\"", "var _ = p.Open")}},
		{"cgo", "prohibited import \"C\"", map[string]string{fixture: header("\"C\"", "")}},
		{"expvar", "prohibited import \"expvar\"", map[string]string{fixture: header("_ \"expvar\"", "")}},
		{"pprof", "prohibited import \"net/http/pprof\"", map[string]string{fixture: header("_ \"net/http/pprof\"", "")}},
		{"dot import", "dot import", map[string]string{fixture: header(". \"net\"", "var _ = Dial")}},
		{"linkname", "compiler directive", map[string]string{fixture: "package runcontrol\n\n//go:linkname a b\nfunc a() {}\n"}},
		{"new external import", "external import closure", map[string]string{fixture: header("\"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil\"", "var _ = controllerutil.CreateOrUpdate")}},
		{"net dial", "prohibited construct net.Dial", map[string]string{fixture: header("n \"net\"", "var _ = n.Dial")}},
		{"dialer method", "prohibited construct .DialContext", map[string]string{fixture: header("n \"net\"", "type d struct{ n.Error }\n\nfunc f(v d) any { return v.DialContext }")}},
		{"http client", "prohibited construct http.Client", map[string]string{fixture: header("h \"net/http\"", "var _ = &h.Client{}")}},
		{"http server", "prohibited construct http.ListenAndServe", map[string]string{fixture: header("\"net/http\"", "var _ = http.ListenAndServe")}},
		{"http client type", "prohibited construct http.Client", map[string]string{fixture: header("h \"net/http\"", "var _ h.Client")}},
		{"http request literal", "prohibited construct http.Request", map[string]string{fixture: header("h \"net/http\"", "var _ = &h.Request{}")}},
		{"http default client", "prohibited construct http.DefaultClient", map[string]string{fixture: header("h \"net/http\"", "var _ = h.DefaultClient")}},
		{"http handler registration", "prohibited construct http.Handle", map[string]string{fixture: header("h \"net/http\"", "var _ = h.Handle")}},
		{"net listener", "prohibited construct net.Listen", map[string]string{fixture: header("n \"net\"", "var _ = n.Listen")}},
		{"network descriptor conversion", "prohibited construct os.NewFile", map[string]string{fixture: header("\"os\"", "var _ = os.NewFile")}},
		{"resolver composition", "prohibited construct net.DefaultResolver", map[string]string{fixture: header("n \"net\"", "var _ = n.DefaultResolver")}},
		{"tls dial", "prohibited construct tls.Dial", map[string]string{fixture: header("\"crypto/tls\"", "var _ = tls.Dial")}},
		{"tls conn type", "prohibited construct tls.Conn", map[string]string{fixture: header("\"crypto/tls\"", "var _ *tls.Conn")}},
		{"network file method", "prohibited construct .File", map[string]string{fixture: header("", "type n struct{}\n\nfunc (n) File() {}\n\nfunc f(v n) any { return v.File }")}},
		{"resolver lookup method", "prohibited construct .LookupHost", map[string]string{fixture: header("", "type r struct{}\n\nfunc (r) LookupHost() {}\n\nfunc f(v r) any { return v.LookupHost }")}},
		{"config wrap method", "prohibited construct .Wrap", map[string]string{fixture: header("", "type w struct{}\n\nfunc (w) Wrap() {}\n\nfunc f(v w) any { return v.Wrap }")}},
		{"server mux registration", "prohibited construct .Handle", map[string]string{fixture: header("", "type h struct{}\n\nfunc (h) Handle() {}\n\nfunc f(v h) any { return v.Handle }")}},
		{"handler method", "prohibited construct .ServeHTTP", map[string]string{fixture: header("", "type h struct{}\n\nfunc (h) ServeHTTP() {}\n\nfunc f(v h) any { return v.ServeHTTP }")}},
		{"roundtripper outside seam", "prohibited construct http.RoundTripper", map[string]string{fixture: header("\"net/http\"", "var _ http.RoundTripper")}},
		{"register flags", "prohibited construct controllerruntime.RegisterFlags", map[string]string{fixture: header("ctrl \"sigs.k8s.io/controller-runtime\"", "var _ = ctrl.RegisterFlags")}},
		{"setenv", "prohibited construct os.Setenv", map[string]string{fixture: header("\"os\"", "var _ = os.Setenv")}},
		{"rest copy", "prohibited construct rest.CopyConfig", map[string]string{fixture: header("\"k8s.io/client-go/rest\"", "var _ = rest.CopyConfig")}},
		{"rest literal", "rest.Config flow", map[string]string{fixture: header("\"k8s.io/client-go/rest\"", "var _ = &rest.Config{}")}},
		{"rest mutation", "rest.Config flow", map[string]string{"cmd/operator/main.go": patched(t, "cmd/operator/main.go",
			"instrumentRESTConfig(restConfig, cfg, breakers)\n", "instrumentRESTConfig(restConfig, cfg, breakers)\nrestConfig.Host = \"x\"\n")}},
		{"rest escape", "rest.Config flow", map[string]string{"cmd/operator/main.go": patched(t, "cmd/operator/main.go",
			"instrumentRESTConfig(restConfig, cfg, breakers)\n", "instrumentRESTConfig(restConfig, cfg, breakers)\n_ = any(restConfig)\n")}},
		{"exemption drift", "stale forwarding exemption", map[string]string{"internal/apibreaker/roundtripper.go": patched(t, "internal/apibreaker/roundtripper.go",
			"rt.next.RoundTrip(request.Clone(child))", "rt.next.RoundTrip(request.Clone( child))")}},
		{"default transport in a second breaker file", "prohibited construct http.DefaultTransport", map[string]string{
			"internal/apibreaker/zz_fixture.go": "package apibreaker\n\nimport \"net/http\"\n\nvar _ = http.DefaultTransport\n"}},
		{"default transport outside the exempt lines", "prohibited construct http.DefaultTransport", map[string]string{"internal/apibreaker/roundtripper.go": patched(t, "internal/apibreaker/roundtripper.go",
			"type breakerResponseBody struct {", "var _ = http.DefaultTransport\n\ntype breakerResponseBody struct {")}},
		{"fallback drift", "stale forwarding exemption", map[string]string{"internal/apibreaker/roundtripper.go": patched(t, "internal/apibreaker/roundtripper.go",
			"next = http.DefaultTransport", "next = (http.DefaultTransport)")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := analyze(fixtureTree(t, tc.overlay), mustSurface(t))
			requireError(t, err, tc.want)
		})
	}

	t.Run("unmodified tree passes", func(t *testing.T) {
		if _, err := analyze(fixtureTree(t, nil), mustSurface(t)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("bidirectional comparison", func(t *testing.T) {
		candidates, err := testCensus(t, fixtureTree(t, nil))
		if err != nil {
			t.Fatal(err)
		}
		all, err := analyze(fixtureTree(t, nil), mustSurface(t))
		if err != nil {
			t.Fatal(err)
		}
		// Generate compares the census with direct writes only; framework writes cite module sources.
		entries := slices.DeleteFunc(slices.Clone(all), func(e Entry) bool {
			return slices.ContainsFunc(e.Sources, func(source string) bool { return strings.HasPrefix(source, "pkg/") })
		})
		controlIndex := slices.IndexFunc(entries, func(e Entry) bool { return e.Verb == "create" && e.Resource == "selfsubjectaccessreviews" })
		if controlIndex < 0 {
			t.Fatal("entries lack the SSAR control shape")
		}
		missing := slices.DeleteFunc(slices.Clone(candidates), func(c candidate) bool { return c.source() == entries[controlIndex].Sources[0] })
		reducedEntries := slices.Delete(slices.Clone(entries), controlIndex, controlIndex+1)
		requireError(t, compareCensus(missing, entries, dispositions), "without a census candidate")
		requireError(t, compareCensus(candidates, reducedEntries, dispositions), "unclassified census candidate")
		stale := append(slices.Clone(dispositions), disposition{File: "x.go", Name: "Update", Count: 1, Reason: "stale"})
		requireError(t, compareCensus(candidates, entries, stale), "stale disposition")
		if reflect.ValueOf(candidates).Len() == 0 {
			t.Fatal("census found nothing")
		}
	})
}

func TestFrameworkActivationInventoryControl(t *testing.T) {
	const main = "cmd/operator/main.go"
	const election = "LeaderElection:                true,"
	cases := []struct{ name, old, replacement, want string }{
		{"leader election without dimensions", election + "\n\t\t" + "LeaderElectionID:              leaderElectionID,\n\t\tLeaderElectionNamespace:       leaderElectionNamespace,", "LeaderElection: true,", "LeaderElection"},
		{"unknown metrics filter", "SecureServing: true}", "SecureServing: true, FilterProvider: unknownMetricsFilter}", "prohibited construct http.Client"},
		{"extra handlers", "SecureServing: true}", "SecureServing: true, ExtraHandlers: map[string]http.Handler{\"/x\": http.NotFoundHandler()}}", "prohibited construct http"},
		{"event broadcaster", election, election + "\nEventBroadcaster: record.NewBroadcaster(),", "manager option EventBroadcaster"},
		{"health check", "return mgr, nil\n}", "_ = mgr.AddHealthzCheck(\"x\", nil)\nreturn mgr, nil\n}", "framework activation AddHealthzCheck"},
		{"manager recorder", "return mgr, nil\n}", "_ = mgr.GetEventRecorderFor(\"x\")\nreturn mgr, nil\n}", "framework activation GetEventRecorderFor"},
		{"second constructor", "return mgr, nil\n}", "_, _ = ctrl.NewManager(restConfig, managerOptions(scheme, operatorNamespace))\nreturn mgr, nil\n}", "manager constructor"},
		{"indirect options", "ctrl.NewManager(restConfig, managerOptions(scheme, operatorNamespace))", "ctrl.NewManager(restConfig, ctrl.Options{Scheme: scheme})", "manager options seam"},
		{"direct client option", "client.Options{Scheme: mgr.GetScheme()}", "client.Options{Scheme: mgr.GetScheme(), HTTPClient: nil}", "client constructor options"},
		{"direct client function value", "return executors, nil\n}", "var _ = client.New\nreturn executors, nil\n}", "direct client constructor function value"},
		{"sink not activated", "sinkWatch := broadcaster.StartRecordingToSink(&corev1client.EventSinkImpl{Interface: coreClient.Events(\"\")})",
			"sink := &corev1client.EventSinkImpl{Interface: coreClient.Events(\"\")}\nsinkWatch := broadcaster.StartRecordingToSink(sink)", "event sink activation"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			source := patched(t, main, tc.old, tc.replacement)
			if tc.name == "unknown metrics filter" {
				source = strings.Replace(source, "func managerOptions", "func unknownMetricsFilter(_ *rest.Config, _ *http.Client) (metricsserver.Filter, error) { return nil, nil }\n\nfunc managerOptions", 1)
			}
			_, err := analyze(fixtureTree(t, map[string]string{main: source}), mustSurface(t))
			requireError(t, err, tc.want)
		})
	}

	passCases := []struct{ name, old, replacement string }{
		{"inactive election identity is projection input", election + "\n\t\tLeaderElectionID:              leaderElectionID,", "LeaderElection: false,\nLeaderElectionID: \"x\","},
		{"nil metrics filter", "SecureServing: true}", "SecureServing: true, FilterProvider: nil}"},
		{"nil extra handlers", "SecureServing: true}", "SecureServing: true, ExtraHandlers: nil}"},
		{"nil cache informer seam", "ReaderFailOnMissingInformer: true,", "ReaderFailOnMissingInformer: true, NewInformer: nil,"},
	}
	for _, tc := range passCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := analyze(fixtureTree(t, map[string]string{main: patched(t, main, tc.old, tc.replacement)}), mustSurface(t)); err != nil {
				t.Fatalf("cataloged nil or inactive input: %v", err)
			}
		})
	}
}
