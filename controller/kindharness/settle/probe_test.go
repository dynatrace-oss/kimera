package settle

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/dynatrace-oss/kimera/controller/kindharness/writeinventory"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

func treePlan(t *testing.T) Plan {
	t.Helper()
	manifest, _, err := writeinventory.Load(filepath.Join("..", "..", writeinventory.ManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	grants, err := ControllerGrants(filepath.Join("..", "..", "config", "rbac"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(manifest, grants)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestPlanFromCheckedInInventory(t *testing.T) {
	plan := treePlan(t)
	if len(plan.Shapes) != 18 {
		t.Fatalf("shapes %v", plan.Shapes)
	}
	slots, err := Schedule(plan.Shapes)
	if err != nil || len(slots) != 24 {
		t.Fatalf("%d %v", len(slots), err)
	}
	for _, shape := range plan.Shapes {
		if !slices.ContainsFunc(plan.Workers, func(w Worker) bool { return w.Shape == shape && w.Role == RolePrimary }) {
			t.Errorf("%s has no primary worker", shape)
		}
	}
	for _, worker := range plan.Workers {
		if worker.Role == RoleSupply && worker.Verb != "create" {
			t.Errorf("%s supplies with %s", worker.ID, worker.Verb)
		}
		if worker.Role == RolePrimary {
			if _, err := BuildObject(ObjectSpec{Resource: worker.Scope.Resource, Namespace: worker.Scope.Namespace, Name: "x", Trial: "t", UID: "00000000-0000-4000-8000-000000000001"}); err != nil {
				t.Error(err)
			}
		}
	}
	unknown := writeinventory.Manifest{Entries: []writeinventory.Entry{{ShapeID: "W99", Verb: "create", APIGroup: "batch", Resource: "jobs", Activation: "active", Scope: "cluster"}}}
	if _, err := BuildPlan(unknown, func(string, string, string) bool { return false }); err == nil {
		t.Fatal("active shape without a builder accepted")
	}
}

func TestSemaphoreLeaseExactMeasuredName(t *testing.T) {
	got := (&probe{config: ProbeConfig{Trial: "tr"}}).name("kimera-ms-")
	if got != "kimera-ms-00" {
		t.Fatalf("measured semaphore lease name = %q, want kimera-ms-00", got)
	}
}

func TestSemaphoreWriteLoadNamesLeaveMeasuredInstanceUnique(t *testing.T) {
	p := &probe{config: ProbeConfig{Trial: "tr"}}
	measured := p.name("kimera-ms-")
	first, second := p.writeName("kimera-ms-"), p.writeName("kimera-ms-")
	if first == measured || second == measured || first == second {
		t.Fatalf("write-load semaphore names = %q, %q; measured = %q", first, second, measured)
	}
}

func TestLeaseFixtureProductionShape(t *testing.T) {
	uid := "00000000-0000-4000-8000-000000000001"
	custody, err := BuildObject(ObjectSpec{Resource: "leases", Namespace: ManagedNamespace, Name: "kimera-tl-w-" + uid, Trial: "tr", UID: uid})
	if err != nil {
		t.Fatal(err)
	}
	if got := custody.GetLabels()["kimera.dev/lock-target"]; got != "w" {
		t.Errorf("custody lock-target = %q", got)
	}
	if got, _, _ := unstructured.NestedString(custody.Object, "spec", "holderIdentity"); got != uid {
		t.Errorf("custody holder = %q", got)
	}
	if got := custody.GetAnnotations()["kimera.dev/holder-run-uid"]; got != uid {
		t.Errorf("custody holder-run-uid annotation = %q", got)
	}
	if acquired, _, _ := unstructured.NestedString(custody.Object, "spec", "acquireTime"); acquired == "" {
		t.Error("custody lease lacks acquireTime")
	}
	beforeHolder, _, _ := unstructured.NestedString(custody.Object, "spec", "holderIdentity")
	beforeAcquire, _, _ := unstructured.NestedString(custody.Object, "spec", "acquireTime")
	mutateLease(custody)
	if got := custody.GetAnnotations()["kimera.dev/holder-instance"]; got == "" || got == uid {
		t.Errorf("custody mutation annotation = %q", got)
	}
	if len(custody.GetFinalizers()) != 0 {
		t.Errorf("custody mutation finalizers = %v", custody.GetFinalizers())
	}
	afterHolder, _, _ := unstructured.NestedString(custody.Object, "spec", "holderIdentity")
	afterAcquire, _, _ := unstructured.NestedString(custody.Object, "spec", "acquireTime")
	if afterHolder != beforeHolder || afterAcquire != beforeAcquire {
		t.Error("custody mutation changed holder identity or acquireTime")
	}
	generated := (&probe{config: ProbeConfig{Trial: "tr"}}).name("kimera-tl-w-")
	if !regexp.MustCompile(`^kimera-tl-w-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(generated) {
		t.Errorf("generated target-lock name = %q", generated)
	}

	election, err := BuildObject(ObjectSpec{Resource: "leases", Namespace: OperatorNamespace, Name: "kimera-controller-leader", Trial: "tr", UID: uid})
	if err != nil {
		t.Fatal(err)
	}
	holder, _, _ := unstructured.NestedString(election.Object, "spec", "holderIdentity")
	if !strings.HasSuffix(holder, "_"+uid) {
		t.Errorf("election holder = %q", holder)
	}
	mutateLease(election)
	after, _, _ := unstructured.NestedString(election.Object, "spec", "holderIdentity")
	if after != holder {
		t.Error("election mutation changed holder identity")
	}
	if renew, _, _ := unstructured.NestedString(election.Object, "spec", "renewTime"); renew == "" {
		t.Error("election mutation lacks renewTime")
	}
}

func TestOperationOutputFixtureDocumentValidates(t *testing.T) {
	uid := "00000000-0000-4000-8000-000000000001"
	object, err := BuildObject(ObjectSpec{Resource: "operationoutputs", Namespace: OperatorNamespace, Name: "opout-" + uid, Trial: "tr", UID: uid})
	if err != nil {
		t.Fatal(err)
	}
	output, _, _ := unstructured.NestedString(object.Object, "spec", "output")
	digest, _, _ := unstructured.NestedString(object.Object, "spec", "outputDigest")
	registry, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	entry, found := registry.LookupOperation("assess_namespace")
	if !found {
		t.Fatal("assess_namespace missing")
	}
	validated, err := operations.ValidateOutputDocument(entry, strings.Repeat("a", 64), []byte(output))
	if err != nil {
		t.Fatal(err)
	}
	if validated.Digest != digest {
		t.Errorf("output digest = %q, canonical digest = %q", digest, validated.Digest)
	}
}

// fakeAPI is a minimal apiserver: enough REST and watch behaviour to drive the probe child.
type fakeAPI struct {
	mu              sync.Mutex
	objects         map[string]map[string]any
	serial          int
	writes          map[string]int
	dryRuns         map[string]int
	informerAccepts map[string][]string
}

const (
	metadataListAccept  = "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json"
	metadataWatchAccept = "application/vnd.kubernetes.protobuf;as=PartialObjectMetadata;g=meta.k8s.io;v=v1,application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1,application/json"
)

func informerWireClass(resource string, r *http.Request) string {
	if !slices.ContainsFunc(Watches, func(target Target) bool { return target.Resource == resource }) {
		return ""
	}
	query := r.URL.Query()
	if query.Get("watch") == "true" {
		if query.Get("sendInitialEvents") == "true" || query.Get("resourceVersion") != "" {
			return "watch"
		}
		return ""
	}
	if r.Method == http.MethodGet && query.Get("resourceVersion") == "0" {
		return "list"
	}
	return ""
}

func (f *fakeAPI) recordInformerAccept(resource string, r *http.Request) {
	class := informerWireClass(resource, r)
	if class == "" {
		return
	}
	key := resource + " " + class
	accept := r.Header.Get("Accept")
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Contains(f.informerAccepts[key], accept) {
		f.informerAccepts[key] = append(f.informerAccepts[key], accept)
	}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	version := "v1"
	if segments[0] == "apis" {
		version, segments = segments[1]+"/"+segments[2], segments[3:]
	} else {
		segments = segments[2:]
	}
	namespace := ""
	if len(segments) >= 3 && segments[0] == "namespaces" {
		namespace, segments = segments[1], segments[2:]
	}
	resource, name := segments[0], ""
	if len(segments) > 1 {
		name = segments[1]
	}
	f.recordInformerAccept(resource, r)
	reply := func(code int, value any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(value)
	}
	if r.URL.Query().Get("watch") == "true" {
		if r.URL.Query().Get("sendInitialEvents") == "true" {
			reply(422, map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Invalid", "code": 422})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		return
	}
	time.Sleep(50 * time.Millisecond)
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.serial++
	key := resource + "|" + namespace + "|" + name
	f.writes[r.Method+" "+resource]++
	if r.Method != http.MethodGet {
		f.dryRuns[r.Method+" "+resource+" dryRun="+r.URL.Query().Get("dryRun")]++
	}
	switch r.Method {
	case http.MethodPost:
		object := map[string]any{}
		if err := json.Unmarshal(body, &object); err != nil {
			reply(400, map[string]any{})
			return
		}
		u := &unstructured.Unstructured{Object: object}
		u.SetUID("00000000-0000-4000-8000-000000000009")
		u.SetResourceVersion(strconv.Itoa(f.serial))
		if resource == "selfsubjectaccessreviews" {
			object["status"] = map[string]any{"allowed": true}
		} else if r.URL.Query().Get("dryRun") == "" {
			objectKey := resource + "|" + namespace + "|" + u.GetName()
			if f.objects[objectKey] != nil {
				reply(409, map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "AlreadyExists", "code": 409})
				return
			}
			f.objects[objectKey] = object
		}
		reply(201, object)
	case http.MethodDelete:
		delete(f.objects, key)
		reply(200, map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Success"})
	case http.MethodPut, http.MethodPatch:
		key = resource + "|" + namespace + "|" + name
		object := f.objects[key]
		if r.Method == http.MethodPut {
			object = map[string]any{}
			_ = json.Unmarshal(body, &object)
		}
		if object == nil {
			reply(404, map[string]any{"kind": "Status", "apiVersion": "v1", "code": 404})
			return
		}
		(&unstructured.Unstructured{Object: object}).SetResourceVersion(strconv.Itoa(f.serial))
		f.objects[key] = object
		reply(200, object)
	default:
		if name != "" {
			object := f.objects[key]
			if object == nil {
				object = map[string]any{"apiVersion": version, "kind": "Fake", "metadata": map[string]any{"name": name}}
			}
			reply(200, object)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "as=PartialObjectMetadataList") {
			reply(200, map[string]any{"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadataList", "metadata": map[string]any{"resourceVersion": "1"}, "items": []any{}})
			return
		}
		kind := map[string]string{"validationruns": "ValidationRun", "emergencycontrols": "EmergencyControl", "targetquarantines": "TargetQuarantine", "runrecoveryrecords": "RunRecoveryRecord", "approvalnonces": "ApprovalNonce"}[resource]
		if kind == "" {
			kind = "Fake"
		}
		reply(200, map[string]any{"apiVersion": version, "kind": kind + "List", "metadata": map[string]any{"resourceVersion": "1"}, "items": []any{}})
	}
}

func TestProbeAgainstFakeAPIServer(t *testing.T) {
	if os.Args[len(os.Args)-1] == "probe-child" {
		err := RunProbe(context.Background(), os.Args[len(os.Args)-2])
		_, _ = os.Stderr.WriteString(err.Error())
		os.Exit(3)
	}
	api := &fakeAPI{objects: map[string]map[string]any{}, writes: map[string]int{}, dryRuns: map[string]int{}, informerAccepts: map[string][]string{}}
	server := httptest.NewTLSServer(api)
	t.Cleanup(server.Close)
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	plan := treePlan(t)
	config := ProbeConfig{
		Trial: "tr", Host: server.URL, CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
		TokenFile: at("token"), Plan: plan, RunUID: "00000000-0000-4000-8000-000000000001",
		QueriesPath: at("queries.jsonl"), ReadyPath: at("ready"), EnvPath: at("env.json"), AuthzPath: at("authz.jsonl"),
		Fixtures: map[string]*unstructured.Unstructured{}, Names: map[string]string{},
	}
	for _, spec := range setupFixtures {
		object, err := BuildObject(ObjectSpec{Resource: spec.resource, Namespace: spec.namespace, Name: "f-" + spec.key, Trial: "tr", UID: config.RunUID, Actor: "admin"})
		if err != nil {
			t.Fatal(err)
		}
		object.SetResourceVersion("1")
		config.Fixtures[spec.key] = object
		config.Names[nameKey(spec.resource, spec.namespace)] = object.GetName()
		api.objects[spec.resource+"|"+spec.namespace+"|"+object.GetName()] = object.DeepCopy().Object
	}
	if err := os.WriteFile(config.TokenFile, []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONFile(at("config.json"), config); err != nil {
		t.Fatal(err)
	}
	journal, err := CreateJournalFile(at("journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := os.Create(at("stderr"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := ProbeCommand(self, "-test.run=^TestProbeAgainstFakeAPIServer$", at("config.json"), "probe-child")
	cmd.Stdout, cmd.Stderr = write, stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	persisted := make(chan PersistResult, 1)
	go func() { persisted <- journal.Persist(read) }()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	diagnose := func() string { raw, _ := os.ReadFile(at("stderr")); return string(raw) }
	for deadline := time.After(time.Minute); ; {
		if _, err := os.Stat(config.ReadyPath); err == nil {
			break
		}
		select {
		case err := <-exited:
			t.Fatalf("probe exited: %v %s", err, diagnose())
		case <-deadline:
			_ = cmd.Process.Kill()
			t.Fatalf("probe not ready: %s", diagnose())
		case <-time.After(50 * time.Millisecond):
		}
	}
	time.Sleep(time.Second)
	kill, err := MonoNanos()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := <-exited; err == nil {
		t.Fatal("probe exited before the kill")
	}
	result := <-persisted
	if !result.Durable() {
		t.Fatalf("%+v %s", result, diagnose())
	}
	data, err := os.ReadFile(at("journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseJournal(data, "tr", plan.Declarations())
	if err != nil {
		t.Fatal(err)
	}
	queries, err := readQueries(config.QueriesPath)
	if err != nil {
		t.Fatal(err)
	}
	slots, err := Schedule(plan.Shapes)
	if err != nil {
		t.Fatal(err)
	}
	got := Judge(TrialEvidence{Plan: plan, Assigned: slots[0].Shapes, Minor: "1.30", T0: kill, Journal: parsed, Queries: queries})
	if len(got.Reasons) != 0 {
		t.Fatalf("protocol-invalid: %v\n%s", got.Reasons, diagnose())
	}
	// The 422 fallback is permitted on v1.30 only.
	if other := Judge(TrialEvidence{Plan: plan, Assigned: slots[0].Shapes, Minor: "1.35", T0: kill, Journal: parsed, Queries: queries}); len(other.Reasons) != 5 {
		t.Fatalf("v1.35 reasons: %v", other.Reasons)
	}
	api.mu.Lock()
	podDryRun := api.dryRuns["POST pods dryRun=All"]
	podPersisting := api.dryRuns["POST pods dryRun="]
	foreignDryRun := map[string]int{}
	for key, count := range api.dryRuns {
		if strings.HasSuffix(key, "dryRun=All") && key != "POST pods dryRun=All" {
			foreignDryRun[key] = count
		}
	}
	informerAccepts := map[string][]string{}
	for key, values := range api.informerAccepts {
		informerAccepts[key] = slices.Clone(values)
	}
	measuredSemaphore := api.objects["leases|"+OperatorNamespace+"|kimera-ms-00"] != nil
	api.mu.Unlock()
	if podDryRun == 0 || podPersisting != 0 || len(foreignDryRun) != 0 {
		t.Fatalf("dryRun translation: pods All=%d persisting=%d foreign=%v", podDryRun, podPersisting, foreignDryRun)
	}
	if !measuredSemaphore {
		t.Fatal("measured semaphore lease kimera-ms-00 absent")
	}
	classes := []struct{ name, want string }{{"list", metadataListAccept}, {"watch", metadataWatchAccept}}
	for _, target := range Watches {
		for _, class := range classes {
			key := target.Resource + " " + class.name
			accepts := informerAccepts[key]
			if len(accepts) == 0 {
				t.Errorf("%s: no informer %s request recorded", key, class.name)
				continue
			}
			for _, accept := range accepts {
				if accept != class.want {
					t.Errorf("%s Accept = %q, want metadata-only %q", key, accept, class.want)
				}
			}
		}
	}
	if got.WatchesEnded {
		t.Fatal("watch completion without audit evidence")
	}
}

func TestPinsUpdateKeepsOtherKeys(t *testing.T) {
	before := []byte("kindBinary:\n  version: v1\nauditPostTerminationSettle: 90s\nauditPostTerminationSettleDigests:\n  a: b\ndefaultVersion: \"1.35\"\n")
	after, err := UpdatePins(before, PinEntry{Settle: "200s", Evidence: "e.json", Digests: map[string]string{"a": "c"}})
	if err != nil {
		t.Fatal(err)
	}
	entry, value, err := ReadPin(after)
	if err != nil || value != 200*time.Second || entry.Digests["a"] != "c" || !strings.Contains(string(after), "defaultVersion: \"1.35\"\n") || !strings.Contains(string(after), "  version: v1\n") {
		t.Fatalf("%v %v %s", value, err, after)
	}
}
