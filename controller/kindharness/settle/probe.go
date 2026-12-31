package settle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// UserAgentPrefix starts the exact userAgent of every probe child.
const UserAgentPrefix = probeComponent + "/" + harnesskit.Version + "/"

// Fixture keys of the setup-created update fixtures.
const (
	FixtureRunStatus    = "run-status"
	FixtureRunFinalizer = "run-finalizer"
	FixtureApproval     = "approval"
	FixtureRecord       = "record"
	FixtureControl      = "emergencycontrol"
	fixtureQuarantine   = "quarantine"
)

const (
	preseed       = 20
	supplyBacklog = 200
	readyAfter    = 3
)

// ProbeConfig is everything the probe child reads; it holds no credential.
type ProbeConfig struct {
	Trial       string                                `json:"trialId"`
	Host        string                                `json:"host"`
	CAData      []byte                                `json:"caData"`
	TokenFile   string                                `json:"tokenFile"`
	Plan        Plan                                  `json:"plan"`
	RunUID      string                                `json:"runUid"`
	QueriesPath string                                `json:"queriesPath"`
	ReadyPath   string                                `json:"readyPath"`
	EnvPath     string                                `json:"envPath"`
	AuthzPath   string                                `json:"authorizationPath"`
	Fixtures    map[string]*unstructured.Unstructured `json:"fixtures"`
	// Names holds one existing object per "resource|namespace" for get reads.
	Names map[string]string `json:"names"`
}

func nameKey(resource, namespace string) string { return resource + "|" + namespace }

type item struct {
	name, uid, version string
}

type probe struct {
	config  ProbeConfig
	journal *JournalWriter
	dynamic dynamic.Interface
	supply  map[string]chan item
	mu      sync.Mutex
	done    map[string]int
	open    map[string]bool
	ready   bool
	serial  int
	owners  map[string]int
}

// owner rotates through every field owner the inventory records for one shape.
func (p *probe) owner(w Worker) string {
	options := strings.Split(w.Entry.FieldOwner, ",")
	p.mu.Lock()
	defer p.mu.Unlock()
	turn := p.owners[w.ID]
	p.owners[w.ID]++
	if owner := options[turn%len(options)]; owner != "(default)" {
		return owner
	}
	return ""
}

func die(err error) {
	_, _ = fmt.Fprintln(os.Stderr, "settle probe:", err)
	os.Exit(4)
}

// RunProbe is the hidden child mode: it runs until SIGKILL and writes only journal
// records to stdout.
func RunProbe(ctx context.Context, configPath string) error {
	env, envErr := PreflightEnv(os.Environ())
	var config ProbeConfig
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read probe config: %w", err)
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return fmt.Errorf("decode probe config: %w", err)
	}
	record, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("encode child env: %w", err)
	}
	if err := errors.Join(envErr, os.WriteFile(config.EnvPath, record, 0o600)); err != nil {
		return err
	}
	stdout := int(os.Stdout.Fd())
	if err := syscall.SetNonblock(stdout, false); err != nil {
		return fmt.Errorf("set blocking stdout: %w", err)
	}
	queries, err := os.OpenFile(config.QueriesPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open query records: %w", err)
	}
	p := &probe{config: config, supply: map[string]chan item{}, owners: map[string]int{}, done: map[string]int{}, open: map[string]bool{}}
	p.journal = NewJournalWriter(config.Trial, func(b []byte) (int, error) { return syscall.Write(stdout, b) }, MonoNanos)
	var queryMu sync.Mutex
	rec := &recorder{journal: p.journal, classes: requestClasses(config.Plan), die: die, opened: p.watchOpened, query: func(q Query) error {
		line, err := json.Marshal(q)
		if err != nil {
			return err
		}
		queryMu.Lock()
		defer queryMu.Unlock()
		_, err = queries.Write(append(line, '\n'))
		return err
	}}
	restConfig := &rest.Config{Host: config.Host, BearerTokenFile: config.TokenFile, TLSClientConfig: rest.TLSClientConfig{CAData: config.CAData}, UserAgent: UserAgentPrefix + config.Trial, QPS: -1}
	restConfig.Wrap(func(next http.RoundTripper) http.RoundTripper { rec.next = next; return rec })
	httpClient, err := rest.HTTPClientFor(restConfig)
	if err != nil {
		return fmt.Errorf("build probe transport: %w", err)
	}
	if p.dynamic, err = dynamic.NewForConfigAndClient(restConfig, httpClient); err != nil {
		return fmt.Errorf("build probe client: %w", err)
	}
	if err := p.authorize(ctx); err != nil {
		return fmt.Errorf("authorization gate: %w", err)
	}
	if err := p.seed(ctx); err != nil {
		return fmt.Errorf("seed fixtures: %w", err)
	}
	if err := p.resolveReadFixtures(); err != nil {
		return fmt.Errorf("resolve read fixtures: %w", err)
	}
	if err := p.canaries(ctx); err != nil {
		return fmt.Errorf("canaries: %w", err)
	}
	if err := p.informers(ctx, restConfig, httpClient); err != nil {
		return fmt.Errorf("informers: %w", err)
	}
	for _, worker := range config.Plan.Workers {
		switch worker.Role {
		case RolePrimary, RoleSupply, RoleRead:
			go p.loop(ctx, worker)
		}
	}
	<-ctx.Done()
	return ctx.Err()
}

// operation is one write-ahead bracket around a client call.
func (p *probe) operation(ctx context.Context, identity Worker, do func(context.Context) error) error {
	id, err := NewUUID()
	if err != nil {
		die(err)
	}
	current := &call{identity: identity, id: id}
	emit := func(r Record) {
		r.OperationID, r.WorkerID, r.ShapeID, r.MeasurementInstance = id, identity.ID, identity.Shape, identity.Instance
		if err := p.journal.Emit(r); err != nil {
			die(err)
		}
	}
	emit(Record{RecordType: "opStart"})
	err = do(context.WithValue(ctx, callKey{}, current))
	now, clockErr := MonoNanos()
	if clockErr != nil {
		die(clockErr)
	}
	result := outcome(current.status, err)
	result.MonoNanos = now
	emit(result)
	if result.OutcomeClass == "success" {
		return nil
	}
	return fmt.Errorf("%s: %s status %d: %w", identity.ID, result.OutcomeClass, current.status, err)
}

func (p *probe) client(resource, namespace string) dynamic.ResourceInterface {
	base := p.dynamic.Resource(Resource(resource))
	if namespace == "" || resource == "namespaces" {
		return base
	}
	return base.Namespace(namespace)
}

func (p *probe) nextSerial() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.serial++
	return p.serial
}

func (p *probe) generatedName(tag string, serial int) string {
	if strings.HasPrefix(tag, "kimera-tl-w-") || strings.HasPrefix(tag, "kimera-tl-ns-") {
		return fmt.Sprintf("%s00000000-0000-4000-8000-%012x", tag, serial)
	}
	return tag + "settle-" + p.config.Trial + "-" + strconv.Itoa(serial)
}

// name chooses durable measurement fixture names.
func (p *probe) name(tag string) string {
	if tag == "kimera-ms-" {
		return "kimera-ms-00"
	}
	return p.generatedName(tag, p.nextSerial())
}

// writeName keeps create/delete load objects distinct from durable measurement fixtures.
func (p *probe) writeName(tag string) string {
	return p.generatedName(tag, p.nextSerial())
}

func (p *probe) object(resource, namespace, name string) (*unstructured.Unstructured, error) {
	return BuildObject(ObjectSpec{Resource: resource, Namespace: namespace, Name: name, Trial: p.config.Trial, UID: p.config.RunUID})
}

func supplyKey(w Worker) string { return w.Scope.Resource + "|" + w.Scope.Namespace + "|" + w.Prefix }

// step performs exactly the worker's assigned write once, journaled as identity.
func (p *probe) step(ctx context.Context, identity, worker Worker) error {
	entry, resource, namespace := worker.Entry, worker.Scope.Resource, worker.Scope.Namespace
	client := p.client(resource, namespace)
	var dryRun []string
	if entry.DryRun != "" && entry.DryRun != "absent" {
		dryRun = []string{entry.DryRun}
	}
	switch entry.Verb {
	case "create":
		name := measurementObjectName(worker)
		if name == "" {
			name = p.writeName(worker.Prefix)
		}
		object, err := p.object(resource, namespace, name)
		if err != nil {
			die(err)
		}
		var created *unstructured.Unstructured
		if err := p.operation(ctx, identity, func(ctx context.Context) (err error) {
			created, err = client.Create(ctx, object, metav1.CreateOptions{FieldManager: p.owner(worker), DryRun: dryRun})
			return err
		}); err != nil {
			return err
		}
		p.offer(ctx, worker, item{created.GetName(), string(created.GetUID()), created.GetResourceVersion()})
		return nil
	case "delete":
		var next item
		select {
		case next = <-p.supply[supplyKey(worker)]:
		case <-ctx.Done():
			return ctx.Err()
		}
		uid := types.UID(next.uid)
		return p.operation(ctx, identity, func(ctx context.Context) error {
			return client.Delete(ctx, next.name, metav1.DeleteOptions{DryRun: dryRun, Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &next.version}})
		})
	case "update":
		return p.update(ctx, identity, worker, client, dryRun)
	default:
		return p.patch(ctx, identity, worker, client, dryRun)
	}
}

// offer hands a created object to the paired delete worker; only suppliers may block.
func (p *probe) offer(ctx context.Context, worker Worker, next item) {
	queue, ok := p.supply[supplyKey(worker)]
	if !ok {
		return
	}
	if worker.Role == RoleSupply {
		select {
		case queue <- next:
		case <-ctx.Done():
		}
		return
	}
	select {
	case queue <- next:
	default:
	}
}

func fixtureKey(resource, subresource string) string {
	switch resource {
	case "validationruns":
		if subresource == "status" {
			return FixtureRunStatus
		}
		return FixtureRunFinalizer
	case "validationapprovals":
		return FixtureApproval
	case "runrecoveryrecords":
		return FixtureRecord
	case "emergencycontrols":
		return FixtureControl
	}
	return fixtureQuarantine
}

func (p *probe) fixture(key string) *unstructured.Unstructured {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.config.Fixtures[key].DeepCopy()
}

// mutate makes every update a real change from the last written state.
func mutate(object *unstructured.Unstructured, subresource string) {
	if subresource == "" {
		finalizers := object.GetFinalizers()
		if index := slices.Index(finalizers, validationv1alpha1.RunCleanupFinalizer); index >= 0 {
			object.SetFinalizers(slices.Delete(finalizers, index, index+1))
		} else {
			object.SetFinalizers(append(finalizers, validationv1alpha1.RunCleanupFinalizer))
		}
		return
	}
	status, _ := object.Object["status"].(map[string]any)
	if status == nil {
		status = map[string]any{}
		switch object.GetKind() {
		case "ValidationRun":
			status["phase"] = string(validationv1alpha1.PhaseAccepted)
		case "ValidationApproval":
			status["verification"] = string(validationv1alpha1.VerificationVerified)
		case "RunRecoveryRecord":
			status["state"], status["residuals"] = string(validationv1alpha1.RecoveryRecordPending), []any{}
		}
	}
	generation, _, _ := unstructured.NestedInt64(map[string]any{"status": status}, "status", "observedGeneration")
	status["observedGeneration"] = generation + 1
	object.Object["status"] = status
}

func mutateLease(object *unstructured.Unstructured) {
	if _, hasDuration, _ := unstructured.NestedInt64(object.Object, "spec", "leaseDurationSeconds"); hasDuration {
		renew := metav1.NewMicroTime(time.Now().UTC())
		encoded, _ := renew.MarshalText()
		_ = unstructured.SetNestedField(object.Object, string(encoded), "spec", "renewTime")
		return
	}
	annotations := map[string]string{}
	for key, value := range object.GetAnnotations() {
		annotations[key] = value
	}
	instance, err := NewUUID()
	if err != nil {
		die(err)
	}
	annotations["kimera.dev/holder-instance"] = instance
	object.SetAnnotations(annotations)
}

func leaseFixtureKey(worker Worker) string {
	return "lease|" + worker.Scope.Namespace + "|" + measurementObjectName(worker) + "|" + worker.Prefix
}

func (p *probe) update(ctx context.Context, identity, worker Worker, client dynamic.ResourceInterface, dryRun []string) error {
	entry := worker.Entry
	key := fixtureKey(worker.Scope.Resource, entry.Subresource)
	if worker.Scope.Resource == "leases" && entry.Subresource == "" {
		key = leaseFixtureKey(worker)
	}
	object := p.fixture(key)
	if object == nil {
		die(fmt.Errorf("update fixture %s is unbound", key))
	}
	if worker.Scope.Resource == "leases" && entry.Subresource == "" {
		mutateLease(object)
	} else {
		mutate(object, entry.Subresource)
	}
	var updated *unstructured.Unstructured
	options := metav1.UpdateOptions{FieldManager: p.owner(worker), DryRun: dryRun}
	if err := p.operation(ctx, identity, func(ctx context.Context) (err error) {
		if entry.Subresource == "status" {
			updated, err = client.UpdateStatus(ctx, object, options)
		} else {
			updated, err = client.Update(ctx, object, options)
		}
		return err
	}); err != nil {
		return err
	}
	p.mu.Lock()
	p.config.Fixtures[key] = updated
	p.mu.Unlock()
	return nil
}

func eventFixture(namespace string) string { return "event|" + namespace }

// patch repeats the production patch shapes: a status merge patch under an optimistic lock,
// or the event sink's strategic count patch.
func (p *probe) patch(ctx context.Context, identity, worker Worker, client dynamic.ResourceInterface, dryRun []string) error {
	kind, err := patchType(worker.Entry.PatchType)
	if err != nil {
		die(err)
	}
	subresources := []string{}
	key := eventFixture(worker.Scope.Namespace)
	if worker.Entry.Subresource != "" {
		subresources, key = []string{worker.Entry.Subresource}, fixtureKey(worker.Scope.Resource, worker.Entry.Subresource)
	} else if worker.Scope.Resource == "validationruns" {
		key = FixtureRunFinalizer
	}
	object := p.fixture(key)
	if object == nil {
		die(fmt.Errorf("patch fixture %s is unbound", key))
	}
	body := map[string]any{}
	if len(subresources) == 0 {
		switch worker.Scope.Resource {
		case "events":
			count, _, _ := unstructured.NestedInt64(object.Object, "count")
			body["count"] = count + 1
		case "validationruns":
			mutate(object, "")
			body["metadata"] = map[string]any{"resourceVersion": object.GetResourceVersion(), "finalizers": object.GetFinalizers()}
		default:
			die(fmt.Errorf("main-resource patch fixture for %s is unsupported", worker.Scope.Resource))
		}
	} else {
		mutate(object, worker.Entry.Subresource)
		body["status"] = object.Object["status"]
		body["metadata"] = map[string]any{"resourceVersion": object.GetResourceVersion()}
	}
	data, err := json.Marshal(body)
	if err != nil {
		die(err)
	}
	var patched *unstructured.Unstructured
	options := metav1.PatchOptions{FieldManager: p.owner(worker), DryRun: dryRun}
	if err := p.operation(ctx, identity, func(ctx context.Context) (err error) {
		patched, err = client.Patch(ctx, object.GetName(), kind, data, options, subresources...)
		return err
	}); err != nil {
		return err
	}
	p.mu.Lock()
	p.config.Fixtures[key] = patched
	p.mu.Unlock()
	return nil
}

func (p *probe) resolveReadFixtures() error {
	for workerIndex := range p.config.Plan.Workers {
		worker := &p.config.Plan.Workers[workerIndex]
		if worker.Role != RoleRead {
			continue
		}
		for targetIndex := range worker.Reads {
			target := &worker.Reads[targetIndex]
			if target.FixtureKey == "" {
				continue
			}
			name := p.config.Names[nameKey(target.FixtureKey, target.Namespace)]
			if name == "" {
				return fmt.Errorf("%s fixture %s in %q is unbound", worker.ID, target.FixtureKey, target.Namespace)
			}
			target.ObjectName, target.FixtureKey = name, ""
		}
	}
	return nil
}

// read performs one get or list of the worker's next target.
func (p *probe) read(ctx context.Context, identity, worker Worker, turn int) error {
	target := worker.Reads[turn%len(worker.Reads)]
	client := p.client(target.Resource, target.Namespace)
	return p.operation(ctx, identity, func(ctx context.Context) error {
		if worker.Verb == "list" {
			options := metav1.ListOptions{LabelSelector: target.LabelSelector}
			if target.LabelSelector == "kimera.dev/run-id=<fixture-run-uid>" {
				options.LabelSelector = "kimera.dev/run-id=" + p.config.RunUID
			}
			_, err := client.List(ctx, options)
			return err
		}
		name := target.ObjectName
		if name == "" {
			name = p.config.Names[nameKey(target.FixtureKey, target.Namespace)]
		}
		if name == "" {
			return fmt.Errorf("read fixture %s in %q is unbound", target.FixtureKey, target.Namespace)
		}
		_, err := client.Get(ctx, name, metav1.GetOptions{})
		return err
	})
}

func (p *probe) loop(ctx context.Context, worker Worker) {
	for turn := 0; ctx.Err() == nil; turn++ {
		var err error
		if worker.Role == RoleRead {
			err = p.read(ctx, worker, worker, turn)
		} else {
			err = p.step(ctx, worker, worker)
		}
		// Errors are journal evidence; the parent judges the trial.
		if err == nil {
			p.succeeded(worker.ID)
		}
	}
}

func (p *probe) succeeded(worker string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done[worker]++
	p.checkReady()
}

func (p *probe) watchOpened(worker string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.open[worker] = true
	p.checkReady()
}

// checkReady writes the ready marker once every worker and watch runs.
func (p *probe) checkReady() {
	if p.ready {
		return
	}
	for _, worker := range p.config.Plan.Workers {
		switch worker.Role {
		case RolePrimary, RoleRead:
			if p.done[worker.ID] < readyAfter {
				return
			}
		case RoleWatch:
			if !p.open[worker.ID] {
				return
			}
		}
	}
	p.ready = true
	if err := os.WriteFile(p.config.ReadyPath, []byte("ready\n"), 0o600); err != nil {
		die(err)
	}
}

// Permission is one distinct SelfSubjectAccessReview resource check.
type Permission struct {
	Verb, Group, Resource, Subresource, Namespace, ResourceName string
}

// SSARPermissions derives every permission the plan exercises.
func SSARPermissions(plan Plan) []Permission {
	out := []Permission{}
	add := func(verb, subresource, group, resource, namespace, resourceName string) {
		if resource == "namespaces" {
			namespace = ""
		}
		next := Permission{Verb: verb, Group: group, Resource: resource, Subresource: subresource, Namespace: namespace, ResourceName: resourceName}
		if !slices.Contains(out, next) {
			out = append(out, next)
		}
	}
	for _, worker := range plan.Workers {
		switch worker.Role {
		case RolePrimary:
			add(worker.Verb, worker.Entry.Subresource, Resource(worker.Scope.Resource).Group, worker.Scope.Resource, worker.Scope.Namespace, measurementObjectName(worker))
		case RoleRead:
			for _, target := range worker.Reads {
				add(worker.Verb, "", target.APIGroup, target.Resource, target.Namespace, "")
			}
		case RoleWatch:
			add("list", "", Resource(worker.Scope.Resource).Group, worker.Scope.Resource, worker.Scope.Namespace, "")
			add("watch", "", Resource(worker.Scope.Resource).Group, worker.Scope.Resource, worker.Scope.Namespace, "")
		}
	}
	return out
}

func (p *probe) authorize(ctx context.Context) (err error) {
	identity := p.config.Plan.ControlWorker("ssar-preflight")
	responses, err := os.OpenFile(p.config.AuthzPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open preflight record: %w", err)
	}
	defer func() { err = errors.Join(err, responses.Close()) }()
	for _, want := range SSARPermissions(p.config.Plan) {
		review, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&authorizationv1.SelfSubjectAccessReview{
			TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SelfSubjectAccessReview"},
			Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{
				Verb: want.Verb, Group: want.Group, Resource: want.Resource, Subresource: want.Subresource, Namespace: want.Namespace, Name: want.ResourceName}},
		})
		if err != nil {
			return fmt.Errorf("encode review: %w", err)
		}
		var answer *unstructured.Unstructured
		if err := p.operation(ctx, identity, func(ctx context.Context) (err error) {
			answer, err = p.client("selfsubjectaccessreviews", "").Create(ctx, &unstructured.Unstructured{Object: review}, metav1.CreateOptions{})
			return err
		}); err != nil {
			return err
		}
		if err := json.NewEncoder(responses).Encode(answer.Object); err != nil {
			return fmt.Errorf("record preflight: %w", err)
		}
		allowed, _, _ := unstructured.NestedBool(answer.Object, "status", "allowed")
		denied, _, _ := unstructured.NestedBool(answer.Object, "status", "denied")
		evaluation, _, _ := unstructured.NestedString(answer.Object, "status", "evaluationError")
		if !allowed || denied || evaluation != "" {
			return fmt.Errorf("%+v is not allowed (denied=%v, error=%q)", want, denied, evaluation)
		}
	}
	return nil
}

func (p *probe) create(ctx context.Context, object *unstructured.Unstructured, resource string) (*unstructured.Unstructured, error) {
	var created *unstructured.Unstructured
	err := p.operation(ctx, p.config.Plan.ControlWorker("fixture-create"), func(ctx context.Context) (err error) {
		created, err = p.client(resource, object.GetNamespace()).Create(ctx, object, metav1.CreateOptions{})
		return err
	})
	return created, err
}

// seed creates the controller-identity fixtures: admission reserves them to the controller.
func (p *probe) seed(ctx context.Context) error {
	makeNamed := func(resource, namespace, name string) (*unstructured.Unstructured, error) {
		object, err := p.object(resource, namespace, name)
		if err != nil {
			return nil, err
		}
		return p.create(ctx, object, resource)
	}
	make1 := func(resource, namespace, prefix string) (*unstructured.Unstructured, error) {
		return makeNamed(resource, namespace, p.name(prefix))
	}
	makeWrite := func(resource, namespace, prefix string) (*unstructured.Unstructured, error) {
		return makeNamed(resource, namespace, p.writeName(prefix))
	}
	static := func(resource, namespace, prefix string) (*unstructured.Unstructured, error) {
		created, err := make1(resource, namespace, prefix)
		if err == nil {
			p.config.Names[nameKey(resource, namespace)] = created.GetName()
		}
		return created, err
	}
	quarantine, err := static("targetquarantines", "", "")
	if err != nil {
		return err
	}
	p.config.Fixtures[fixtureQuarantine] = quarantine
	if _, err := static("approvalnonces", "", ""); err != nil {
		return err
	}
	for namespace, prefix := range map[string]string{OperatorNamespace: "kimera-ms-", ManagedNamespace: "kimera-tl-w-"} {
		if _, err := static("leases", namespace, prefix); err != nil {
			return err
		}
	}
	for _, worker := range p.config.Plan.Workers {
		if worker.Role != RolePrimary {
			continue
		}
		switch {
		case worker.Verb == "patch" && worker.Entry.Subresource == "":
			event, err := make1(worker.Scope.Resource, worker.Scope.Namespace, "")
			if err != nil {
				return err
			}
			p.config.Fixtures[eventFixture(worker.Scope.Namespace)] = event
		case worker.Verb == "delete":
			queue := make(chan item, supplyBacklog)
			p.supply[supplyKey(worker)] = queue
			for range preseed {
				created, err := makeWrite(worker.Scope.Resource, worker.Scope.Namespace, worker.Prefix)
				if err != nil {
					return err
				}
				queue <- item{created.GetName(), string(created.GetUID()), created.GetResourceVersion()}
			}
		case worker.Verb == "update" && worker.Scope.Resource == "leases" && worker.Entry.Subresource == "":
			name := measurementObjectName(worker)
			if name == "" {
				name = p.name(worker.Prefix)
			}
			created, err := p.object(worker.Scope.Resource, worker.Scope.Namespace, name)
			if err != nil {
				die(err)
			}
			created, err = p.create(ctx, created, worker.Scope.Resource)
			if err != nil {
				return err
			}
			p.config.Fixtures[leaseFixtureKey(worker)] = created
		}
	}
	return nil
}

// canaries performs one successful operation of every class before load.
func (p *probe) canaries(ctx context.Context) error {
	write := p.config.Plan.ControlWorker("canary-write")
	read := p.config.Plan.ControlWorker("canary-read")
	for _, worker := range p.config.Plan.Workers {
		var err error
		switch worker.Role {
		case RolePrimary:
			err = p.step(ctx, write, worker)
		case RoleRead:
			err = p.read(ctx, read, worker, 0)
		case RoleWatch:
			err = p.watchCanary(ctx, worker.Scope)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", worker.ID, err)
		}
	}
	return nil
}

func (p *probe) watchCanary(ctx context.Context, target Target) error {
	id, err := NewUUID()
	if err != nil {
		return err
	}
	current := &call{identity: p.config.Plan.ControlWorker("canary-watch"), id: id}
	timeout := int64(5)
	watcher, err := p.client(target.Resource, target.Namespace).Watch(context.WithValue(ctx, callKey{}, current), metav1.ListOptions{TimeoutSeconds: &timeout})
	if err != nil {
		return fmt.Errorf("watch canary: %w", err)
	}
	watcher.Stop()
	for range watcher.ResultChan() { //nolint:revive // drain until the stream is closed
	}
	return nil
}

// informers starts the five metadata-only production informer streams and leaves them running.
func (p *probe) informers(ctx context.Context, config *rest.Config, httpClient *http.Client) error {
	scheme, err := harnesskit.Scheme()
	if err != nil {
		return err
	}
	kinds := []string{"ValidationRun", "EmergencyControl", "TargetQuarantine", "RunRecoveryRecord", "ApprovalNonce"}
	objects := make([]client.Object, 0, len(kinds))
	for _, kind := range kinds {
		object := &metav1.PartialObjectMetadata{}
		object.SetGroupVersionKind(validationv1alpha1.GroupVersion.WithKind(kind))
		objects = append(objects, object)
	}
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{validationv1alpha1.GroupVersion})
	for index, kind := range kinds {
		scope := meta.RESTScopeRoot
		if Watches[index].Namespace != "" {
			scope = meta.RESTScopeNamespace
		}
		mapper.Add(validationv1alpha1.GroupVersion.WithKind(kind), scope)
	}
	informers, err := cache.New(config, cache.Options{HTTPClient: httpClient, Scheme: scheme, Mapper: mapper, DefaultNamespaces: map[string]cache.Config{OperatorNamespace: {}}})
	if err != nil {
		return fmt.Errorf("build cache: %w", err)
	}
	go func() {
		if err := informers.Start(ctx); err != nil {
			die(fmt.Errorf("cache stopped: %w", err))
		}
	}()
	for _, object := range objects {
		if _, err := informers.GetInformer(ctx, object); err != nil {
			return fmt.Errorf("informer: %w", err)
		}
	}
	if !informers.WaitForCacheSync(ctx) {
		return errors.New("cache did not sync")
	}
	return nil
}
