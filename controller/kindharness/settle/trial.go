package settle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/operations/opoutwrite"
)

const (
	steadyWindow   = 10 * time.Second
	readyBound     = 2 * time.Minute
	reapBound      = 5 * time.Second
	drainBound     = 30 * time.Second
	pollInterval   = 200 * time.Millisecond
	tokenSeconds   = int64(900)
	noiseNamespace = "kimera-settle-noise"
	noiseAgent     = "kimera-settle-noise/" + harnesskit.Version
	cleanupAgent   = "kimera-settle-cleanup/" + harnesskit.Version
	controllerSA   = "kimera-controller"

	cleanupParallel = 16
	cleanupBound    = 10 * time.Minute
)

// Fatal is a measurement-fatal class, outside the rerunnable invalid-trial budget.
type Fatal struct {
	Class string
	Err   error
}

func (f *Fatal) Error() string { return f.Class + ": " + f.Err.Error() }

// Unwrap exposes the cause.
func (f *Fatal) Unwrap() error { return f.Err }

// TrialRecord is <trial>/trial.json.
type TrialRecord struct {
	TrialID             string                     `json:"trialId"`
	Slot                int                        `json:"slot"`
	Noisy               bool                       `json:"noisy"`
	Assigned            []string                   `json:"assignedShapes"`
	Valid               bool                       `json:"protocolValid"`
	Censored            bool                       `json:"rightCensored"`
	PinInput            time.Duration              `json:"pinInputNanos"`
	AdmissionLiveDigest string                     `json:"admissionLiveInventoryDigest"`
	KillIntent          int64                      `json:"killIntentMonoNanos"`
	Reap                int64                      `json:"reapMonoNanos"`
	KillIntentWall      time.Time                  `json:"killIntentWallUTC"`
	ReapWall            time.Time                  `json:"reapWallUTC"`
	ProbeExit           string                     `json:"probeExitStatus"`
	TokenExpires        string                     `json:"tokenExpiresAt"`
	TokenSHA256         string                     `json:"tokenSHA256"`
	NoiseWrites         int                        `json:"noiseWrites"`
	Persist             PersistResult              `json:"journal"`
	Env                 ChildEnvRecord             `json:"childEnvironment"`
	Judgement           Judgement                  `json:"judgement"`
	Health              auditcompare.HealthVerdict `json:"auditHealth"`
}

// Env is the rehearsal cluster one minor's trials run in.
type Env struct {
	Admin              *harnesskit.Clients
	Tools              harnesskit.Tools
	ControlPlane       string
	Executable, Root   string
	Dir, SecretDir     string
	Measurement, Minor string
	Plan               Plan
	LiveDigest         string
	Reference          auditcompare.APIServerIdentity
	// Gate runs the admission activation canaries with the trial's activation userAgent.
	Gate   func(ctx context.Context, trialID string) error
	Logger *slog.Logger
}

// Identity reads the apiserver continuity triple in the health-gate shape.
func Identity(ctx context.Context, admin *harnesskit.Clients) (auditcompare.APIServerIdentity, error) {
	id, err := harnesskit.APIServerIdentity(ctx, admin)
	return auditcompare.APIServerIdentity{PodUID: id.UID, ContainerID: id.ContainerID, RestartCount: id.RestartCount}, err
}

func writeJSONFile(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return harnesskit.WriteFileAtomic(path, data)
}

func readQueries(path string) (map[string]Query, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read query records: %w", err)
	}
	return readQueriesBytes(data)
}

// readQueriesBytes strictly parses the child-written keyed query records; a client retry keeps its first record.
func readQueriesBytes(data []byte) (map[string]Query, error) {
	lines, err := strictJSONLines("queries.jsonl", data)
	if err != nil {
		return nil, err
	}
	out := map[string]Query{}
	for index, line := range lines {
		var query Query
		if err := DecodeStrictJSON(line, &query); err != nil {
			return nil, fmt.Errorf("query record %d: %w", index+1, err)
		}
		if query.Key == "" || !strings.HasPrefix(query.Path, "/") {
			return nil, fmt.Errorf("query record %d has an empty key or invalid path", index+1)
		}
		parsed, err := url.ParseQuery(query.Raw)
		if err != nil {
			return nil, fmt.Errorf("query record %d rawQuery: %w", index+1, err)
		}
		for _, values := range parsed {
			slices.Sort(values)
		}
		equal, err := CanonicalJSONEqual(parsed, query.Canonical)
		if err != nil {
			return nil, err
		}
		if !equal {
			return nil, fmt.Errorf("query record %d canonical parameters differ from rawQuery", index+1)
		}
		if _, exists := out[query.Key]; !exists {
			out[query.Key] = query
		}
	}
	return out, nil
}

type trial struct {
	*Env
	id, dir string
	record  TrialRecord
}

func (t *trial) path(name string) string { return filepath.Join(t.dir, name) }

func prepareChildRecordFiles(dir string) error {
	for _, name := range []string{"queries.jsonl", "authorization-preflight.jsonl", "child-env.json"} {
		file, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("create empty child record %s: %w", name, err)
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("close empty child record %s: %w", name, err)
		}
	}
	return nil
}

// RunTrial runs one slot attempt. A protocol-invalid trial is a record; an error stops the
// measurement, and a *Fatal error discards it.
func (e *Env) RunTrial(ctx context.Context, slot Slot, attempt int) (TrialRecord, error) {
	t := &trial{Env: e, id: fmt.Sprintf("%s-s%02d-a%d", e.Measurement, slot.Index, attempt)}
	t.dir = filepath.Join(e.Dir, "trials", t.id)
	t.record = TrialRecord{TrialID: t.id, Slot: slot.Index, Noisy: slot.Noisy, Assigned: slot.Shapes, AdmissionLiveDigest: e.LiveDigest}
	if err := os.MkdirAll(filepath.Dir(t.dir), 0o700); err != nil {
		return t.record, fmt.Errorf("create trials directory: %w", err)
	}
	// Mkdir, so a trial ID is never reused.
	if err := os.Mkdir(t.dir, 0o700); err != nil {
		return t.record, fmt.Errorf("create trial directory: %w", err)
	}
	if err := e.Gate(ctx, t.id); err != nil {
		return t.record, &Fatal{"admission-activation-loss", err}
	}
	monitor, err := StartAdmissionMonitor(ctx, e.Admin.Config, e.LiveDigest)
	if err != nil {
		return t.record, err
	}
	before, err := harnesskit.ScrapeMetrics(ctx, e.Admin)
	if err != nil {
		return t.record, err
	}
	identity, err := Identity(ctx, e.Admin)
	if err != nil {
		return t.record, err
	}
	if identity != e.Reference {
		return t.record, &Fatal{"apiserver-identity-discontinuity", fmt.Errorf("%+v, reference %+v", identity, e.Reference)}
	}
	started := time.Now()
	load, err := t.load(ctx)
	if err != nil {
		return t.record, err
	}
	if err := e.Gate(ctx, t.id); err != nil {
		return t.record, &Fatal{"admission-activation-loss", err}
	}
	if err := monitor.Stop(ctx); err != nil {
		return t.record, err
	}
	if err := t.health(ctx, before, started); err != nil {
		return t.record, err
	}
	t.judge(load)
	cleanupErr := t.cleanup(ctx)
	t.record.Valid = len(t.record.Judgement.Reasons) == 0
	if err := writeJSONFile(t.path("trial.json"), t.record); err != nil {
		return t.record, errors.Join(err, cleanupErr)
	}
	return t.record, cleanupErr
}

type loadResult struct {
	events []Observation
}

// load spawns the probe, kills it after the steady window and samples its audit tail.
func (t *trial) load(ctx context.Context) (result loadResult, err error) {
	config, err := t.setup(ctx)
	if err != nil {
		return result, fmt.Errorf("fixture setup: %w", err)
	}
	defer func() { err = errors.Join(err, os.Remove(config.TokenFile)) }()
	configPath := t.path("probe-config.json")
	if err := writeJSONFile(configPath, config); err != nil {
		return result, err
	}
	auditFile, err := os.OpenFile(t.path("audit-first-seen.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return result, fmt.Errorf("create audit record: %w", err)
	}
	defer func() { err = errors.Join(err, auditFile.Close()) }()
	tail, err := StartAuditTail(ctx, t.Tools, t.ControlPlane, UserAgentPrefix+t.id, auditFile)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, tail.Stop()) }()
	if t.record.Noisy {
		stop, err := t.noise(ctx)
		if err != nil {
			return result, err
		}
		defer func() {
			writes, _ := stop()
			t.record.NoiseWrites = writes
		}()
	}
	t0, err := t.drive(ctx, configPath)
	if err != nil {
		return result, err
	}
	sampler := Sampler{T0: t0}
	for {
		if result.events, err = tail.Events(); err != nil {
			return result, err
		}
		for _, observed := range result.events {
			sampler.Observe(observed.FirstSeen)
		}
		now, err := MonoNanos()
		if err != nil {
			return result, err
		}
		if sampler.Done(now) {
			result.events, err = tail.Final()
			return result, err
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// drive owns the probe child from spawn to reap and returns t0.
func (t *trial) drive(ctx context.Context, configPath string) (int64, error) {
	journal, err := CreateJournalFile(t.path("operation-journal.jsonl"))
	if err != nil {
		return 0, err
	}
	stderr, err := os.OpenFile(t.path("probe-stderr.log"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("create probe log: %w", err)
	}
	defer func() { _ = stderr.Close() }() // diagnostics only
	read, write, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("journal pipe: %w", err)
	}
	defer func() { _ = read.Close() }() // drained to EOF below
	if err := prepareChildRecordFiles(t.dir); err != nil {
		return 0, err
	}
	cmd := ProbeCommand(t.Executable, "settle-probe", "--config", configPath)
	cmd.Dir, cmd.Stdout, cmd.Stderr = t.Root, write, stderr
	if err := errors.Join(cmd.Start(), write.Close()); err != nil {
		return 0, fmt.Errorf("start probe: %w", err)
	}
	persisted := make(chan PersistResult, 1)
	go func() { persisted <- journal.Persist(read) }()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	// Validity reasons are not appended here: ScanTrial derives them from the recorded facts.
	ready := false
	for deadline := time.After(readyBound); !ready; {
		select {
		case err := <-exited:
			exited <- err
		case <-deadline:
		case <-ctx.Done():
			return 0, errors.Join(ctx.Err(), cmd.Process.Kill())
		case <-time.After(pollInterval):
			_, err := os.Stat(t.path("ready"))
			ready = err == nil
			continue
		}
		break
	}
	if ready {
		select {
		case <-time.After(steadyWindow):
		case <-ctx.Done():
			return 0, errors.Join(ctx.Err(), cmd.Process.Kill())
		}
	}
	t.record.KillIntentWall = time.Now().UTC()
	t0, err := MonoNanos()
	if err != nil {
		return 0, errors.Join(err, cmd.Process.Kill())
	}
	_ = cmd.Process.Kill() // a kill error means the child already died, which ProbeExit records
	select {
	case err := <-exited:
		t.record.ProbeExit = fmt.Sprint(err)
	case <-time.After(reapBound):
	}
	t.record.KillIntent = t0
	if t.record.Reap, err = MonoNanos(); err != nil {
		return 0, err
	}
	t.record.ReapWall = time.Now().UTC()
	select {
	case t.record.Persist = <-persisted:
	case <-time.After(drainBound):
	}
	return t0, nil
}

func (t *trial) judge(load loadResult) {
	scan := TrialScan{
		Plan: t.Plan, Minor: t.Minor, TrialID: t.id, Assigned: t.record.Assigned,
		Noisy: t.record.Noisy, NoiseWrites: t.record.NoiseWrites, ProbeExit: t.record.ProbeExit,
		T0: t.record.KillIntent, Persist: t.record.Persist, Events: load.events,
	}
	scan.JournalBytes, _ = os.ReadFile(t.path("operation-journal.jsonl"))
	scan.QueriesRaw, _ = os.ReadFile(t.path("queries.jsonl"))
	scan.EnvRaw, _ = os.ReadFile(t.path("child-env.json"))
	scan.AuthzRaw, _ = os.ReadFile(t.path("authorization-preflight.jsonl"))
	_, readyErr := os.Stat(t.path("ready"))
	scan.ReadyPresent = readyErr == nil
	var env ChildEnvRecord
	_ = DecodeStrictJSON(scan.EnvRaw, &env)
	if env.ChildEnvKeys == nil {
		env.ChildEnvKeys = []string{}
	}
	if env.KubeFeatureEnvKeys == nil {
		env.KubeFeatureEnvKeys = []string{}
	}
	t.record.Env = env
	verdict, censored, pinInput := ScanTrial(scan)
	t.record.Judgement = verdict
	t.record.Censored, t.record.PinInput = censored, pinInput
}

// health applies the audit-backend gate to this trial; any failure is fatal.
func (t *trial) health(ctx context.Context, before []byte, since time.Time) error {
	after, err := harnesskit.ScrapeMetrics(ctx, t.Admin)
	if err != nil {
		return &Fatal{"audit-health", err}
	}
	identity, err := Identity(ctx, t.Admin)
	if err != nil {
		return &Fatal{"audit-health", err}
	}
	pod, err := harnesskit.APIServerPod(ctx, t.Admin)
	if err != nil {
		return &Fatal{"audit-health", err}
	}
	from := metav1.NewTime(since.Add(-time.Minute))
	log, err := t.Admin.Kube.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, podLogOptions(from)).DoRaw(ctx)
	if err != nil {
		return &Fatal{"audit-health", err}
	}
	if log == nil {
		log = []byte{}
	}
	t.record.Health = auditcompare.EvaluateHealth(auditcompare.HealthInput{BaselineMetrics: before, FinalMetrics: after, APIServerLog: log, Before: t.Reference, After: identity})
	if !t.record.Health.Healthy {
		return &Fatal{"audit-health", errors.New(strings.Join(t.record.Health.Failures, "; "))}
	}
	return nil
}

func (t *trial) controllerToken(ctx context.Context) (string, metav1.Time, error) {
	seconds := tokenSeconds
	request, err := t.Admin.Kube.CoreV1().ServiceAccounts(OperatorNamespace).CreateToken(ctx, controllerSA,
		&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: &seconds}}, metav1.CreateOptions{})
	if err != nil {
		return "", metav1.Time{}, fmt.Errorf("mint controller token: %w", err)
	}
	return request.Status.Token, request.Status.ExpirationTimestamp, nil
}

type fixtureSpec struct{ key, resource, namespace string }

var setupFixtures = []fixtureSpec{
	{FixtureRunStatus, "validationruns", OperatorNamespace},
	{FixtureRunFinalizer, "validationruns", OperatorNamespace},
	{FixtureApproval, "validationapprovals", OperatorNamespace},
	{FixtureRecord, "runrecoveryrecords", ""},
	{FixtureControl, "emergencycontrols", ""},
	{"operationoutputs", "operationoutputs", OperatorNamespace},
	{"recipe", "validationrecipes", ""},
}

// setup creates the cluster-admin fixtures and the trial credential.
func (t *trial) setup(ctx context.Context) (ProbeConfig, error) {
	var config ProbeConfig
	review, err := t.Admin.Kube.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return config, fmt.Errorf("setup identity: %w", err)
	}
	runUID, err := NewUUID()
	if err != nil {
		return config, err
	}
	client, err := monitorClient(t.Admin.Config, harnesskit.AdminUserAgent)
	if err != nil {
		return config, err
	}
	config = ProbeConfig{
		Trial: t.id, Host: t.Admin.Config.Host, CAData: t.Admin.Config.CAData, TokenFile: filepath.Join(t.SecretDir, t.id+".token"), Plan: t.Plan, RunUID: runUID,
		QueriesPath: t.path("queries.jsonl"), AuthzPath: t.path("authorization-preflight.jsonl"), ReadyPath: t.path("ready"), EnvPath: t.path("child-env.json"),
		Fixtures: map[string]*unstructured.Unstructured{}, Names: map[string]string{},
	}
	digests := map[string]string{}
	for _, spec := range setupFixtures {
		name := "settle-" + t.id + "-" + spec.key
		if spec.resource == "operationoutputs" {
			name = opoutwrite.Name(config.RunUID)
		}
		object, err := BuildObject(ObjectSpec{Resource: spec.resource, Namespace: spec.namespace, Name: name, Trial: t.id, UID: config.RunUID, Actor: review.Status.UserInfo.Username})
		if err != nil {
			return config, err
		}
		if spec.key == FixtureRunFinalizer {
			object.SetFinalizers([]string{"validation.kimera.dev/run-cleanup"})
		}
		if spec.resource == "operationoutputs" {
			controller, noBlock := true, false
			object.SetOwnerReferences([]metav1.OwnerReference{{
				APIVersion: "validation.kimera.dev/v1alpha1", Kind: "ValidationRun",
				Name: config.Names[nameKey("validationruns", OperatorNamespace)], UID: types.UID(config.RunUID),
				Controller: &controller, BlockOwnerDeletion: &noBlock,
			}})
		}
		definition, err := json.Marshal(object.Object)
		if err != nil {
			return config, fmt.Errorf("encode fixture: %w", err)
		}
		definitionDigest := sha(definition)
		digests[spec.key] = definitionDigest
		if spec.key != FixtureRunFinalizer {
			if _, exists := digests[spec.resource]; !exists {
				digests[spec.resource] = definitionDigest
			}
		}
		created, err := client.Resource(Resource(spec.resource)).Namespace(spec.namespace).Create(ctx, object, metav1.CreateOptions{})
		if err != nil {
			return config, fmt.Errorf("create %s: %w", spec.key, err)
		}
		if spec.key == FixtureRunStatus {
			config.RunUID = string(created.GetUID())
		}
		config.Fixtures[spec.key] = created
		if spec.key != FixtureRunFinalizer {
			config.Names[nameKey(spec.resource, spec.namespace)] = name
		}
	}
	if err := writeJSONFile(t.path("fixture-digests.json"), digests); err != nil {
		return config, err
	}
	token, expires, err := t.controllerToken(ctx)
	if err != nil {
		return config, err
	}
	t.record.TokenExpires, t.record.TokenSHA256 = expires.UTC().Format(time.RFC3339), sha([]byte(token))
	return config, harnesskit.WriteFileAtomic(config.TokenFile, []byte(token))
}

func sha(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// noise creates and updates ConfigMaps until stopped.
func (t *trial) noise(ctx context.Context) (func() (int, error), error) {
	if err := harnesskit.EnsureNamespace(ctx, t.Admin, noiseNamespace); err != nil {
		return nil, err
	}
	config := rest.CopyConfig(t.Admin.Config)
	config.UserAgent = noiseAgent
	clients, err := harnesskit.NewClients(config)
	if err != nil {
		return nil, err
	}
	maps := clients.Kube.CoreV1().ConfigMaps(noiseNamespace)
	ctx, cancel := context.WithCancel(ctx)
	var group sync.WaitGroup
	var writes int
	var failure error
	group.Add(1)
	go func() {
		defer group.Done()
		for n := 0; ctx.Err() == nil; n++ {
			object := noiseMap(t.id+"-"+strconv.Itoa(n%50), strconv.Itoa(n))
			_, err := maps.Create(ctx, object, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(err) {
				_, err = maps.Update(ctx, object, metav1.UpdateOptions{})
			}
			switch {
			case err == nil:
				writes++
			case ctx.Err() == nil:
				failure = err
			}
		}
	}()
	return func() (int, error) { cancel(); group.Wait(); return writes, failure }, nil
}

var cleanupScope = []Target{
	{Resource: "validationruns", Namespace: OperatorNamespace}, {Resource: "validationapprovals", Namespace: OperatorNamespace},
	{Resource: "leases", Namespace: OperatorNamespace}, {Resource: "events", Namespace: OperatorNamespace},
	{Resource: "operationoutputs", Namespace: OperatorNamespace}, {Resource: "approvalnonces"}, {Resource: "targetquarantines"},
	{Resource: "runrecoveryrecords"}, {Resource: "emergencycontrols"}, {Resource: "validationrecipes"},
	{Resource: "leases", Namespace: ManagedNamespace}, {Resource: "events", Namespace: ManagedNamespace},
	{Resource: "services", Namespace: ManagedNamespace}, {Resource: "deployments", Namespace: ManagedNamespace},
	{Resource: "statefulsets", Namespace: ManagedNamespace}, {Resource: "daemonsets", Namespace: ManagedNamespace},
	{Resource: "networkpolicies", Namespace: ManagedNamespace},
}

var collections = []string{"approvalnonces", "targetquarantines", "operationoutputs", "events"}

// cleanup removes finalizers and locks as the controller, the rest as cluster-admin, and
// waits for absence; its failure stops further trials.
func (t *trial) cleanup(ctx context.Context) error {
	token, _, err := t.controllerToken(ctx)
	if err != nil {
		return err
	}
	config := rest.AnonymousClientConfig(t.Admin.Config)
	config.BearerToken, config.UserAgent, config.QPS = token, cleanupAgent, -1
	controller, err := dynamic.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("cleanup client: %w", err)
	}
	unthrottled := rest.CopyConfig(t.Admin.Config)
	unthrottled.QPS = -1
	admin, err := monitorClient(unthrottled, cleanupAgent)
	if err != nil {
		return err
	}
	selector := metav1.ListOptions{LabelSelector: TrialLabel + "=" + t.id}
	background := metav1.DeletePropagationBackground
	options := metav1.DeleteOptions{PropagationPolicy: &background}
	remove := func(ctx context.Context, target Target) error {
		objects := admin.Resource(Resource(target.Resource)).Namespace(target.Namespace)
		// The high-volume families go in one collection call each.
		if slices.Contains(collections, target.Resource) {
			return objects.DeleteCollection(ctx, options, selector)
		}
		list, err := objects.List(ctx, selector)
		if err != nil {
			return err
		}
		owner := objects
		if target.Resource == "leases" {
			owner = controller.Resource(Resource(target.Resource)).Namespace(target.Namespace)
		}
		var group sync.WaitGroup
		slots := make(chan struct{}, cleanupParallel)
		failures := make(chan error, len(list.Items))
		for _, item := range list.Items {
			group.Add(1)
			slots <- struct{}{}
			go func() {
				defer func() { <-slots; group.Done() }()
				if target.Resource == "validationruns" && len(item.GetFinalizers()) != 0 {
					item.SetFinalizers(nil)
					if _, err := controller.Resource(Resource(target.Resource)).Namespace(target.Namespace).Update(ctx, &item, metav1.UpdateOptions{}); err != nil {
						failures <- fmt.Errorf("remove finalizer of %s: %w", item.GetName(), err)
						return
					}
				}
				if err := owner.Delete(ctx, item.GetName(), options); err != nil && !apierrors.IsNotFound(err) {
					failures <- err
				}
			}()
		}
		group.Wait()
		close(failures)
		var errs []error
		for err := range failures {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}
	// A large collection can outlive one request, so deletion repeats until absence.
	return harnesskit.Poll(ctx, cleanupBound, time.Second, func(ctx context.Context) (bool, error) {
		var errs []error
		for _, target := range cleanupScope {
			if err := remove(ctx, target); err != nil {
				errs = append(errs, fmt.Errorf("delete %s: %w", target.Resource, err))
				continue
			}
			list, err := admin.Resource(Resource(target.Resource)).Namespace(target.Namespace).List(ctx, selector)
			if err != nil || len(list.Items) != 0 {
				errs = append(errs, fmt.Errorf("%s not yet absent: %v", target.Resource, err))
			}
		}
		return len(errs) == 0, errors.Join(errs...)
	})
}

// Measure runs every slot without a valid trial, saving evidence after each.
func (e *Env) Measure(ctx context.Context, evidence *Evidence, slots []Slot) error {
	save := func() error {
		evidence.InvalidTrials, evidence.CensoredTrials = evidence.Invalid(), 0
		for _, trial := range evidence.Trials {
			if trial.Censored {
				evidence.CensoredTrials++
			}
		}
		return writeJSONFile(filepath.Join(e.Dir, "evidence.json"), evidence)
	}
	for _, slot := range slots {
		for {
			if _, ok := evidence.ValidSlot(slot.Index); ok {
				break
			}
			// An interrupted attempt left its directory; never reuse its ID.
			attempt := 1
			for {
				if _, err := os.Stat(filepath.Join(e.Dir, "trials", fmt.Sprintf("%s-s%02d-a%d", e.Measurement, slot.Index, attempt))); err != nil {
					break
				}
				attempt++
			}
			record, err := e.RunTrial(ctx, slot, attempt)
			var fatal *Fatal
			if errors.As(err, &fatal) {
				evidence.Fatal = fatal.Error()
				return errors.Join(err, save())
			}
			if err != nil {
				return errors.Join(err, save())
			}
			evidence.Trials = append(evidence.Trials, record)
			e.Logger.Info("trial", "id", record.TrialID, "valid", record.Valid, "censored", record.Censored, "pinInput", record.PinInput, "reasons", record.Judgement.Reasons)
			if err := save(); err != nil {
				return err
			}
			if evidence.Invalid() > MaxInvalidTrials {
				return fmt.Errorf("%d protocol-invalid trials: the measurement of this minor failed", evidence.Invalid())
			}
		}
	}
	return nil
}
