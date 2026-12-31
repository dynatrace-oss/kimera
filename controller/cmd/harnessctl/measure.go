package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/kindharness/settle"
	"github.com/dynatrace-oss/kimera/controller/kindharness/writeinventory"
)

const (
	settleBase   = "tmp/kind-harness-settle"
	evidenceFile = "evidence.json"
)

// runSettleProbe is the hidden child mode of measure-settle.
func runSettleProbe(ctx context.Context, _ *app, args []string) error {
	flags := flag.NewFlagSet("settle-probe", flag.ContinueOnError)
	config := flags.String("config", "", "probe config file")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	return settle.RunProbe(ctx, *config)
}

type measurement struct {
	plan               settle.Plan
	slots              []settle.Slot
	evidence           settle.Evidence
	oracle             settle.OracleManifest
	admissionInventory auditcompare.Inventory
	admissionObjects   []*unstructured.Unstructured
}

// validationInputs projects the tree inputs into the semantic-validator shape.
func (m measurement) validationInputs() settle.EvidenceValidationInputs {
	return settle.EvidenceValidationInputs{
		Plan: m.plan, Tree: m.evidence, Oracle: m.oracle,
		AdmissionInventory: m.admissionInventory, DesiredAdmission: m.admissionObjects,
	}
}

// treeInputs derives the plan, schedule and inventory digests from the tree under test.
func (a *app) treeInputs() (measurement, error) {
	var m measurement
	controller := filepath.Join(a.root, "controller")
	// The digest counts only when the manifest regenerates byte-identically from the tree.
	writeDigest, modules, err := writeinventory.Verify(controller)
	if err != nil {
		return m, err
	}
	manifest, _, err := writeinventory.Load(filepath.Join(controller, writeinventory.ManifestPath))
	if err != nil {
		return m, err
	}
	admissionDir := filepath.Join(controller, "config", "admission")
	admission, err := auditcompare.ParseAdmissionInventory(admissionDir)
	if err != nil {
		return m, err
	}
	admissionObjects, err := harnesskit.ReadManifests(admissionDir)
	if err != nil {
		return m, err
	}
	if err := validateAdmissionObjects(admissionObjects); err != nil {
		return m, err
	}
	m.admissionInventory, m.admissionObjects = admission, admissionObjects
	grants, err := settle.ControllerGrants(filepath.Join(controller, "config", "rbac"))
	if err != nil {
		return m, err
	}
	if m.plan, err = settle.BuildPlan(manifest, grants); err != nil {
		return m, err
	}
	if m.slots, err = settle.Schedule(m.plan.Shapes); err != nil {
		return m, err
	}
	if m.oracle, err = settle.ScanSettleOracle(a.root); err != nil {
		return m, err
	}
	m.evidence = settle.Evidence{
		Shapes: m.plan.Shapes, Schedule: m.slots, Workers: m.plan.Workers, InactiveReads: m.plan.InactiveReads,
		Digests: settle.Digests{
			AdmissionInventory: admission.Digest, ControllerWriteInventory: writeDigest, ClientGoContent: modules.ClientGoModuleContentDigest,
			ClientGoWriteSurface: modules.ClientGoWriteSurfaceDigest, ControllerRuntimeContent: modules.ControllerRuntimeModuleContentDigest,
			APIServerContent: modules.APIServerModuleContentDigest, SettleMeasurementOracle: m.oracle.Digest,
		},
		Modules: settle.ModuleResolutions{
			ClientGo: manifest.ClientGoModuleResolution, ControllerRuntime: manifest.ControllerRuntimeModuleResolution, APIServer: manifest.APIServerModuleResolution,
		},
	}
	return m, nil
}

func runMeasureSettle(ctx context.Context, a *app, args []string) (err error) {
	flags := flag.NewFlagSet("measure-settle", flag.ContinueOnError)
	minor := flags.String("kube-version", os.Getenv("KUBE_VERSION"), "kubernetes minor")
	smoke := flags.Int("slots", 0, "smoke run of the first N slots; never pins")
	resume := flags.Bool("resume", false, "keep completed valid slots of a kept rehearsal cluster")
	keep := flags.Bool("keep-cluster", false, "keep the cluster after a non-fatal failure for --resume")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	resolved, version, err := a.pins.Resolve(*minor)
	if err != nil {
		return err
	}
	m, err := a.treeInputs()
	if err != nil {
		return err
	}
	dir := filepath.Join(a.root, settleBase, resolved)
	if *smoke < 0 || *smoke > len(m.slots) {
		return fmt.Errorf("--slots must be within 1..%d", len(m.slots))
	}
	if *smoke > 0 {
		dir, m.slots, m.evidence.Smoke = dir+"-smoke", m.slots[:*smoke], true
	}
	m.evidence.Minor = resolved
	run := &createRun{app: a, version: version}
	if *resume {
		var previous settle.Evidence
		if err := readJSON(filepath.Join(dir, evidenceFile), &previous); err != nil {
			return fmt.Errorf("resume: %w", err)
		}
		want := m.evidence.Digests
		want.AdmissionLiveInventory = previous.Digests.AdmissionLiveInventory
		if previous.Fatal != "" || previous.Digests != want || previous.Smoke != m.evidence.Smoke {
			return fmt.Errorf("resume: evidence is fatal (%q) or was measured on other inputs", previous.Fatal)
		}
		m.evidence, run.name = previous, previous.Cluster
		run.rt = harnesskit.RuntimeFor(a.root, run.name)
		if run.tools, err = a.tools(ctx, run.rt, run.name); err != nil {
			return err
		}
	} else {
		// Earlier evidence is retained, never overwritten.
		if _, err := os.Stat(dir); err == nil {
			if err := os.Rename(dir, dir+"."+time.Now().UTC().Format("20060102T150405")); err != nil {
				return fmt.Errorf("retain earlier evidence: %w", err)
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("inspect evidence directory: %w", err)
		}
		if err := a.sweep(ctx, false); err != nil {
			return fmt.Errorf("sweep before create: %w", err)
		}
		if run.name, err = a.drawName(ctx, ""); err != nil {
			return err
		}
		run.rt = harnesskit.RuntimeFor(a.root, run.name)
		if run.tools, err = a.tools(ctx, run.rt, run.name); err != nil {
			return err
		}
	}
	secrets := filepath.Join(run.rt.Dir, "settle-secrets")
	defer func() {
		var fatal *settle.Fatal
		if err != nil && *keep && !errors.As(err, &fatal) {
			a.logger.Warn("rehearsal cluster kept for --resume", "cluster", run.name)
			return
		}
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
		defer cancel()
		if _, loadErr := run.rt.LoadState(); loadErr == nil {
			// The evidence holds its own audit stream, so clean need not copy the whole log.
			err = errors.Join(err, run.mark(harnesskit.PhaseCaptureComplete), a.clean(cleanCtx, run.rt, run.name))
		}
	}()
	installed := &installRun{createRun: run}
	if !*resume {
		if err := installed.rehearsal(ctx, resolved); err != nil {
			return err
		}
	}
	if installed.admin, err = run.rt.AdminClients(); err != nil {
		return err
	}
	for _, path := range []string{dir, secrets} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("create directory: %w", err)
		}
	}
	if err := writeJSON(filepath.Join(dir, settle.OracleManifestName), m.oracle); err != nil {
		return err
	}
	admission, err := auditcompare.ParseAdmissionInventory(run.config("admission"))
	if err != nil {
		return err
	}
	gate := &activationGate{installRun: installed, inventory: admission, path: filepath.Join(dir, "admission-activation.jsonl")}
	if err := gate.run(ctx, "initial"); err != nil {
		return err
	}
	live, err := settle.SettleAdmissionStatus(ctx, installed.admin.Config, filepath.Join(dir, "admission-live-snapshot.json"))
	if err != nil {
		return err
	}
	identity, err := settle.Identity(ctx, installed.admin)
	if err != nil {
		return err
	}
	if *resume {
		if live != m.evidence.Digests.AdmissionLiveInventory || identity != m.evidence.Reference {
			return errors.New("resume: live admission digest or apiserver identity changed since the kept trials")
		}
	} else {
		m.evidence.Cluster, m.evidence.Reference, m.evidence.Digests.AdmissionLiveInventory = run.name, identity, live
		if m.evidence.Platform, err = settle.DetectPlatform(ctx, run.tools); err != nil {
			return err
		}
		m.evidence.Platform.NodeImage, m.evidence.Platform.KindVersion = version.NodeImage, a.pins.KindBinary.Version
	}
	nodes, err := run.tools.Nodes(ctx, run.name)
	if err != nil {
		return err
	}
	controlPlane := run.name + "-control-plane"
	if len(nodes) == 0 {
		return errors.New("rehearsal cluster has no node")
	}
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve harnessctl binary: %w", err)
	}
	env := &settle.Env{
		Admin: installed.admin, Tools: run.tools, ControlPlane: controlPlane, Executable: self, Root: a.root, Dir: dir, SecretDir: secrets,
		Measurement: "m" + strings.TrimPrefix(run.name, harnesskit.ClusterPrefix) + "-" + strings.ReplaceAll(resolved, ".", ""),
		Minor:       resolved, Plan: m.plan, LiveDigest: live, Reference: identity, Gate: gate.run, Logger: a.logger,
	}
	measureErr := env.Measure(ctx, &m.evidence, m.slots)
	_, manifestErr := settle.WriteEvidenceManifest(dir, resolved)
	if err := errors.Join(measureErr, manifestErr); err != nil {
		return err
	}
	if err := installed.canaryCleanup(ctx); err != nil {
		return err
	}
	a.logger.Info("measurement complete", "evidence", filepath.Join(dir, evidenceFile), "smoke", m.evidence.Smoke)
	return nil
}

// rehearsal builds the cluster and installs everything but the trust bundle and operator.
func (i *installRun) rehearsal(ctx context.Context, minor string) error {
	evidence, err := i.kubeconfigBefore()
	if err != nil {
		return err
	}
	if err := i.tools.ProvisionNodeImage(ctx, i.version.NodeImage); err != nil {
		return err
	}
	if err := i.prepare(minor, evidence); err != nil {
		return err
	}
	for _, step := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"network", i.createNetwork},
		{"cluster", func(ctx context.Context) error { return i.createCluster(ctx, 100) }},
		{"audit-baseline", i.auditBaseline},
		{"clients", func(context.Context) (err error) { i.admin, err = i.rt.AdminClients(); return err }},
		{"namespaces", i.namespaces},
		{"crds", i.crds},
		{"rbac", i.rbac},
		// Fixtures are seeded before the bindings that could reject them.
		{"canary-fixtures", i.canaryFixtures},
		{"admission", i.admissionObjects},
		{"kubeconfig", func(context.Context) error { return i.kubeconfigAfter() }},
	} {
		if err := step.run(ctx); err != nil {
			return fmt.Errorf("rehearsal step %s: %w", step.name, err)
		}
		i.logger.Info("step complete", "step", step.name)
	}
	return nil
}

func (i *installRun) admissionObjects(ctx context.Context) error {
	objects, err := harnesskit.ReadManifests(i.config("admission"))
	if err != nil {
		return err
	}
	if err := i.apply(ctx, objects); err != nil {
		return err
	}
	return i.liveAdmission(ctx, objects)
}

// activationGate repeats the positive denial canaries of every inventoried pair.
type activationGate struct {
	*installRun
	inventory auditcompare.Inventory
	path      string
	mu        sync.Mutex
}

func (g *activationGate) append(value map[string]any) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	value["time"] = time.Now().UTC()
	return appendJSONL(g.path, value)
}

func (g *activationGate) run(ctx context.Context, trial string) error {
	config := rest.CopyConfig(g.admin.Config)
	config.UserAgent = "kimera-admission-activation/" + harnesskit.Version + "/" + trial
	cluster, err := harnesskit.NewClients(config)
	if err != nil {
		return err
	}
	impersonated, err := harnesskit.NewClients(runDeletionConfig(g.admin.Config, config.UserAgent))
	if err != nil {
		return err
	}
	if err := g.proveRunDeletionRBAC(ctx, g.append); err != nil {
		return err
	}
	attempts := map[string]func(context.Context) error{
		"kimera-run-deletion": func(ctx context.Context) error {
			return impersonated.Kube.BatchV1().Jobs(managedNamespace).Delete(ctx, canaryDeleteJob, metav1.DeleteOptions{DryRun: []string{metav1.DryRunAll}})
		},
	}
	for _, attempt := range g.activations() {
		attempts[attempt.pair] = func(ctx context.Context) error { return attempt.attempt(ctx, cluster.Client) }
	}
	// The run-deletion canary needs its precreated Job.
	if err := g.admin.Client.Get(ctx, client.ObjectKey{Namespace: managedNamespace, Name: canaryDeleteJob}, &batchv1.Job{}); err != nil {
		return fmt.Errorf("deletion canary fixture: %w", err)
	}
	if len(attempts) != len(g.inventory.Entries) {
		return fmt.Errorf("%d canaries for %d inventoried pairs", len(attempts), len(g.inventory.Entries))
	}
	var group sync.WaitGroup
	failures := make([]error, len(g.inventory.Entries))
	for index, entry := range g.inventory.Entries {
		pair := strings.TrimSuffix(entry.PolicyName, ".validation.kimera.dev")
		attempt, ok := attempts[pair]
		if !ok {
			return fmt.Errorf("inventoried pair %s has no activation canary", pair)
		}
		group.Add(1)
		go func() {
			defer group.Done()
			failures[index] = harnesskit.Poll(ctx, time.Minute, 2*time.Second, func(ctx context.Context) (bool, error) {
				err := attempt(ctx)
				proven, info := denial(err, entry.CausePrefix())
				record := map[string]any{"trial": trial, "pair": pair, "dryRun": true, "proven": proven, "result": info}
				if pair == "kimera-run-deletion" {
					record["impersonateUser"] = controllerUser
					record["impersonateGroups"] = runDeletionGroups
				}
				if recordErr := g.append(record); recordErr != nil {
					return true, recordErr
				}
				switch {
				case proven:
					return true, nil
				case apierrors.IsForbidden(err):
					return true, fmt.Errorf("%s canary forbidden: %w", pair, err)
				}
				return false, fmt.Errorf("%s not yet denied: %v", pair, info)
			})
		}()
	}
	group.Wait()
	return errors.Join(failures...)
}

// runSelectPin combines both minors' evidence into pins.yaml.
func runSelectPin(_ context.Context, a *app, args []string) error {
	if err := parseNoFlags("select-settle-pin", args); err != nil {
		return err
	}
	m, err := a.treeInputs()
	if err != nil {
		return err
	}
	return selectPin(a.root, m)
}

// validateEvidenceMinors runs the full semantic validation of both per-minor raw evidence roots.
func validateEvidenceMinors(root string, inputs measurement) (map[string]settle.ValidatedMinorEvidence, error) {
	out := map[string]settle.ValidatedMinorEvidence{}
	ids := map[string]string{}
	for _, minor := range []string{"1.30", "1.35"} {
		validated, err := settle.ValidateMinorEvidence(root, minor, inputs.validationInputs())
		if err != nil {
			return nil, err
		}
		for _, trial := range validated.Evidence.Trials {
			if other, exists := ids[trial.TrialID]; exists {
				return nil, fmt.Errorf("trial identifier %s appears in minors %s and %s", trial.TrialID, other, minor)
			}
			ids[trial.TrialID] = minor
		}
		out[minor] = validated
	}
	return out, nil
}

// runValidateSettleEvidence recomputes the raw-evidence semantics of both minors from the checkout.
func runValidateSettleEvidence(_ context.Context, a *app, args []string) error {
	if err := parseNoFlags("validate-settle-evidence", args); err != nil {
		return err
	}
	m, err := a.treeInputs()
	if err != nil {
		return err
	}
	validated, err := validateEvidenceMinors(a.root, m)
	if err != nil {
		return err
	}
	for _, minor := range []string{"1.30", "1.35"} {
		v := validated[minor]
		fmt.Printf("settle-evidence-valid minor=%s evidenceSHA256=%s manifestSHA256=%s fileSetSHA256=%s oracleSHA256=%s\n",
			minor, v.EvidenceSHA256, v.ManifestSHA256, v.FileSetSHA256, v.OracleSHA256)
	}
	return nil
}

// selectPin pins only full evidence of both minors measured on the tree under test.
func selectPin(root string, inputs measurement) error {
	tree := inputs.evidence
	pinsPath := filepath.Join(root, "controller", "kindharness", "config", "pins.yaml")
	pins, err := os.ReadFile(pinsPath)
	if err != nil {
		return fmt.Errorf("read pins: %w", err)
	}
	entry, existing, pinErr := settle.ReadPin(pins)
	validated, err := validateEvidenceMinors(root, inputs)
	if err != nil {
		return err
	}
	bundles, summaries := []settle.Evidence{}, map[string]settle.MinorSummary{}
	for _, minor := range []string{"1.30", "1.35"} {
		v := validated[minor]
		bundles = append(bundles, v.Evidence)
		summaries[minor] = settle.Summarize(v.Evidence, v.EvidenceSHA256, v.ManifestSHA256, v.FileSetSHA256)
	}
	previous, provenance := time.Duration(0), settle.PreviousEvidence{Transition: settle.TransitionRebaselineZero}
	if pinErr == nil {
		if _, err := settle.VerifyPin(root, entry, tree); err == nil {
			if raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(entry.Evidence))); err == nil {
				previous = existing
				provenance = settle.PreviousEvidence{Transition: settle.TransitionCarriedVerified, EvidenceReference: entry.Evidence, EvidenceSHA256: digest(string(raw))}
			}
		}
	}
	value, err := settle.SelectPin(bundles[0], bundles[1], previous)
	if err != nil {
		return err
	}
	bundle, err := json.MarshalIndent(settle.NewBundle(value, previous, provenance, summaries), "", " ")
	if err != nil {
		return fmt.Errorf("encode bundle: %w", err)
	}
	bundle = append(bundle, '\n')
	reference := settle.BundleDir + "/" + settle.BundleName(bundle)
	if err := os.MkdirAll(filepath.Join(root, settle.BundleDir), 0o750); err != nil {
		return fmt.Errorf("create evidence directory: %w", err)
	}
	bundlePath := filepath.Join(root, filepath.FromSlash(reference))
	existingBundle, readErr := os.ReadFile(bundlePath)
	switch {
	case readErr == nil && !bytes.Equal(existingBundle, bundle):
		return fmt.Errorf("evidence path %s contains different bytes", reference)
	case readErr == nil:
		// The content-addressed file is already correct.
	case errors.Is(readErr, fs.ErrNotExist):
		if err := harnesskit.WriteFileAtomic(bundlePath, bundle); err != nil {
			return err
		}
	default:
		return fmt.Errorf("read existing evidence bundle: %w", readErr)
	}
	updated, err := settle.UpdatePins(pins, settle.PinEntry{
		Settle: fmt.Sprintf("%ds", int64(value/time.Second)), Evidence: reference, Digests: tree.Digests.Tree().Pins(),
	})
	if err != nil {
		return err
	}
	return harnesskit.WriteFileAtomic(pinsPath, updated)
}

// runVerifyPin recomputes the committed pin from tracked inputs only; no cluster or local evidence.
func runVerifyPin(_ context.Context, a *app, args []string) error {
	if err := parseNoFlags("verify-settle-pin", args); err != nil {
		return err
	}
	m, err := a.treeInputs()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(a.root, "controller", "kindharness", "config", "pins.yaml"))
	if err != nil {
		return fmt.Errorf("read pins: %w", err)
	}
	entry, _, err := settle.ReadPin(raw)
	if err != nil {
		return err
	}
	value, err := settle.VerifyPin(a.root, entry, m.evidence)
	if err != nil {
		return err
	}
	a.logger.Info("settle pin reproduced", "pin", value)
	return nil
}
