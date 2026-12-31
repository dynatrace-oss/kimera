package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

func runClean(ctx context.Context, a *app, args []string) error {
	rt, name, err := a.selected(flag.NewFlagSet("clean", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	return a.clean(ctx, rt, name)
}

// clean captures evidence once, deletes, verifies absence and compares the kubeconfigs.
func (a *app) clean(ctx context.Context, rt harnesskit.Runtime, name string) error {
	unlock, err := rt.Lock("clean")
	if err != nil {
		return err
	}
	defer unlock()
	state, err := rt.LoadState()
	if err != nil {
		return err
	}
	tools, err := a.tools(ctx, rt, name)
	if err != nil {
		return err
	}
	if _, cleaned := state.Phases[harnesskit.PhaseCleaned]; !cleaned {
		a.capture(ctx, rt, state, tools)
	}
	report := tools.DeleteCluster(ctx, name, rt.Kubeconfig())
	mismatch := a.compareAfterDelete(rt)
	record := map[string]any{"time": time.Now().UTC(), "cluster": name, "errors": report.Errors, "residue": report.Residue, "kubeconfigUnchanged": mismatch == nil}
	if err := appendJSONL(rt.Artifact("cleanup-verification.jsonl"), record); err != nil {
		return err
	}
	if len(report.Residue) != 0 {
		return errors.Join(fmt.Errorf("residue after deletion: %v (%v)", report.Residue, report.Errors), mismatch)
	}
	if err := rt.UpdateState(func(s *harnesskit.State) error { s.Mark(harnesskit.PhaseCleaned); return nil }); err != nil {
		return err
	}
	a.logger.Info("cluster deleted and verified absent", "cluster", name)
	return mismatch
}

// capture is best effort and never overwrites a non-empty artifact.
func (a *app) capture(ctx context.Context, rt harnesskit.Runtime, state *harnesskit.State, tools harnesskit.Tools) {
	warn := func(step string, err error) {
		if err != nil {
			a.logger.Warn("capture failed", "step", step, "error", err)
		}
	}
	snapshot, err := harnesskit.Snapshot(state)
	if err == nil {
		err = harnesskit.WriteFileAtomic(rt.Artifact("state.snapshot.json"), snapshot)
	}
	warn("state", err)
	if _, ok := state.Phases[harnesskit.PhaseClusterCreated]; !ok {
		return
	}
	if _, ok := state.Phases[harnesskit.PhaseInstalled]; ok && !nonEmpty(rt.Artifact("operator-logs.txt")) {
		warn("operator logs", captureOperatorLogs(ctx, rt))
	}
	if _, ok := state.Phases[harnesskit.PhaseCaptureComplete]; !ok {
		if entries, err := os.ReadDir(rt.Artifact("audit-capture")); errors.Is(err, fs.ErrNotExist) || len(entries) == 0 {
			_, err := tools.DockerOut(ctx, "cp", state.ClusterName+"-control-plane:/var/log/kubernetes", rt.Artifact("audit-capture-unevaluated"))
			warn("audit", err)
		}
	}
	if _, ok := state.Phases[harnesskit.PhaseInstalled]; !ok {
		_, err := tools.Run(ctx, nil, tools.Kind, "export", "logs", rt.Artifact("cluster-state"), "--name", state.ClusterName)
		warn("cluster logs", err)
	}
}

func (a *app) compareAfterDelete(rt harnesskit.Runtime) error {
	path := rt.Artifact("kubeconfig-evidence.json")
	var evidence harnesskit.KubeconfigEvidence
	if err := readJSON(path, &evidence); err != nil {
		return err
	}
	after, err := harnesskit.CaptureFiles(evidence.Paths)
	if err != nil {
		return err
	}
	evidence.AfterDelete = after
	if err := writeJSON(path, evidence); err != nil {
		return err
	}
	return harnesskit.CompareCaptures(evidence.BeforeCreate, after)
}

func nonEmpty(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Size() > 0
}

func appendJSONL(path string, value any) (err error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode record: %w", err)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	_, err = file.Write(append(encoded, '\n'))
	return err
}

// sweep removes expired harness clusters left by killed processes.
func (a *app) sweep(ctx context.Context, all bool) error {
	ttl, err := sweepTTL()
	if err != nil {
		return err
	}
	tools, err := a.tools(ctx, harnesskit.RuntimeFor(a.root, "sweep"), "sweep")
	if err != nil {
		return err
	}
	ages, err := tools.ClusterAges(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range harnesskit.SweepCandidates(ages, time.Now(), ttl, all) {
		a.logger.Warn("sweeping harness cluster", "cluster", name)
		rt := harnesskit.RuntimeFor(a.root, name)
		if _, err := rt.LoadState(); err == nil {
			errs = append(errs, a.clean(ctx, rt, name), preserveAudit(a.root, rt, name))
			continue
		}
		report := tools.DeleteCluster(ctx, name, rt.Kubeconfig())
		if len(report.Residue) != 0 {
			errs = append(errs, fmt.Errorf("sweep left residue %v", report.Residue))
		}
	}
	return errors.Join(errs...)
}

// preserveAudit copies audit captures of a swept runtime aside.
func preserveAudit(root string, rt harnesskit.Runtime, name string) error {
	for _, dir := range []string{"audit-capture", "audit-capture-unevaluated"} {
		source := rt.Artifact(dir)
		if _, err := os.Stat(source); err != nil {
			continue
		}
		if err := os.CopyFS(filepath.Join(root, harnesskit.RuntimeBase, "swept", name, dir), os.DirFS(source)); err != nil {
			return fmt.Errorf("preserve audit capture: %w", err)
		}
	}
	return nil
}
