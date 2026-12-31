package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/config"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/kindharness/writeinventory"
)

const sessionPIDEnv = "KIMERA_KIND_SESSION_PID"

type createRun struct {
	*app
	rt      harnesskit.Runtime
	name    string
	tools   harnesskit.Tools
	version config.Version
	session int
}

func runCreate(ctx context.Context, a *app, args []string) (err error) {
	flags := flag.NewFlagSet("create", flag.ContinueOnError)
	clusterFlag := flags.String("cluster-name", os.Getenv("CLUSTER"), "cluster name")
	minor := flags.String("kube-version", os.Getenv("KUBE_VERSION"), "kubernetes minor")
	maxSize := flags.Int("audit-log-maxsize", 100, "audit log rotation size in MB")
	drillMalformed := flags.Bool("drill-malformed-manifest", false, "corrupt the runtime install copy before install")
	drillImageLoad := flags.Bool("drill-image-load-failure", false, "force direct and archive image-load failures")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	resolved, version, err := a.pins.Resolve(*minor)
	if err != nil {
		return err
	}
	if *drillMalformed && *drillImageLoad {
		return errors.New("drill flags are mutually exclusive")
	}
	if err := harnesskit.ValidateCompletion(a.root); err != nil {
		return fmt.Errorf("validate completion manifest: %w", err)
	}
	if err := a.sweep(ctx, false); err != nil {
		return fmt.Errorf("sweep before create: %w", err)
	}
	run := &createRun{app: a, version: version}
	if run.name, err = a.drawName(ctx, *clusterFlag); err != nil {
		return err
	}
	run.rt = harnesskit.RuntimeFor(a.root, run.name)
	if run.tools, err = a.tools(ctx, run.rt, run.name); err != nil {
		return err
	}
	if err := run.tools.ProvisionNodeImage(ctx, version.NodeImage); err != nil {
		return err
	}
	if raw := os.Getenv(sessionPIDEnv); raw != "" {
		if run.session, err = strconv.Atoi(raw); err != nil {
			return fmt.Errorf("parse %s: %w", sessionPIDEnv, err)
		}
	}
	evidence, err := run.kubeconfigBefore()
	if err != nil {
		return err
	}
	if err := run.prepare(resolved, evidence); err != nil {
		return err
	}
	if *drillMalformed {
		if err := run.corruptInstallConfigForDrill(); err != nil {
			return err
		}
	}
	if *drillImageLoad {
		if err := run.installImageLoadDrillKind(); err != nil {
			return err
		}
	}
	if run.session != 0 {
		if err := run.spawnReaper(); err != nil {
			return err
		}
	}
	defer func() {
		if err != nil {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
			defer cancel()
			err = errors.Join(err, a.clean(cleanCtx, run.rt, run.name))
		}
	}()
	for _, step := range []struct {
		name string
		run  func(context.Context) error
	}{
		{"network", run.createNetwork},
		{"cluster", func(ctx context.Context) error { return run.createCluster(ctx, *maxSize) }},
		{"audit-baseline", run.auditBaseline},
		{"images", run.loadImages},
		{"install", run.install},
	} {
		if run.session != 0 && !harnesskit.Alive(run.session) {
			return fmt.Errorf("supervisor %d exited before step %s", run.session, step.name)
		}
		started := time.Now()
		if err := step.run(ctx); err != nil {
			return fmt.Errorf("create step %s: %w", step.name, err)
		}
		a.logger.Info("step complete", "step", step.name, "elapsed", time.Since(started).Round(time.Second))
	}
	return run.kubeconfigAfter()
}

func (a *app) drawName(ctx context.Context, explicit string) (string, error) {
	for range 8 {
		name := explicit
		if name == "" {
			random := make([]byte, 4)
			if _, err := rand.Read(random); err != nil {
				return "", fmt.Errorf("draw cluster name: %w", err)
			}
			name = harnesskit.ClusterPrefix + hex.EncodeToString(random)
		}
		if _, err := harnesskit.ResolveCluster(a.root, name, ""); err != nil {
			return "", err
		}
		rt := harnesskit.RuntimeFor(a.root, name)
		tools, err := a.tools(ctx, rt, name)
		if err != nil {
			return "", err
		}
		residue, err := tools.Residue(ctx, name)
		if err != nil {
			return "", err
		}
		_, statErr := os.Stat(rt.StatePath())
		if len(residue) == 0 && errors.Is(statErr, os.ErrNotExist) {
			return name, nil
		}
		if explicit != "" {
			return "", fmt.Errorf("cluster name %s already in use: %v", name, residue)
		}
	}
	return "", errors.New("no free cluster name after 8 draws")
}

func (c *createRun) kubeconfigBefore() (harnesskit.KubeconfigEvidence, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return harnesskit.KubeconfigEvidence{}, fmt.Errorf("resolve working directory: %w", err)
	}
	paths := harnesskit.KubeconfigPaths(os.Getenv("HOME"), os.Getenv("KUBECONFIG"), cwd)
	before, err := harnesskit.CaptureFiles(paths)
	return harnesskit.KubeconfigEvidence{Paths: paths, BeforeCreate: before}, err
}

func (c *createRun) kubeconfigAfter() error {
	var evidence harnesskit.KubeconfigEvidence
	if err := readJSON(c.rt.Artifact("kubeconfig-evidence.json"), &evidence); err != nil {
		return err
	}
	after, err := harnesskit.CaptureFiles(evidence.Paths)
	if err != nil {
		return err
	}
	evidence.AfterCreate = after
	return writeJSON(c.rt.Artifact("kubeconfig-evidence.json"), evidence)
}

func checkRuntimeRoot(root string) error {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve runtime root: %w", err)
	}
	if resolved == "" {
		return errors.New("resolve runtime root: empty result")
	}
	probe := filepath.Join(root, ".runtime-write-probe")
	if err := harnesskit.WriteFileAtomic(probe, []byte("probe")); err != nil {
		return fmt.Errorf("runtime root is not writable: %w", err)
	}
	if err := os.Remove(probe); err != nil {
		return fmt.Errorf("remove runtime write probe: %w", err)
	}
	return nil
}

func (c *createRun) installConfigDir() string { return filepath.Join(c.rt.Dir, "install-config") }

// copyInstallConfig copies the exact install input into the runtime before any API write.
func copyInstallConfig(src, dst string) error {
	return filepath.WalkDir(src, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("install config input %s is not a regular file", rel)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read install config %s: %w", rel, err)
		}
		if err := harnesskit.WriteFileAtomic(target, raw); err != nil {
			return fmt.Errorf("write install config %s: %w", rel, err)
		}
		return nil
	})
}

func (c *createRun) prepare(minor string, evidence harnesskit.KubeconfigEvidence) error {
	for _, dir := range []string{c.rt.Dir, c.rt.Artifacts(), c.rt.Artifact("audit-health"), c.auditPolicyDir(), c.auditLogDir(), c.rt.Dir + "/images"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create runtime directory: %w", err)
		}
	}
	if err := checkRuntimeRoot(c.rt.Dir); err != nil {
		return err
	}
	if err := copyInstallConfig(filepath.Join(c.root, "controller", "config"), c.installConfigDir()); err != nil {
		return fmt.Errorf("copy install config: %w", err)
	}
	if err := harnesskit.WriteFileAtomic(c.auditPolicyDir()+"/audit-policy.yaml", config.AuditPolicy); err != nil {
		return fmt.Errorf("runtime root is not writable: %w", err)
	}
	if err := writeJSON(c.rt.Artifact("kubeconfig-evidence.json"), evidence); err != nil {
		return err
	}
	state := &harnesskit.State{ClusterName: c.name, KubernetesVersion: minor, KindVersion: c.pins.KindBinary.Version, NodeImage: c.version.NodeImage, Phases: map[string]string{}}
	if err := bindWriteInventory(c.root+"/controller", state); err != nil {
		return err
	}
	return c.rt.SaveState(state)
}

func (c *createRun) corruptInstallConfigForDrill() error {
	path := filepath.Join(c.installConfigDir(), "crd", "bases", "validation.kimera.dev_validationruns.yaml")
	if err := harnesskit.WriteFileAtomic(path, []byte("apiVersion: [unterminated\n")); err != nil {
		return fmt.Errorf("inject malformed install manifest: %w", err)
	}
	c.logger.Warn("drill injected malformed install manifest", "path", path)
	return nil
}

func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func writeImageLoadDrillKind(path, real string) error {
	script := `#!/bin/sh
if [ "$1" = "load" ] && [ "$2" = "docker-image" ]; then
    echo "drill: forced direct image-load failure" >&2
    exit 42
fi
if [ "$1" = "load" ] && [ "$2" = "image-archive" ]; then
    printf 'drill-corrupted-archive' > "$3"
fi
exec ` + shellQuote(real) + ` "$@"
`
	if err := harnesskit.WriteFileAtomic(path, []byte(script)); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

func (c *createRun) installImageLoadDrillKind() error {
	wrapper := filepath.Join(c.rt.Dir, "kind-image-load-drill")
	if err := writeImageLoadDrillKind(wrapper, c.tools.Kind); err != nil {
		return fmt.Errorf("install image-load drill wrapper: %w", err)
	}
	c.tools.Kind = wrapper
	c.logger.Warn("drill installed image-load failure wrapper", "path", wrapper)
	return nil
}

func (c *createRun) auditPolicyDir() string { return c.rt.Dir + "/audit-policy" }
func (c *createRun) auditLogDir() string    { return c.rt.Dir + "/audit-log" }

// spawnReaper detaches a session-leading reaper watching the supervising shell.
func (c *createRun) spawnReaper() error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve harnessctl binary: %w", err)
	}
	log, err := os.OpenFile(c.rt.Dir+"/reaper.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open reaper log: %w", err)
	}
	defer func() { _ = log.Close() }() // the child holds its own descriptor
	// context.Background: the reaper must outlive this process.
	cmd := exec.CommandContext(context.Background(), self, "reap", "--cluster-name", c.name, "--pid", strconv.Itoa(c.session))
	cmd.Dir, cmd.Stdout, cmd.Stderr = c.root, log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start reaper: %w", err)
	}
	c.logger.Info("reaper spawned", "pid", cmd.Process.Pid, "supervisor", c.session)
	return cmd.Process.Release()
}

func (c *createRun) mark(phase string) error {
	return c.rt.UpdateState(func(s *harnesskit.State) error { s.Mark(phase); return nil })
}

func (c *createRun) createNetwork(ctx context.Context) error {
	if _, err := c.tools.DockerOut(ctx, "network", "create", "--label", "io.kimera.kindharness="+c.name, c.name); err != nil {
		return err
	}
	return c.mark(harnesskit.PhaseNetworkCreated)
}

func (c *createRun) createCluster(ctx context.Context, maxSize int) error {
	rendered, err := config.RenderCluster(config.ClusterParams{AuditPolicyDir: c.auditPolicyDir(), AuditLogDir: c.auditLogDir(), AuditLogMaxSize: maxSize})
	if err != nil {
		return err
	}
	path := c.rt.Dir + "/cluster.yaml"
	if err := harnesskit.WriteFileAtomic(path, rendered); err != nil {
		return err
	}
	out, err := c.tools.Run(ctx, nil, c.tools.Kind, "create", "cluster", "--name", c.name, "--image", c.version.NodeImage, "--config", path, "--kubeconfig", c.rt.Kubeconfig(), "--wait", "180s")
	if err != nil {
		return fmt.Errorf("kind create: %w: %s", err, out)
	}
	if err := os.Chmod(c.rt.Kubeconfig(), 0o600); err != nil {
		return fmt.Errorf("protect kubeconfig: %w", err)
	}
	return c.mark(harnesskit.PhaseClusterCreated)
}

func (c *createRun) auditBaseline(ctx context.Context) error {
	clients, err := c.rt.AdminClients()
	if err != nil {
		return err
	}
	probe, err := harnesskit.ProbeClock(ctx, clients.Config)
	if err != nil {
		return err
	}
	metrics, err := harnesskit.ScrapeMetrics(ctx, clients)
	if err != nil {
		return err
	}
	counters, err := auditcompare.ParseAuditMetrics(metrics)
	if err != nil {
		return err
	}
	if counters.Errors != 0 {
		return fmt.Errorf("fresh audit backend already reports %v errors", counters.Errors)
	}
	identity, err := harnesskit.APIServerIdentity(ctx, clients)
	if err != nil {
		return err
	}
	if err := harnesskit.WriteFileAtomic(c.rt.Artifact("audit-health", "baseline-metrics.txt"), metrics); err != nil {
		return err
	}
	lower, _ := probe.Interval()
	summary, err := json.Marshal(map[string]any{"clockProof": probe, "apiserver": identity})
	if err != nil {
		return fmt.Errorf("encode audit baseline: %w", err)
	}
	if err := harnesskit.WriteFileAtomic(c.rt.Artifact("audit-health", "summary.json"), summary); err != nil {
		return err
	}
	return c.rt.UpdateState(func(s *harnesskit.State) error {
		s.AuditEvidenceWindowStart = lower.UTC().Format(time.RFC3339)
		s.AuditHealth = summary
		return nil
	})
}

func readJSON(path string, out any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

func writeJSON(path string, value any) error {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return harnesskit.WriteFileAtomic(path, encoded)
}

// bindWriteInventory verifies the checked-in inventory against the tree and records its
// digests, so later evidence cannot be read against another write surface.
func bindWriteInventory(controller string, state *harnesskit.State) error {
	digest, projection, err := writeinventory.Verify(controller)
	if err != nil {
		return err
	}
	manifest, _, err := writeinventory.Load(controller + "/" + writeinventory.ManifestPath)
	if err != nil {
		return err
	}
	state.ControllerWriteInventoryDigest = digest
	state.ClientGoWriteSurfaceDigest = projection.ClientGoWriteSurfaceDigest
	state.ControllerRuntimeModuleContentDigest = projection.ControllerRuntimeModuleContentDigest
	state.APIServerModuleContentDigest = projection.APIServerModuleContentDigest
	for target, value := range map[*json.RawMessage]any{
		&state.ClientGoModuleResolution:          manifest.ClientGoModuleResolution,
		&state.ControllerRuntimeModuleResolution: manifest.ControllerRuntimeModuleResolution,
		&state.APIServerModuleResolution:         manifest.APIServerModuleResolution,
	} {
		encoded, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("encode module resolution: %w", err)
		}
		*target = encoded
	}
	return nil
}
