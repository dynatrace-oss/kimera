// Command harnessctl owns the lifecycle of the hermetic kind integration harness.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/dynatrace-oss/kimera/controller/kindharness/config"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

type app struct {
	root   string
	pins   config.Pins
	logger *slog.Logger
}

type command func(context.Context, *app, []string) error

var commands = map[string]command{
	"provision":                runProvision,
	"create":                   runCreate,
	"clean":                    runClean,
	"sweep":                    runSweep,
	"reap":                     runReap,
	"mark-phase":               runMarkPhase,
	"runtime-name":             runRuntimeName,
	"refresh-controller-token": runRefreshToken,
	"inventory-writes":         runInventoryWrites,
	"build-operator":           runBuildOperator,
	"measure-settle":           runMeasureSettle,
	"settle-probe":             runSettleProbe,
	"select-settle-pin":        runSelectPin,
	"verify-settle-pin":        runVerifyPin,
	"validate-settle-evidence": runValidateSettleEvidence,
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := dispatch(ctx, logger, os.Args[1:])
	cancel()
	if err != nil {
		logger.Error("harnessctl failed", "error", err)
		os.Exit(1)
	}
}

func dispatch(ctx context.Context, logger *slog.Logger, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: harnessctl <command> [flags]")
	}
	run, ok := commands[args[0]]
	if !ok {
		return fmt.Errorf("unknown command %q", args[0])
	}
	root, err := repoRoot()
	if err != nil {
		return err
	}
	pins, err := config.Load()
	if err != nil {
		return err
	}
	return run(ctx, &app{root: root, pins: pins, logger: logger}, args[1:])
}

func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "controller", "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("repository root with controller/go.mod not found")
		}
		dir = parent
	}
}

// tools provisions the pinned kind binary and builds the scrubbed child environment.
func (a *app) tools(ctx context.Context, rt harnesskit.Runtime, name string) (harnesskit.Tools, error) {
	kind, err := harnesskit.ProvisionKind(ctx, a.root, a.pins.KindBinary.ReleaseURL, a.pins.KindBinary.Version)
	if err != nil {
		return harnesskit.Tools{}, err
	}
	return harnesskit.Tools{Kind: kind, Docker: "docker", Env: harnesskit.ChildEnv(os.Environ(), rt.Kubeconfig(), name)}, nil
}

// selected resolves --cluster-name, CLUSTER or the single live runtime.
func (a *app) selected(flags *flag.FlagSet, args []string) (harnesskit.Runtime, string, error) {
	cluster := flags.String("cluster-name", "", "harness cluster name")
	if err := flags.Parse(args); err != nil {
		return harnesskit.Runtime{}, "", fmt.Errorf("parse flags: %w", err)
	}
	name, err := harnesskit.ResolveCluster(a.root, *cluster, os.Getenv("CLUSTER"))
	if err != nil {
		return harnesskit.Runtime{}, "", err
	}
	return harnesskit.RuntimeFor(a.root, name), name, nil
}

func runProvision(ctx context.Context, a *app, args []string) error {
	flags := flag.NewFlagSet("provision", flag.ContinueOnError)
	minor := flags.String("kube-version", os.Getenv("KUBE_VERSION"), "kubernetes minor")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	_, version, err := a.pins.Resolve(*minor)
	if err != nil {
		return err
	}
	tools, err := a.tools(ctx, harnesskit.RuntimeFor(a.root, "provision"), "provision")
	if err != nil {
		return err
	}
	if err := tools.ProvisionNodeImage(ctx, version.NodeImage); err != nil {
		return err
	}
	a.logger.Info("provisioned", "kind", tools.Kind, "nodeImage", version.NodeImage)
	return nil
}

func runSweep(ctx context.Context, a *app, args []string) error {
	flags := flag.NewFlagSet("sweep", flag.ContinueOnError)
	all := flags.Bool("all", false, "ignore the age TTL")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	return a.sweep(ctx, *all)
}

func sweepTTL() (time.Duration, error) {
	raw := os.Getenv("KIMERA_KIND_SWEEP_TTL")
	if raw == "" {
		return 3 * time.Hour, nil
	}
	ttl, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("parse KIMERA_KIND_SWEEP_TTL: %w", err)
	}
	return ttl, nil
}

func runReap(ctx context.Context, a *app, args []string) error {
	flags := flag.NewFlagSet("reap", flag.ContinueOnError)
	pid := flags.Int("pid", 0, "supervisor pid")
	rt, _, err := a.selected(flags, args)
	if err != nil {
		return err
	}
	if *pid <= 0 {
		return errors.New("reap requires --pid")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	a.logger.Info("reaper watching", "pid", strconv.Itoa(*pid), "runtime", rt.Dir)
	return harnesskit.Reap(ctx, rt, *pid, 2*time.Second, harnesskit.Alive, func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		return a.clean(ctx, rt, filepath.Base(rt.Dir))
	})
}

func runMarkPhase(ctx context.Context, a *app, args []string) error {
	flags := flag.NewFlagSet("mark-phase", flag.ContinueOnError)
	phase := flags.String("phase", harnesskit.PhaseBehavioralComplete, "phase key")
	rt, _, err := a.selected(flags, args)
	if err != nil {
		return err
	}
	return rt.UpdateState(func(s *harnesskit.State) error { s.Mark(*phase); return nil })
}

func runRuntimeName(_ context.Context, a *app, args []string) error {
	_, name, err := a.selected(flag.NewFlagSet("runtime-name", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, name)
	return err
}
