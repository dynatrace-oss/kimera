package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runreconcile"
)

const (
	metricsBindAddress = ":8443"
	healthBindAddress  = ":8081"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(ctrl.SetupSignalHandler(), os.Args[1:], os.Getenv); err != nil {
		logger.Error("operator exited", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, getenv func(string) string) error {
	restConfig, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("load kubernetes client configuration: %w", err)
	}
	return runWithRESTConfig(ctx, restConfig, args, getenv)
}

func runWithRESTConfig(ctx context.Context, restConfig *rest.Config, args []string, getenv func(string) string) error {
	cfg, err := loadOperatorConfig(args, getenv)
	if err != nil {
		return err
	}
	mgr, err := newManager(restConfig, cfg.OperatorNamespace)
	if err != nil {
		return err
	}
	if err := configureOperator(mgr, restConfig, cfg); err != nil {
		return err
	}
	if err := mgr.Start(ctx); err != nil {
		return fmt.Errorf("run operator manager: %w", err)
	}
	return nil
}

// managerOptions builds the production manager options in one testable place. The cache is
// restricted to the operator namespace because the generated RoleBinding grants list/watch
// only there; an unscoped cache cannot complete its initial list under the exact RBAC.
// ReaderFailOnMissingInformer stops an unplanned object type from silently creating an
// unscoped informer: nonce, approval and target reads already use the direct API reader.
func managerOptions(scheme *runtime.Scheme, operatorNamespace string) ctrl.Options {
	return ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: metricsBindAddress, SecureServing: true},
		HealthProbeBindAddress: healthBindAddress,
		LeaderElection:         false,
		Cache: cache.Options{
			ReaderFailOnMissingInformer: true,
			DefaultNamespaces:           map[string]cache.Config{operatorNamespace: {}},
		},
	}
}

func newManager(restConfig *rest.Config, operatorNamespace string) (ctrl.Manager, error) {
	scheme, err := buildScheme()
	if err != nil {
		return nil, err
	}
	mgr, err := ctrl.NewManager(restConfig, managerOptions(scheme, operatorNamespace))
	if err != nil {
		return nil, fmt.Errorf("construct operator manager: %w", err)
	}
	return mgr, nil
}

type eventBroadcasterRunnable struct {
	broadcaster record.EventBroadcaster
	sinkWatch   watch.Interface
}

func (r *eventBroadcasterRunnable) Start(ctx context.Context) error {
	<-ctx.Done()
	r.sinkWatch.Stop()
	r.broadcaster.Shutdown()
	return nil
}

func newLegacyEventRecorder(restConfig *rest.Config, scheme *runtime.Scheme, name string) (events.EventRecorder, manager.Runnable, error) {
	coreClient, err := corev1client.NewForConfig(restConfig)
	if err != nil {
		return nil, nil, fmt.Errorf("construct event client: %w", err)
	}
	broadcaster := record.NewBroadcaster()
	sinkWatch := broadcaster.StartRecordingToSink(&corev1client.EventSinkImpl{Interface: coreClient.Events("")})
	legacyRecorder := broadcaster.NewRecorder(scheme, corev1.EventSource{Component: name})
	return record.NewEventRecorderAdapter(legacyRecorder), &eventBroadcasterRunnable{broadcaster: broadcaster, sinkWatch: sinkWatch}, nil
}

func configureOperator(mgr ctrl.Manager, restConfig *rest.Config, cfg operatorconfig.Config) error {
	nonces := runreconcile.NewClusterNonceLookup(mgr.GetAPIReader())
	verifier, err := verifierFromFile(cfg.TrustBundlePath, nonces, time.Now)
	if err != nil {
		return err
	}
	eventRecorder, eventRunnable, err := newLegacyEventRecorder(restConfig, mgr.GetScheme(), "kimera-validationrun")
	if err != nil {
		return err
	}
	if err := mgr.Add(eventRunnable); err != nil {
		return fmt.Errorf("register event broadcaster shutdown: %w", err)
	}
	reconciler := runreconcile.NewReconciler(runreconcile.ReconcilerDependencies{
		Reader:    mgr.GetAPIReader(),
		Writer:    mgr.GetClient(),
		Config:    cfg,
		Registry:  runexec.ProductionRegistry(),
		Preflight: runreconcile.NewSSARPreflight(mgr.GetClient()),
		Verifier:  verifier,
		Events:    eventRecorder,
		Metrics:   runreconcile.NewMetrics(ctrlmetrics.Registry),
	})
	if err := runreconcile.NewController(reconciler).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("register validationrun controller: %w", err)
	}
	return nil
}
