package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/dynatrace-oss/kimera/controller/internal/apibreaker"
	"github.com/dynatrace-oss/kimera/controller/internal/nonceretention"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
	"github.com/dynatrace-oss/kimera/controller/internal/recoveryreconcile"
	"github.com/dynatrace-oss/kimera/controller/internal/runcontrol/controlreconcile"
	"github.com/dynatrace-oss/kimera/controller/internal/runexec"
	"github.com/dynatrace-oss/kimera/controller/internal/runreconcile"
	"github.com/dynatrace-oss/kimera/controller/operations/binding"
)

const (
	metricsBindAddress     = ":8443"
	healthBindAddress      = ":8081"
	kubernetesAPIBreakerID = "kubernetes-api"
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
	breakers := apibreaker.NewRegistry(apibreaker.Settings{
		FailureThreshold: int(cfg.BreakerFailureThreshold),
		OpenDuration:     cfg.BreakerOpenDuration,
		HalfOpenProbes:   int(cfg.BreakerHalfOpenProbes),
	}, time.Now)
	instrumentRESTConfig(restConfig, cfg, breakers)
	mgr, err := newManager(restConfig, cfg.OperatorNamespace)
	if err != nil {
		return err
	}
	if err := configureOperator(mgr, restConfig, cfg, breakers); err != nil {
		return err
	}
	if err := mgr.Start(ctx); err != nil {
		return fmt.Errorf("run operator manager: %w", err)
	}
	return nil
}

func instrumentRESTConfig(restConfig *rest.Config, cfg operatorconfig.Config, breakers *apibreaker.Registry) {
	restConfig.QPS = cfg.ClientQPS
	restConfig.Burst = cfg.ClientBurst
	prior := restConfig.WrapTransport
	breaker := breakers.Breaker(kubernetesAPIBreakerID)
	restConfig.WrapTransport = func(next http.RoundTripper) http.RoundTripper {
		if prior != nil {
			next = prior(next)
		}
		return apibreaker.NewRoundTripper(next, breaker, cfg.BreakerCallTimeout)
	}
}

// Leader election uses a Lease in the operator namespace, the only namespace where the
// generated Role grants lease create/get/update.
const (
	leaderElectionID        = "kimera-controller-leader"
	leaderElectionNamespace = "kimera-system"
)

// managerOptions builds the production manager options in one testable place. The cache is
// restricted to the operator namespace because the generated RoleBinding grants list/watch
// only there; an unscoped cache cannot complete its initial list under the exact RBAC.
// ReaderFailOnMissingInformer stops an unplanned object type from silently creating an
// unscoped informer: nonce, approval and target reads already use the direct API reader.
func managerOptions(scheme *runtime.Scheme, operatorNamespace string) ctrl.Options {
	return ctrl.Options{
		Scheme:                        scheme,
		Metrics:                       metricsserver.Options{BindAddress: metricsBindAddress, SecureServing: true},
		HealthProbeBindAddress:        healthBindAddress,
		LeaderElection:                true,
		LeaderElectionID:              leaderElectionID,
		LeaderElectionNamespace:       leaderElectionNamespace,
		LeaderElectionReleaseOnCancel: true,
		Cache: cache.Options{
			ReaderFailOnMissingInformer: true,
			DefaultNamespaces:           map[string]cache.Config{operatorNamespace: {}},
		},
	}
}

func newManager(restConfig *rest.Config, operatorNamespace string) (ctrl.Manager, error) {
	if operatorNamespace != leaderElectionNamespace {
		return nil, fmt.Errorf("operator namespace %q: leader election needs %q, the namespace the generated RBAC grants lease access in", operatorNamespace, leaderElectionNamespace)
	}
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

func configureOperator(mgr ctrl.Manager, restConfig *rest.Config, cfg operatorconfig.Config, breakers ...*apibreaker.Registry) error {
	nonces := runreconcile.NewClusterNonceLookup(mgr.GetAPIReader())
	verifier, err := verifierFromFile(cfg.TrustBundlePath, nonces, time.Now)
	if err != nil {
		return err
	}
	eventRecorder, eventRunnable, err := newLegacyEventRecorder(restConfig, mgr.GetScheme(), "kimera-validationrun")
	if err != nil {
		return err
	}
	if len(breakers) != 0 && breakers[0] != nil {
		breakerMetrics := apibreaker.NewMetrics(ctrlmetrics.Registry)
		namespaceReference := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: cfg.OperatorNamespace}}
		breakers[0].Breaker(kubernetesAPIBreakerID).SetObserver(func(name string, state apibreaker.State) {
			breakerMetrics.Observe(name, state)
			switch state {
			case apibreaker.StateOpen:
				eventRecorder.Eventf(namespaceReference, nil, "Warning", "DependencyBreakerOpen", "CallDependency", "Dependency breaker %q opened after consecutive dependency failures.", name)
			case apibreaker.StateClosed:
				eventRecorder.Eventf(namespaceReference, nil, "Normal", "DependencyBreakerClosed", "CallDependency", "Dependency breaker %q closed after a successful probe.", name)
			}
		})
	}
	if err := mgr.Add(eventRunnable); err != nil {
		return fmt.Errorf("register event broadcaster shutdown: %w", err)
	}
	runMetrics, err := runreconcile.NewMetrics(ctrlmetrics.Registry)
	if err != nil {
		return fmt.Errorf("register validationrun metrics: %w", err)
	}
	executors, err := productionExecutors(mgr, restConfig, cfg)
	if err != nil {
		return err
	}
	reconciler := runreconcile.NewReconciler(runreconcile.ReconcilerDependencies{
		Reader:    mgr.GetAPIReader(),
		Writer:    mgr.GetClient(),
		Config:    cfg,
		Registry:  executors,
		Preflight: runreconcile.NewSSARPreflight(mgr.GetClient()),
		Verifier:  verifier,
		Events:    eventRecorder,
		Metrics:   runMetrics,
	})
	if err := runreconcile.NewController(reconciler).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("register validationrun controller: %w", err)
	}
	recovery := recoveryreconcile.NewReconciler(recoveryreconcile.ReconcilerDependencies{
		Reader:   mgr.GetAPIReader(),
		Writer:   mgr.GetClient(),
		Config:   cfg,
		Registry: executors,
		Clock:    time.Now,
	})
	if err := recoveryreconcile.NewController(recovery).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("register runrecoveryrecord controller: %w", err)
	}
	retention := nonceretention.NewReconciler(nonceretention.ReconcilerDependencies{
		Reader:    mgr.GetAPIReader(),
		Writer:    mgr.GetClient(),
		Retention: cfg.ApprovalNonceRetention,
		Clock:     time.Now,
		Events:    eventRecorder,
	})
	if err := nonceretention.NewController(retention).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("register approvalnonce retention controller: %w", err)
	}
	control := controlreconcile.NewReconciler(controlreconcile.ReconcilerDependencies{
		Reader:      mgr.GetAPIReader(),
		Writer:      mgr.GetClient(),
		ControlName: cfg.EmergencyControlName,
	})
	if err := controlreconcile.NewController(control).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("register emergencycontrol status controller: %w", err)
	}
	return nil
}

// productionExecutors composes the closed adapted executor registry: the embedded registry
// bytes bind exactly the three immutable entries to their concrete handlers, and the adapter
// writes output evidence through a direct uncached client because output reads require
// strong consistency.
func productionExecutors(mgr ctrl.Manager, restConfig *rest.Config, cfg operatorconfig.Config) (*runexec.Registry, error) {
	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("construct handler clientset: %w", err)
	}
	production, err := binding.NewProduction(clientset)
	if err != nil {
		return nil, fmt.Errorf("construct production operation binding: %w", err)
	}
	direct, err := client.New(restConfig, client.Options{Scheme: mgr.GetScheme()})
	if err != nil {
		return nil, fmt.Errorf("construct direct evidence client: %w", err)
	}
	executors, err := runexec.NewClosedRegistry(production, direct, cfg.OperatorNamespace)
	if err != nil {
		return nil, fmt.Errorf("compose production executor registry: %w", err)
	}
	return executors, nil
}
