package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/approval/approvaltest"
	"github.com/dynatrace-oss/kimera/controller/internal/apibreaker"
	"github.com/dynatrace-oss/kimera/controller/internal/operatorconfig"
)

type absentNonceLookup struct{}

func (absentNonceLookup) LookupNonce(context.Context, string) (approval.NonceState, error) {
	return approval.NonceAbsent, nil
}

func TestSchemeContainsLifecycleTypes(t *testing.T) {
	scheme, err := buildScheme()
	if err != nil {
		t.Fatalf("build scheme: %v", err)
	}
	for _, obj := range []runtime.Object{
		&validationv1alpha1.ValidationRun{},
		&validationv1alpha1.ValidationRecipe{},
		&validationv1alpha1.ValidationApproval{},
		&validationv1alpha1.ApprovalNonce{},
		&validationv1alpha1.EmergencyControl{},
		&validationv1alpha1.TargetQuarantine{},
		&validationv1alpha1.RunRecoveryRecord{},
	} {
		gvks, _, err := scheme.ObjectKinds(obj)
		if err != nil || len(gvks) == 0 {
			t.Fatalf("scheme does not recognize %T: %v", obj, err)
		}
	}
}

func TestManagerOptionsRestrictCacheToOperatorNamespace(t *testing.T) {
	scheme, err := buildScheme()
	if err != nil {
		t.Fatal(err)
	}
	options := managerOptions(scheme, "kimera-system")
	if len(options.Cache.DefaultNamespaces) != 1 {
		t.Fatalf("cached namespaces %v, want exactly one", options.Cache.DefaultNamespaces)
	}
	if _, ok := options.Cache.DefaultNamespaces["kimera-system"]; !ok {
		t.Fatalf("cached namespaces %v, want the operator namespace kimera-system", options.Cache.DefaultNamespaces)
	}
	if !options.Cache.ReaderFailOnMissingInformer {
		t.Fatal("ReaderFailOnMissingInformer is false: an unplanned object type can silently create an unscoped informer")
	}
}

func TestManagerOptionsEnableLeaderElection(t *testing.T) {
	scheme, err := buildScheme()
	if err != nil {
		t.Fatal(err)
	}
	options := managerOptions(scheme, "kimera-system")
	if !options.LeaderElection || !options.LeaderElectionReleaseOnCancel {
		t.Fatal("leader election and release-on-cancel must both be on")
	}
	if options.LeaderElectionID != "kimera-controller-leader" || options.LeaderElectionNamespace != "kimera-system" {
		t.Fatalf("lease identity %q/%q", options.LeaderElectionNamespace, options.LeaderElectionID)
	}
}

func TestInstrumentRESTConfigBoundsClientRate(t *testing.T) {
	restConfig := &rest.Config{}
	instrumentRESTConfig(restConfig, operatorconfig.Config{ClientQPS: 20, ClientBurst: 30}, apibreaker.NewRegistry(apibreaker.Settings{FailureThreshold: 1, OpenDuration: time.Second, HalfOpenProbes: 1}, time.Now))
	if restConfig.QPS != 20 || restConfig.Burst != 30 {
		t.Fatalf("rest config QPS/Burst = %v/%d, want 20/30", restConfig.QPS, restConfig.Burst)
	}
}

func TestInvalidTrustBundleFailsStartupClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(path, []byte(`{"version":"wrong","audience":"kimera","keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := verifierFromFile(path, absentNonceLookup{}, func() time.Time {
		return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	})
	if err == nil {
		t.Fatal("invalid trust bundle accepted")
	}
	if !errors.Is(err, approval.ErrInvalidBundle) {
		t.Fatalf("got %v, want ErrInvalidBundle", err)
	}
}

func TestValidTrustBundleConstructsVerifier(t *testing.T) {
	key := approvaltest.GenerateKey(t)
	bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: key, Issuer: "issuer"}}, nil)
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := verifierFromFile(path, absentNonceLookup{}, time.Now)
	if err != nil {
		t.Fatalf("valid trust bundle rejected: %v", err)
	}
	if verifier == nil {
		t.Fatal("nil verifier")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestRESTConfigWiresKubernetesAPIBreaker(t *testing.T) {
	cfg := operatorconfig.Config{BreakerCallTimeout: time.Second}
	breakers := apibreaker.NewRegistry(apibreaker.Settings{FailureThreshold: 1, OpenDuration: time.Minute, HalfOpenProbes: 1}, time.Now)
	restConfig := &rest.Config{}
	instrumentRESTConfig(restConfig, cfg, breakers)
	if restConfig.WrapTransport == nil {
		t.Fatal("rest config transport wrapper missing")
	}
	calls := 0
	networkFailure := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	wrapped := restConfig.WrapTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, networkFailure
	}))
	request, err := http.NewRequest(http.MethodGet, "https://kubernetes.example/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = wrapped.RoundTrip(request)
	if !errors.Is(err, networkFailure) {
		t.Fatalf("first transport error %v", err)
	}
	if state := breakers.Breaker(kubernetesAPIBreakerID).State(); state != apibreaker.StateOpen {
		t.Fatalf("breaker state %s, want open", state)
	}
	_, err = wrapped.RoundTrip(request)
	if !errors.Is(err, apibreaker.ErrOpen) {
		t.Fatalf("second transport error %v, want breaker-open fast failure", err)
	}
	if calls != 1 {
		t.Fatalf("open breaker admitted %d dependency calls", calls)
	}
}

func TestNewManagerRejectsNamespaceWithoutLeaseGrant(t *testing.T) {
	if _, err := newManager(&rest.Config{}, "elsewhere"); err == nil {
		t.Fatal("newManager accepted a namespace that holds no lease grant")
	}
}
