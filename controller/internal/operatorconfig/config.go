// Package operatorconfig loads the deployment-time operator identity profile.
// Identity-bearing fields have no unsafe fallback: an incomplete or ambiguous
// deployment is rejected before a manager starts.
package operatorconfig

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/dynatrace-oss/kimera/controller/approval"
)

const (
	maxManagedNamespaces = 64
	maxUIDLength         = 64
	maxTimeout           = 24 * time.Hour

	defaultClientQPS   = "5"
	defaultClientBurst = "10"
	maxClientQPS       = 1000
	maxClientBurst     = 2000
)

// NamespaceIdentity binds one managed namespace name to its expected API UID.
type NamespaceIdentity struct {
	Name string
	UID  string
}

// Ceilings is the operator hard ceiling shape consumed by approval verification.
type Ceilings = approval.Ceilings

// Config is the immutable deployment-time operator profile.
type Config struct {
	OperatorNamespace       string
	ClusterUID              string
	ManagedNamespaces       []NamespaceIdentity
	Ceilings                Ceilings
	MutationSlots           uint32
	ApprovalAwaitTimeout    time.Duration
	CleanupRetryWindow      time.Duration
	ObservationWindow       time.Duration
	RecoveryResumeInterval  time.Duration
	EmergencyControlName    string
	BreakerFailureThreshold uint32
	BreakerOpenDuration     time.Duration
	BreakerHalfOpenProbes   uint32
	BreakerCallTimeout      time.Duration
	ApprovalNonceRetention  time.Duration
	TrustBundlePath         string
	ClientQPS               float32
	ClientBurst             int
	RunnerServiceAccounts   map[string]string
}

// Validate rejects incomplete or ambiguous identity, budget, timing and runner configuration.
func (c Config) Validate() error {
	if len(validation.IsDNS1123Label(c.OperatorNamespace)) != 0 {
		return fmt.Errorf("validate config: operator namespace %q is not a DNS label", c.OperatorNamespace)
	}
	if err := validateUID("cluster uid", c.ClusterUID); err != nil {
		return err
	}
	if len(c.ManagedNamespaces) == 0 || len(c.ManagedNamespaces) > maxManagedNamespaces {
		return fmt.Errorf("validate config: managed namespace count must be 1..%d", maxManagedNamespaces)
	}
	names := map[string]bool{}
	uids := map[string]bool{}
	for _, ns := range c.ManagedNamespaces {
		if len(validation.IsDNS1123Label(ns.Name)) != 0 {
			return fmt.Errorf("validate config: managed namespace %q is not a DNS label", ns.Name)
		}
		if err := validateUID("managed namespace uid", ns.UID); err != nil {
			return err
		}
		if names[ns.Name] || uids[ns.UID] {
			return fmt.Errorf("validate config: duplicate managed namespace identity")
		}
		names[ns.Name] = true
		uids[ns.UID] = true
	}
	if err := validateCeilings(c.Ceilings); err != nil {
		return err
	}
	if c.MutationSlots == 0 || c.MutationSlots > 16 {
		return fmt.Errorf("validate config: mutation slots must be 1..16")
	}
	if c.RecoveryResumeInterval < time.Minute {
		return fmt.Errorf("validate config: recovery resume interval must be at least 1m")
	}
	if len(validation.IsDNS1123Subdomain(c.EmergencyControlName)) != 0 {
		return fmt.Errorf("validate config: emergency control name %q is not a DNS subdomain", c.EmergencyControlName)
	}
	if c.BreakerFailureThreshold == 0 || c.BreakerFailureThreshold > 32 {
		return fmt.Errorf("validate config: breaker failure threshold must be 1..32")
	}
	if c.BreakerHalfOpenProbes == 0 || c.BreakerHalfOpenProbes > 4 {
		return fmt.Errorf("validate config: breaker half-open probes must be 1..4")
	}
	if c.BreakerOpenDuration < time.Second || c.BreakerOpenDuration > 10*time.Minute {
		return fmt.Errorf("validate config: breaker open duration must be 1s..10m")
	}
	if c.BreakerCallTimeout < time.Second || c.BreakerCallTimeout > 2*time.Minute {
		return fmt.Errorf("validate config: breaker call timeout must be 1s..2m")
	}
	if c.ApprovalNonceRetention < time.Hour {
		return fmt.Errorf("validate config: approval nonce retention must be at least 1h")
	}
	for name, value := range map[string]time.Duration{
		"approval await timeout": c.ApprovalAwaitTimeout,
		"cleanup retry window":   c.CleanupRetryWindow,
		"observation window":     c.ObservationWindow,
	} {
		if value <= 0 || value > maxTimeout {
			return fmt.Errorf("validate config: %s must be positive and at most %s", name, maxTimeout)
		}
	}
	if !(c.ClientQPS > 0 && c.ClientQPS <= maxClientQPS) {
		return fmt.Errorf("validate config: client qps must be above 0 and at most %d", maxClientQPS)
	}
	if c.ClientBurst <= 0 || c.ClientBurst > maxClientBurst {
		return fmt.Errorf("validate config: client burst must be 1..%d", maxClientBurst)
	}
	if strings.TrimSpace(c.TrustBundlePath) == "" {
		return fmt.Errorf("validate config: trust bundle path is required")
	}
	if len(c.RunnerServiceAccounts) == 0 {
		return fmt.Errorf("validate config: at least one runner service account is required")
	}
	accounts := map[string]bool{}
	for class, account := range c.RunnerServiceAccounts {
		if strings.TrimSpace(class) == "" || len(class) > 64 {
			return fmt.Errorf("validate config: runner class is empty or too long")
		}
		if len(validation.IsDNS1123Subdomain(account)) != 0 {
			return fmt.Errorf("validate config: runner service account %q is invalid", account)
		}
		if accounts[account] {
			return fmt.Errorf("validate config: duplicate runner service account")
		}
		accounts[account] = true
	}
	return nil
}

func validateUID(name, value string) error {
	if value == "" || len(value) > maxUIDLength || strings.TrimSpace(value) != value || strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("validate config: %s is missing or malformed", name)
	}
	return nil
}

func validateCeilings(c Ceilings) error {
	for _, dim := range []struct {
		name  string
		value uint32
		max   uint32
	}{
		{"operations ceiling", c.Operations, 128},
		{"mutations ceiling", c.Mutations, 128},
		{"wall clock ceiling", c.WallClockSeconds, 86400},
		{"concurrency ceiling", c.Concurrency, 16},
	} {
		if dim.value == 0 || dim.value > dim.max {
			return fmt.Errorf("validate config: %s must be 1..%d", dim.name, dim.max)
		}
	}
	return nil
}

type pairList []string

func (p *pairList) String() string { return strings.Join(*p, ",") }
func (p *pairList) Set(value string) error {
	*p = append(*p, value)
	return nil
}

// Load binds environment variables as defaults and flags as overrides. Managed namespace
// and runner pairs are additive because both sources may contribute deployment entries.
func Load(args []string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	var namespacePairs, runnerPairs pairList
	for _, value := range splitList(getenv("KIMERA_MANAGED_NAMESPACES")) {
		if err := namespacePairs.Set(value); err != nil {
			return Config{}, err
		}
	}
	for _, value := range splitList(getenv("KIMERA_RUNNER_SERVICE_ACCOUNTS")) {
		if err := runnerPairs.Set(value); err != nil {
			return Config{}, err
		}
	}

	fs := flag.NewFlagSet("kimera-operator", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	operatorNamespace := fs.String("operator-namespace", valueOr(getenv("KIMERA_OPERATOR_NAMESPACE"), "kimera-system"), "operator residence namespace")
	clusterUID := fs.String("cluster-uid", getenv("KIMERA_CLUSTER_UID"), "expected kube-system namespace UID")
	approvalAwait := fs.String("approval-await-timeout", getenv("KIMERA_APPROVAL_AWAIT_TIMEOUT"), "approval wait timeout")
	cleanupWindow := fs.String("cleanup-retry-window", getenv("KIMERA_CLEANUP_RETRY_WINDOW"), "cleanup retry window")
	observationWindow := fs.String("observation-window", getenv("KIMERA_OBSERVATION_WINDOW"), "observation window")
	recoveryResumeInterval := fs.String("recovery-resume-interval", valueOr(getenv("KIMERA_RECOVERY_RESUME_INTERVAL"), "10m"), "manual recovery resume interval")
	emergencyControlName := fs.String("emergency-control-name", valueOr(getenv("KIMERA_EMERGENCY_CONTROL_NAME"), "global"), "EmergencyControl object name")
	breakerFailureThreshold := fs.String("breaker-failure-threshold", valueOr(getenv("KIMERA_BREAKER_FAILURE_THRESHOLD"), "5"), "dependency breaker failure threshold")
	breakerOpenDuration := fs.String("breaker-open-duration", valueOr(getenv("KIMERA_BREAKER_OPEN_DURATION"), "30s"), "dependency breaker open duration")
	breakerHalfOpenProbes := fs.String("breaker-half-open-probes", valueOr(getenv("KIMERA_BREAKER_HALF_OPEN_PROBES"), "1"), "dependency breaker half-open probe count")
	breakerCallTimeout := fs.String("breaker-call-timeout", valueOr(getenv("KIMERA_BREAKER_CALL_TIMEOUT"), "10s"), "dependency call timeout")
	approvalNonceRetention := fs.String("approval-nonce-retention", valueOr(getenv("KIMERA_APPROVAL_NONCE_RETENTION"), "168h"), "approval nonce retention interval")
	trustBundlePath := fs.String("trust-bundle-path", getenv("KIMERA_TRUST_BUNDLE_PATH"), "trust bundle path")
	maxOperations := fs.String("max-operations", getenv("KIMERA_MAX_OPERATIONS"), "operation ceiling")
	maxMutations := fs.String("max-mutations", getenv("KIMERA_MAX_MUTATIONS"), "mutation ceiling")
	maxWallClock := fs.String("max-wall-clock-seconds", getenv("KIMERA_MAX_WALL_CLOCK_SECONDS"), "wall clock ceiling")
	maxConcurrency := fs.String("max-concurrency", getenv("KIMERA_MAX_CONCURRENCY"), "concurrency ceiling")
	mutationSlots := fs.String("mutation-slots", valueOr(getenv("KIMERA_MUTATION_SLOTS"), "1"), "cluster-wide mutation slots")
	clientQPS := fs.String("client-qps", valueOr(getenv("KIMERA_CLIENT_QPS"), defaultClientQPS), "Kubernetes client queries per second")
	clientBurst := fs.String("client-burst", valueOr(getenv("KIMERA_CLIENT_BURST"), defaultClientBurst), "Kubernetes client burst")
	fs.Var(&namespacePairs, "managed-namespace", "managed namespace as name=uid; repeatable")
	fs.Var(&runnerPairs, "runner-service-account", "runner service account as class=name; repeatable")
	if err := fs.Parse(args); err != nil {
		return Config{}, fmt.Errorf("parse operator flags: %w", err)
	}
	if fs.NArg() != 0 {
		return Config{}, fmt.Errorf("parse operator flags: unexpected positional argument %q", fs.Arg(0))
	}

	managed, err := parseNamespacePairs(namespacePairs)
	if err != nil {
		return Config{}, err
	}
	runners, err := parseRunnerPairs(runnerPairs)
	if err != nil {
		return Config{}, err
	}
	approvalTimeout, err := parseDuration("approval await timeout", *approvalAwait)
	if err != nil {
		return Config{}, err
	}
	cleanupTimeout, err := parseDuration("cleanup retry window", *cleanupWindow)
	if err != nil {
		return Config{}, err
	}
	observeTimeout, err := parseDuration("observation window", *observationWindow)
	if err != nil {
		return Config{}, err
	}
	recoveryInterval, err := parseDuration("recovery resume interval", *recoveryResumeInterval)
	if err != nil {
		return Config{}, err
	}
	breakerOpen, err := parseDuration("breaker open duration", *breakerOpenDuration)
	if err != nil {
		return Config{}, err
	}
	breakerTimeout, err := parseDuration("breaker call timeout", *breakerCallTimeout)
	if err != nil {
		return Config{}, err
	}
	nonceRetention, err := parseDuration("approval nonce retention", *approvalNonceRetention)
	if err != nil {
		return Config{}, err
	}
	breakerThreshold, err := parseUint32("breaker failure threshold", *breakerFailureThreshold)
	if err != nil {
		return Config{}, err
	}
	breakerProbes, err := parseUint32("breaker half-open probes", *breakerHalfOpenProbes)
	if err != nil {
		return Config{}, err
	}
	operations, err := parseUint32("operations ceiling", *maxOperations)
	if err != nil {
		return Config{}, err
	}
	mutations, err := parseUint32("mutations ceiling", *maxMutations)
	if err != nil {
		return Config{}, err
	}
	wallClock, err := parseUint32("wall clock ceiling", *maxWallClock)
	if err != nil {
		return Config{}, err
	}
	concurrency, err := parseUint32("concurrency ceiling", *maxConcurrency)
	if err != nil {
		return Config{}, err
	}
	slots, err := parseUint32("mutation slots", *mutationSlots)
	if err != nil {
		return Config{}, err
	}
	qps, err := strconv.ParseFloat(*clientQPS, 32)
	if err != nil {
		return Config{}, fmt.Errorf("parse operator config: client qps: %w", err)
	}
	burst, err := strconv.Atoi(*clientBurst)
	if err != nil {
		return Config{}, fmt.Errorf("parse operator config: client burst: %w", err)
	}

	cfg := Config{
		OperatorNamespace:       *operatorNamespace,
		ClusterUID:              *clusterUID,
		ManagedNamespaces:       managed,
		ApprovalAwaitTimeout:    approvalTimeout,
		CleanupRetryWindow:      cleanupTimeout,
		ObservationWindow:       observeTimeout,
		RecoveryResumeInterval:  recoveryInterval,
		EmergencyControlName:    *emergencyControlName,
		BreakerFailureThreshold: breakerThreshold,
		BreakerOpenDuration:     breakerOpen,
		BreakerHalfOpenProbes:   breakerProbes,
		BreakerCallTimeout:      breakerTimeout,
		ApprovalNonceRetention:  nonceRetention,
		TrustBundlePath:         *trustBundlePath,
		Ceilings: Ceilings{
			Operations:       operations,
			Mutations:        mutations,
			WallClockSeconds: wallClock,
			Concurrency:      concurrency,
		},
		MutationSlots:         slots,
		ClientQPS:             float32(qps),
		ClientBurst:           burst,
		RunnerServiceAccounts: runners,
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func valueOr(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

func splitList(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		out = append(out, strings.TrimSpace(part))
	}
	return out
}

func parsePair(raw, kind string) (string, string, error) {
	left, right, ok := strings.Cut(raw, "=")
	if !ok || left == "" || right == "" {
		return "", "", fmt.Errorf("parse operator config: malformed %s pair %q", kind, raw)
	}
	return left, right, nil
}

func parseNamespacePairs(raw []string) ([]NamespaceIdentity, error) {
	out := []NamespaceIdentity{}
	for _, value := range raw {
		name, uid, err := parsePair(value, "managed namespace")
		if err != nil {
			return nil, err
		}
		out = append(out, NamespaceIdentity{Name: name, UID: uid})
	}
	return out, nil
}

func parseRunnerPairs(raw []string) (map[string]string, error) {
	out := map[string]string{}
	for _, value := range raw {
		class, account, err := parsePair(value, "runner service account")
		if err != nil {
			return nil, err
		}
		if _, exists := out[class]; exists {
			return nil, fmt.Errorf("parse operator config: duplicate runner class %q", class)
		}
		out[class] = account
	}
	return out, nil
}

func parseDuration(name, raw string) (time.Duration, error) {
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("parse operator config: %s: %w", name, err)
	}
	return value, nil
}

func parseUint32(name, raw string) (uint32, error) {
	value, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("parse operator config: %s: %w", name, err)
	}
	return uint32(value), nil
}
