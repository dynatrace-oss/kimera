package operatorconfig

import (
	"math"
	"strings"
	"testing"
	"time"
)

func validConfig() Config {
	return Config{
		OperatorNamespace: "kimera-system",
		ClusterUID:        "11111111-1111-4111-8111-111111111111",
		ManagedNamespaces: []NamespaceIdentity{
			{Name: "unguard", UID: "22222222-2222-4222-8222-222222222222"},
		},
		Ceilings: Ceilings{
			Operations:       4,
			Mutations:        2,
			WallClockSeconds: 900,
			Concurrency:      1,
		},
		MutationSlots:           1,
		ApprovalAwaitTimeout:    10 * time.Minute,
		CleanupRetryWindow:      5 * time.Minute,
		ObservationWindow:       2 * time.Minute,
		RecoveryResumeInterval:  10 * time.Minute,
		EmergencyControlName:    "global",
		BreakerFailureThreshold: 5,
		BreakerOpenDuration:     30 * time.Second,
		BreakerHalfOpenProbes:   1,
		BreakerCallTimeout:      10 * time.Second,
		ApprovalNonceRetention:  168 * time.Hour,
		TrustBundlePath:         "/etc/kimera/trust-bundle.json",
		ClientQPS:               20,
		ClientBurst:             30,
		RunnerServiceAccounts: map[string]string{
			"api-observer": "kimera-runner-api-observer",
		},
	}
}

func TestValidateAcceptsCompleteConfig(t *testing.T) {
	if err := validConfig().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestValidateRejectsIncompleteOrAmbiguousConfig(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{
			name: "missing cluster uid",
			mutate: func(c *Config) {
				c.ClusterUID = ""
			},
			want: "cluster",
		},
		{
			name: "missing managed namespace",
			mutate: func(c *Config) {
				c.ManagedNamespaces = nil
			},
			want: "managed",
		},
		{
			name: "duplicate namespace name",
			mutate: func(c *Config) {
				c.ManagedNamespaces = append(c.ManagedNamespaces, NamespaceIdentity{Name: "unguard", UID: "33333333-3333-4333-8333-333333333333"})
			},
			want: "duplicate",
		},
		{
			name: "duplicate namespace uid",
			mutate: func(c *Config) {
				c.ManagedNamespaces = append(c.ManagedNamespaces, NamespaceIdentity{Name: "other", UID: "22222222-2222-4222-8222-222222222222"})
			},
			want: "duplicate",
		},
		{
			name: "operator namespace malformed",
			mutate: func(c *Config) {
				c.OperatorNamespace = "Kimera_System"
			},
			want: "operator namespace",
		},
		{
			name: "zero ceiling",
			mutate: func(c *Config) {
				c.Ceilings.Operations = 0
			},
			want: "ceiling",
		},
		{
			name: "zero mutation slots",
			mutate: func(c *Config) {
				c.MutationSlots = 0
			},
			want: "mutation slots",
		},
		{
			name: "mutation slots above maximum",
			mutate: func(c *Config) {
				c.MutationSlots = 17
			},
			want: "mutation slots",
		},
		{
			name: "approval timeout absent",
			mutate: func(c *Config) {
				c.ApprovalAwaitTimeout = 0
			},
			want: "approval",
		},
		{
			name: "cleanup window absent",
			mutate: func(c *Config) {
				c.CleanupRetryWindow = 0
			},
			want: "cleanup",
		},
		{
			name: "observation window absent",
			mutate: func(c *Config) {
				c.ObservationWindow = 0
			},
			want: "observation",
		},
		{
			name: "recovery interval below floor",
			mutate: func(c *Config) {
				c.RecoveryResumeInterval = 30 * time.Second
			},
			want: "recovery resume",
		},
		{
			name: "emergency control name malformed",
			mutate: func(c *Config) {
				c.EmergencyControlName = "Bad_Name"
			},
			want: "emergency control",
		},
		{
			name: "breaker threshold absent",
			mutate: func(c *Config) {
				c.BreakerFailureThreshold = 0
			},
			want: "breaker failure threshold",
		},
		{
			name: "breaker call timeout too small",
			mutate: func(c *Config) {
				c.BreakerCallTimeout = 100 * time.Millisecond
			},
			want: "breaker call timeout",
		},
		{
			name: "approval nonce retention too small",
			mutate: func(c *Config) {
				c.ApprovalNonceRetention = 30 * time.Minute
			},
			want: "approval nonce retention",
		},
		{
			name: "trust bundle path absent",
			mutate: func(c *Config) {
				c.TrustBundlePath = ""
			},
			want: "trust bundle",
		},
		{
			name: "runner accounts absent",
			mutate: func(c *Config) {
				c.RunnerServiceAccounts = nil
			},
			want: "runner",
		},
		{
			name: "client qps not finite",
			mutate: func(c *Config) {
				c.ClientQPS = float32(math.NaN())
			},
			want: "client qps",
		},
		{
			name: "client qps above maximum",
			mutate: func(c *Config) {
				c.ClientQPS = maxClientQPS + 1
			},
			want: "client qps",
		},
		{
			name: "client burst zero",
			mutate: func(c *Config) {
				c.ClientBurst = 0
			},
			want: "client burst",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("invalid config accepted")
			}
			if !strings.Contains(strings.ToLower(err.Error()), tt.want) {
				t.Fatalf("error %q does not name %q", err, tt.want)
			}
		})
	}
}

func TestLoadBindsFlagsAndEnvironment(t *testing.T) {
	env := map[string]string{
		"KIMERA_OPERATOR_NAMESPACE":       "env-operator",
		"KIMERA_CLUSTER_UID":              "11111111-1111-4111-8111-111111111111",
		"KIMERA_MANAGED_NAMESPACES":       "unguard=22222222-2222-4222-8222-222222222222",
		"KIMERA_APPROVAL_AWAIT_TIMEOUT":   "10m",
		"KIMERA_CLEANUP_RETRY_WINDOW":     "5m",
		"KIMERA_OBSERVATION_WINDOW":       "2m",
		"KIMERA_TRUST_BUNDLE_PATH":        "/bundle.json",
		"KIMERA_MAX_OPERATIONS":           "4",
		"KIMERA_MAX_MUTATIONS":            "2",
		"KIMERA_MAX_WALL_CLOCK_SECONDS":   "900",
		"KIMERA_MAX_CONCURRENCY":          "1",
		"KIMERA_RUNNER_SERVICE_ACCOUNTS":  "api-observer=kimera-runner-api-observer",
		"KIMERA_UNUSED_FOR_TESTING_INPUT": "ignored",
	}
	getenv := func(key string) string { return env[key] }
	cfg, err := Load([]string{
		"--operator-namespace", "flag-operator",
		"--managed-namespace", "extra=33333333-3333-4333-8333-333333333333",
	}, getenv)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.OperatorNamespace != "flag-operator" {
		t.Fatalf("flag did not override environment: %q", cfg.OperatorNamespace)
	}
	if len(cfg.ManagedNamespaces) != 2 {
		t.Fatalf("got %d managed namespaces, want environment plus repeated flag entries", len(cfg.ManagedNamespaces))
	}
	if cfg.RunnerServiceAccounts["api-observer"] != "kimera-runner-api-observer" {
		t.Fatalf("runner account not loaded: %#v", cfg.RunnerServiceAccounts)
	}
	if cfg.MutationSlots != 1 {
		t.Fatalf("mutation slots default %d, want 1", cfg.MutationSlots)
	}
	override, err := Load([]string{"--mutation-slots", "2"}, getenv)
	if err != nil {
		t.Fatalf("load mutation slot override: %v", err)
	}
	if override.MutationSlots != 2 {
		t.Fatalf("mutation slots override %d, want 2", override.MutationSlots)
	}
}

func TestLoadRejectsMalformedPairs(t *testing.T) {
	env := map[string]string{
		"KIMERA_CLUSTER_UID":             "11111111-1111-4111-8111-111111111111",
		"KIMERA_MANAGED_NAMESPACES":      "unguard",
		"KIMERA_APPROVAL_AWAIT_TIMEOUT":  "10m",
		"KIMERA_CLEANUP_RETRY_WINDOW":    "5m",
		"KIMERA_OBSERVATION_WINDOW":      "2m",
		"KIMERA_TRUST_BUNDLE_PATH":       "/bundle.json",
		"KIMERA_MAX_OPERATIONS":          "4",
		"KIMERA_MAX_MUTATIONS":           "2",
		"KIMERA_MAX_WALL_CLOCK_SECONDS":  "900",
		"KIMERA_MAX_CONCURRENCY":         "1",
		"KIMERA_RUNNER_SERVICE_ACCOUNTS": "api-observer=kimera-runner-api-observer",
	}
	_, err := Load(nil, func(key string) string { return env[key] })
	if err == nil || !strings.Contains(err.Error(), "managed namespace") {
		t.Fatalf("got %v, want managed namespace pair rejection", err)
	}
}

func TestLoadClientRateDefaults(t *testing.T) {
	env := map[string]string{
		"KIMERA_OPERATOR_NAMESPACE":      "kimera-system",
		"KIMERA_CLUSTER_UID":             "11111111-1111-4111-8111-111111111111",
		"KIMERA_MANAGED_NAMESPACES":      "unguard=22222222-2222-4222-8222-222222222222",
		"KIMERA_APPROVAL_AWAIT_TIMEOUT":  "10m",
		"KIMERA_CLEANUP_RETRY_WINDOW":    "5m",
		"KIMERA_OBSERVATION_WINDOW":      "2m",
		"KIMERA_TRUST_BUNDLE_PATH":       "/bundle.json",
		"KIMERA_MAX_OPERATIONS":          "4",
		"KIMERA_MAX_MUTATIONS":           "2",
		"KIMERA_MAX_WALL_CLOCK_SECONDS":  "900",
		"KIMERA_MAX_CONCURRENCY":         "1",
		"KIMERA_RUNNER_SERVICE_ACCOUNTS": "api-observer=kimera-runner-api-observer",
	}
	getenv := func(key string) string { return env[key] }

	cfg, err := Load(nil, getenv)
	if err != nil {
		t.Fatalf("load defaults: %v", err)
	}
	if cfg.ClientQPS != 5 || cfg.ClientBurst != 10 {
		t.Fatalf("client defaults = %v/%d", cfg.ClientQPS, cfg.ClientBurst)
	}

	env["KIMERA_CLIENT_QPS"] = "50"
	env["KIMERA_CLIENT_BURST"] = "75"
	cfg, err = Load([]string{"--client-burst", "80"}, getenv)
	if err != nil {
		t.Fatalf("load overrides: %v", err)
	}
	if cfg.ClientQPS != 50 || cfg.ClientBurst != 80 {
		t.Fatalf("client overrides = %v/%d", cfg.ClientQPS, cfg.ClientBurst)
	}
	if _, err := Load([]string{"--client-qps", "fast"}, getenv); err == nil {
		t.Fatal("non-numeric client qps accepted")
	}
}
