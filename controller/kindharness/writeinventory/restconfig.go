package writeinventory

import "slices"

// RestConfigSeam binds the accepted construction, copy and mutation seams.
type RestConfigSeam struct {
	Constructor        string   `json:"constructor"`
	StaticOccurrences  int      `json:"staticOccurrences"`
	ProcessOccurrences int      `json:"processOccurrences"`
	ExecutionMutex     string   `json:"executionMutex"`
	CopySeams          []string `json:"copySeams"`
	MutationSeams      []string `json:"mutationSeams"`
}

// RestConfigField is one canonical leaf of the effective rest.Config input.
type RestConfigField struct {
	Path        string `json:"path"`
	Class       string `json:"class"`
	Disposition string `json:"disposition"`
	Effective   string `json:"effective"`
}

// RestConfigIdentity is one execution identity's effective rest.Config input.
type RestConfigIdentity struct {
	Identity     string            `json:"identity"`
	Construction string            `json:"construction"`
	Consumers    []string          `json:"consumers"`
	Fields       []RestConfigField `json:"fields"`
}

// RestConfigProjection is the exact schema-versioned input closure.
type RestConfigProjection struct {
	SchemaVersion string               `json:"schemaVersion"`
	ConfigSeam    RestConfigSeam       `json:"configSeam"`
	FieldCount    int                  `json:"fieldCount"`
	Configs       []RestConfigIdentity `json:"configs"`
}

func restField(path, class, disposition, effective string) RestConfigField {
	return RestConfigField{Path: path, Class: class, Disposition: disposition, Effective: effective}
}

// baseRestConfigFields carries the revision-16 leaf values retained by schema v2.
func baseRestConfigFields() []RestConfigField {
	fields := []RestConfigField{
		restField("APIPath", "endpoint-routing", "zero", "zero"),
		restField("AuthConfigPersister", "credential-provider", "nil", "nil"),
		restField("AuthProvider", "credential-provider", "nil", "nil"),
		restField("BearerToken", "static-credential", "symbolic", "projected-service-account-token"),
		restField("BearerTokenFile", "static-credential", "exact", "/var/run/secrets/kubernetes.io/serviceaccount/token"),
		restField("Burst", "rate-warning-behavior", "zero", "zero"),
		restField("ContentConfig.AcceptContentTypes", "content-wire", "zero", "zero"),
		restField("ContentConfig.ContentType", "content-wire", "zero", "zero"),
		restField("ContentConfig.GroupVersion", "content-wire", "nil", "nil"),
		restField("ContentConfig.NegotiatedSerializer", "content-wire", "nil", "nil"),
		restField("Dial", "transport-composition", "nil", "nil"),
		restField("DisableCompression", "request-identity-behavior", "false", "false"),
		restField("ExecProvider", "credential-provider", "nil", "nil"),
		restField("Host", "endpoint-routing", "symbolic", "symbolic-in-cluster-endpoint"),
		restField("Impersonate.Extra", "impersonation", "nil", "nil"),
		restField("Impersonate.Groups", "impersonation", "nil", "nil"),
		restField("Impersonate.UID", "impersonation", "zero", "zero"),
		restField("Impersonate.UserName", "impersonation", "zero", "zero"),
		restField("Password", "static-credential", "zero", "zero"),
		restField("Proxy", "transport-composition", "nil", "nil"),
		restField("QPS", "rate-warning-behavior", "resolved", "controller-runtime-negative-one"),
		restField("RateLimiter", "rate-warning-behavior", "nil", "nil"),
		restField("TLSClientConfig.CAData", "tls", "nil", "nil"),
		restField("TLSClientConfig.CAFile", "tls", "exact", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"),
		restField("TLSClientConfig.CertData", "tls", "nil", "nil"),
		restField("TLSClientConfig.CertFile", "tls", "zero", "zero"),
		restField("TLSClientConfig.Insecure", "tls", "false", "false"),
		restField("TLSClientConfig.KeyData", "tls", "nil", "nil"),
		restField("TLSClientConfig.KeyFile", "tls", "zero", "zero"),
		restField("TLSClientConfig.NextProtos", "tls", "nil", "nil"),
		restField("TLSClientConfig.ServerName", "tls", "zero", "zero"),
		restField("Timeout", "request-identity-behavior", "zero", "zero"),
		restField("Transport", "transport-composition", "nil", "nil"),
		restField("UserAgent", "request-identity-behavior", "zero", "zero"),
		restField("Username", "static-credential", "zero", "zero"),
		restField("WarningHandler", "rate-warning-behavior", "nil", "nil"),
		restField("WarningHandlerWithContext", "rate-warning-behavior", "nil", "nil"),
		restField("WrapTransport", "transport-composition", "exact", "exact-api-breaker-wrapper"),
	}
	slices.SortFunc(fields, func(a, b RestConfigField) int {
		if a.Path < b.Path {
			return -1
		}
		if a.Path > b.Path {
			return 1
		}
		return 0
	})
	return fields
}

// restConfigInputProjection is the truthful pre-merge manager-only input closure.
func restConfigInputProjection() RestConfigProjection {
	return RestConfigProjection{
		SchemaVersion: "kimera-kindharness/rest-config-input/v2",
		ConfigSeam: RestConfigSeam{
			Constructor: "ctrl.GetConfig", StaticOccurrences: 1, ProcessOccurrences: 1,
			ExecutionMutex: "main dispatches exactly one manager or subcommand path",
			CopySeams:      []string{"controller-runtime manager rest.CopyConfig"},
			MutationSeams:  []string{"instrumentRESTConfig"},
		},
		FieldCount: 38,
		Configs: []RestConfigIdentity{{
			Identity:     "manager-shared",
			Construction: "manager-mode ctrl.GetConfig, mutated in place by instrumentRESTConfig",
			Consumers: []string{
				"manager cluster machinery", "executor clientset", "direct evidence client", "explicit event recorder client",
				"inactive core Event client of the unused manager-level recorder provider", "two framework events.k8s.io sink clients",
			},
			Fields: baseRestConfigFields(),
		}},
	}
}
