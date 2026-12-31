// Package config holds the versioned kind harness inputs.
package config

import (
	"bytes"
	_ "embed"
	"fmt"
	"text/template"

	"sigs.k8s.io/yaml"
)

//go:embed pins.yaml
var pinsYAML []byte

//go:embed cluster.yaml.gotpl
var clusterTemplate string

// AuditPolicy is the apiserver audit policy every harness cluster runs.
//
//go:embed audit-policy.yaml
var AuditPolicy []byte

// Pins is the parsed version map.
type Pins struct {
	KindBinary struct {
		Version    string `json:"version"`
		ReleaseURL string `json:"releaseURL"`
	} `json:"kindBinary"`
	Versions       map[string]Version `json:"versions"`
	DefaultVersion string             `json:"defaultVersion"`
	// The measured settle pin, its evidence and the digests it is valid for.
	AuditPostTerminationSettle         string            `json:"auditPostTerminationSettle,omitempty"`
	AuditPostTerminationSettleEvidence string            `json:"auditPostTerminationSettleEvidence,omitempty"`
	AuditPostTerminationSettleDigests  map[string]string `json:"auditPostTerminationSettleDigests,omitempty"`
}

// Version pins one supported Kubernetes minor.
type Version struct {
	NodeImage        string `json:"nodeImage"`
	NodeImageRelease string `json:"nodeImageRelease"`
	EnvtestParity    string `json:"envtestParity"`
}

// Load parses the embedded pin map and rejects unknown keys.
func Load() (Pins, error) {
	var pins Pins
	if err := yaml.UnmarshalStrict(pinsYAML, &pins); err != nil {
		return Pins{}, fmt.Errorf("parse pins: %w", err)
	}
	return pins, nil
}

// Resolve returns the pin of one minor; unknown minors fail closed.
func (p Pins) Resolve(minor string) (string, Version, error) {
	if minor == "" {
		minor = p.DefaultVersion
	}
	version, ok := p.Versions[minor]
	if !ok {
		return "", Version{}, fmt.Errorf("unsupported kubernetes version %q", minor)
	}
	return minor, version, nil
}

// ClusterParams renders the kind cluster config.
type ClusterParams struct {
	AuditPolicyDir  string
	AuditLogDir     string
	AuditLogMaxSize int
}

// RenderCluster renders the pinned cluster config.
func RenderCluster(params ClusterParams) ([]byte, error) {
	tmpl, err := template.New("cluster").Option("missingkey=error").Parse(clusterTemplate)
	if err != nil {
		return nil, fmt.Errorf("parse cluster template: %w", err)
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, params); err != nil {
		return nil, fmt.Errorf("render cluster template: %w", err)
	}
	return out.Bytes(), nil
}
