// Package recipe validates read-only assessment documents without executing them.
package recipe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
)

const operation = "assess_namespace"

var namespace = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$`)

type recipeDocument struct {
	Version        string   `json:"version"`
	Preconditions  []string `json:"preconditions"`
	TargetSelector struct {
		Namespaces []string `json:"namespaces"`
	} `json:"target_selector"`
	Risk                 string   `json:"risk"`
	TrustedOperation     string   `json:"trusted_operation"`
	ExpectedSignals      []string `json:"expected_signals"`
	EvidenceRequirements []string `json:"evidence_requirements"`
	Cleanup              string   `json:"cleanup"`
	RequiredCapabilities []string `json:"required_capabilities"`
	ObservationWindow    string   `json:"observation_window,omitempty"`
}

type planDocument struct {
	Version string `json:"version"`
	Request struct {
		Operation string `json:"operation"`
		Namespace string `json:"namespace"`
		Budget    struct {
			Operations *uint8 `json:"operations"`
			Mutations  *uint8 `json:"mutations"`
		} `json:"budget"`
	} `json:"request"`
}

// Digests identifies the two validated documents with lowercase SHA-256 hex.
type Digests struct {
	Recipe string `json:"recipe"`
	Plan   string `json:"plan"`
}

// Validate returns no digests unless both documents are valid and the plan matches the selector.
func Validate(recipeJSON, planJSON []byte) (Digests, error) {
	var probe struct {
		ObservationWindow jsontext.Value `json:"observation_window"`
	}
	if err := json.Unmarshal(recipeJSON, &probe); err != nil {
		return Digests{}, fmt.Errorf("decode recipe: %w", err)
	}
	if len(probe.ObservationWindow) > 0 {
		token := bytes.TrimSpace(probe.ObservationWindow)
		if len(token) == 0 || token[0] != '"' {
			return Digests{}, errors.New("observation_window must be a duration string")
		}
		var spelled string
		if err := json.Unmarshal(token, &spelled); err != nil || spelled == "" {
			return Digests{}, errors.New("observation_window must be a nonempty duration string")
		}
	}
	var r recipeDocument
	if err := json.Unmarshal(recipeJSON, &r, json.RejectUnknownMembers(true)); err != nil {
		return Digests{}, fmt.Errorf("decode recipe: %w", err)
	}
	if err := r.validate(); err != nil {
		return Digests{}, fmt.Errorf("validate recipe: %w", err)
	}
	var p planDocument
	if err := json.Unmarshal(planJSON, &p, json.RejectUnknownMembers(true)); err != nil {
		return Digests{}, fmt.Errorf("decode plan: %w", err)
	}
	if p.Version != "assessment-plan/v1" || p.Request.Operation != operation {
		return Digests{}, errors.New("unsupported plan version or operation")
	}
	b := p.Request.Budget
	if b.Operations == nil || *b.Operations != 1 || b.Mutations == nil || *b.Mutations != 0 {
		return Digests{}, errors.New("plan requires one assessment and zero mutations")
	}
	if !slices.Contains(r.TargetSelector.Namespaces, p.Request.Namespace) {
		return Digests{}, errors.New("plan namespace does not match recipe selector")
	}
	recipeHash, err := digest(r)
	if err != nil {
		return Digests{}, fmt.Errorf("hash recipe: %w", err)
	}
	planHash, err := digest(p)
	if err != nil {
		return Digests{}, fmt.Errorf("hash plan: %w", err)
	}
	return Digests{Recipe: recipeHash, Plan: planHash}, nil
}

// Verify compares both documents to a pair authenticated by the caller. A match grants no permission.
func Verify(recipeJSON, planJSON []byte, expected Digests) error {
	got, err := Validate(recipeJSON, planJSON)
	if err != nil {
		return fmt.Errorf("verify digest pair: %w", err)
	}
	if got != expected {
		return errors.New("recipe or plan digest mismatch")
	}
	return nil
}

func (r *recipeDocument) validate() error {
	if r.Version != "validation-recipe/v1" || r.Risk != "read_only" || r.TrustedOperation != operation || r.Cleanup != "none" {
		return errors.New("unsupported recipe version, risk, operation or cleanup")
	}
	for _, field := range []struct {
		name    string
		values  []string
		allowed []string
		minimum int
	}{
		{"preconditions", r.Preconditions, []string{"namespace_exists", "workload_present"}, 1},
		{"expected_signals", r.ExpectedSignals, []string{"namespace_assessed", "workload_observed"}, 1},
		{"evidence_requirements", r.EvidenceRequirements, []string{"observation_reference", "bundle_reference"}, 1},
		{"required_capabilities", r.RequiredCapabilities, []string{"entity_topology", "vulnerability_findings", "runtime_events", "logs", "traces", "problems"}, 0},
	} {
		if !sortUnique(field.values, field.minimum) {
			return fmt.Errorf("%s must be an array of at least %d distinct values", field.name, field.minimum)
		}
		for _, v := range field.values {
			if !slices.Contains(field.allowed, v) {
				return fmt.Errorf("unsupported value in %s", field.name)
			}
		}
	}
	names := r.TargetSelector.Namespaces
	if !sortUnique(names, 1) {
		return errors.New("selector must list distinct namespaces")
	}
	for _, name := range names {
		if !namespace.MatchString(name) {
			return errors.New("invalid namespace in selector")
		}
	}
	if r.ObservationWindow != "" {
		parsed, err := time.ParseDuration(r.ObservationWindow)
		if err != nil || parsed <= 0 || parsed > 24*time.Hour {
			return errors.New("observation_window must be a positive duration of at most 24 hours")
		}
		r.ObservationWindow = parsed.String()
	}
	return nil
}

func sortUnique(values []string, minimum int) bool {
	slices.Sort(values)
	return values != nil && len(values) >= minimum && len(slices.Compact(values)) == len(values)
}

func digest(document any) (string, error) {
	b, err := json.Marshal(document)
	if err != nil {
		return "", fmt.Errorf("encode document: %w", err)
	}
	canonical := jsontext.Value(b)
	if err := canonical.Canonicalize(); err != nil {
		return "", fmt.Errorf("canonicalize document: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
