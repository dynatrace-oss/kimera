package runplan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
)

type recipeDocument struct {
	Version              string                    `json:"version"`
	Preconditions        []string                  `json:"preconditions"`
	TargetSelector       recipeTargetSelector      `json:"target_selector"`
	Risk                 string                    `json:"risk"`
	TrustedOperation     string                    `json:"trusted_operation,omitempty"`
	ExpectedSignals      []string                  `json:"expected_signals"`
	EvidenceRequirements []string                  `json:"evidence_requirements"`
	Cleanup              string                    `json:"cleanup"`
	RequiredCapabilities []string                  `json:"required_capabilities"`
	ObservationWindow    string                    `json:"observation_window,omitempty"`
	Operations           []recipeOperationDocument `json:"operations,omitempty"`
	Budgets              *recipeBudgetDocument     `json:"budgets,omitempty"`
}

type recipeTargetSelector struct {
	Namespaces []string `json:"namespaces"`
}

type recipeOperationDocument struct {
	Type       string                `json:"type"`
	Parameters []apicommon.Parameter `json:"parameters"`
}

type recipeBudgetDocument struct {
	Operations       int32 `json:"operations"`
	Mutations        int32 `json:"mutations"`
	WallClockSeconds int32 `json:"wall_clock_seconds"`
	Concurrency      int32 `json:"concurrency"`
}

func RecipeDocumentDigest(spec validationv1alpha1.ValidationRecipeSpec) (string, error) {
	document := recipeDocument{
		Version:              spec.Version,
		Preconditions:        sortedStrings(spec.Preconditions),
		TargetSelector:       recipeTargetSelector{Namespaces: sortedStrings(spec.TargetSelector.Namespaces)},
		Risk:                 spec.Risk,
		TrustedOperation:     spec.TrustedOperation,
		ExpectedSignals:      sortedStrings(spec.ExpectedSignals),
		EvidenceRequirements: sortedStrings(spec.EvidenceRequirements),
		Cleanup:              spec.Cleanup,
		RequiredCapabilities: sortedStrings(spec.RequiredCapabilities),
	}
	if spec.ObservationWindow != nil {
		document.ObservationWindow = spec.ObservationWindow.Duration.String()
	}
	if len(spec.Operations) > 0 {
		document.Operations = make([]recipeOperationDocument, 0, len(spec.Operations))
		for _, operation := range spec.Operations {
			parameters := make([]apicommon.Parameter, len(operation.Parameters))
			copy(parameters, operation.Parameters)
			document.Operations = append(document.Operations, recipeOperationDocument{Type: operation.Type, Parameters: parameters})
		}
	}
	if spec.Budgets != nil {
		document.Budgets = &recipeBudgetDocument{
			Operations:       spec.Budgets.Operations,
			Mutations:        spec.Budgets.Mutations,
			WallClockSeconds: spec.Budgets.WallClockSeconds,
			Concurrency:      spec.Budgets.Concurrency,
		}
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return "", fmt.Errorf("encode reconstructed recipe document: %w", err)
	}
	canonical := jsontext.Value(encoded)
	if err := canonical.Canonicalize(); err != nil {
		return "", fmt.Errorf("canonicalize reconstructed recipe document: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func sortedStrings(values []string) []string {
	out := make([]string, len(values))
	copy(out, values)
	slices.Sort(out)
	return out
}
