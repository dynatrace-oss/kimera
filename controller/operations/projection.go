package operations

import (
	jsonv1 "encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ProjectionVersion is the projection document version token. The projection is the
// deterministic metadata view shared by the generators and the Python read-only mirror:
// it carries parameter specs, output fact and assertion metadata and the frozen
// vocabularies, and never execution detail, verb rows or handler information.
const ProjectionVersion = "operation-registry-projection/v1"

// MetadataProjection renders the deterministic projection of one registry document as
// canonical JSON: sorted object keys through the encoding/json map ordering, no
// insignificant whitespace, entries sorted by operation type and every set-shaped array
// sorted ascending. Byte stability across regeneration is the contract.
func MetadataProjection(document *Document) ([]byte, error) {
	entries := make([]any, 0, len(document.Entries))
	for _, entry := range document.Entries {
		entries = append(entries, projectEntry(entry))
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].(map[string]any)["operation_type"].(string) < entries[j].(map[string]any)["operation_type"].(string)
	})
	projection := map[string]any{
		"version":                  ProjectionVersion,
		"registry_revision":        document.Revision,
		"registry_document_sha256": EmbeddedDocumentSHA256(),
		"risk_order":               orderedCopy(document.RiskOrder),
		"assertion_results":        sortedCopy(document.AssertionResults),
		"mutation_families":        sortedCopy(document.MutationFamilies),
		"effect_actions":           sortedCopy(document.EffectActions),
		"denied_effect_actions":    sortedCopy(document.DeniedEffectActions),
		"entries":                  entries,
	}
	// HTML escaping is disabled so the bytes exactly equal the Python canonical form
	// json.dumps(sort_keys=True, separators=(",", ":")) for the ASCII-only registry text.
	var buf strings.Builder
	encoder := jsonv1.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(projection); err != nil {
		return nil, fmt.Errorf("marshal metadata projection: %w", err)
	}
	return []byte(strings.TrimSuffix(buf.String(), "\n")), nil
}

func projectEntry(entry Entry) map[string]any {
	parameters := make([]any, 0, len(entry.Input.Parameters))
	for _, parameter := range entry.Input.Parameters {
		parameters = append(parameters, projectParameter(parameter))
	}
	sort.Slice(parameters, func(i, j int) bool {
		return parameters[i].(map[string]any)["name"].(string) < parameters[j].(map[string]any)["name"].(string)
	})
	facts := make([]any, 0, len(entry.Output.Facts))
	for _, fact := range entry.Output.Facts {
		projected := map[string]any{
			"key":        fact.Key,
			"type":       fact.Type,
			"provenance": fact.Provenance,
		}
		if len(fact.Values) > 0 {
			projected["values"] = sortedCopy(fact.Values)
		}
		if fact.MaxItems != nil {
			projected["max_items"] = *fact.MaxItems
		}
		facts = append(facts, projected)
	}
	sort.Slice(facts, func(i, j int) bool {
		return facts[i].(map[string]any)["key"].(string) < facts[j].(map[string]any)["key"].(string)
	})
	assertions := make([]any, 0, len(entry.Output.Assertions))
	for _, assertion := range entry.Output.Assertions {
		want, err := assertion.Want.MarshalJSON()
		if err != nil {
			want = []byte("null")
		}
		var wantValue any
		if err := jsonv1.Unmarshal(want, &wantValue); err != nil {
			wantValue = nil
		}
		assertions = append(assertions, map[string]any{
			"id":         assertion.ID,
			"fact_key":   assertion.FactKey,
			"comparator": assertion.Comparator,
			"want":       wantValue,
		})
	}
	sort.Slice(assertions, func(i, j int) bool {
		return assertions[i].(map[string]any)["id"].(string) < assertions[j].(map[string]any)["id"].(string)
	})
	workloadKinds := sortedCopy(entry.Target.WorkloadKinds)
	return map[string]any{
		"operation_type":    entry.OperationType,
		"operation_class":   entry.OperationClass,
		"recipe_visible":    entry.RecipeVisible,
		"risk":              entry.Risk,
		"description":       entry.Description,
		"target":            map[string]any{"kind": entry.Target.Kind, "workload_kinds": workloadKinds},
		"parameters":        parameters,
		"output_facts":      facts,
		"output_assertions": assertions,
		"output_limit": map[string]any{
			"max_bytes":         entry.OutputLimit.MaxBytes,
			"max_assertions":    entry.OutputLimit.MaxAssertions,
			"max_evidence_refs": entry.OutputLimit.MaxEvidenceRefs,
		},
	}
}

func projectParameter(parameter ParameterSpec) map[string]any {
	projected := map[string]any{
		"name":     parameter.Name,
		"type":     parameter.Type,
		"required": parameter.Required,
	}
	if len(parameter.Values) > 0 {
		projected["values"] = sortedCopy(parameter.Values)
	}
	if parameter.Min != nil {
		projected["min"] = *parameter.Min
	}
	if parameter.Max != nil {
		projected["max"] = *parameter.Max
	}
	if parameter.MinItems != nil {
		projected["min_items"] = *parameter.MinItems
	}
	if parameter.MaxItems != nil {
		projected["max_items"] = *parameter.MaxItems
	}
	if len(parameter.ExactItems) > 0 {
		projected["exact_items"] = sortedCopy(parameter.ExactItems)
	}
	if parameter.MaxLength != nil {
		projected["max_length"] = *parameter.MaxLength
	}
	return projected
}

func orderedCopy(in []string) []any {
	out := make([]any, 0, len(in))
	for _, item := range in {
		out = append(out, item)
	}
	return out
}

func sortedCopy(in []string) []any {
	out := make([]any, 0, len(in))
	for _, item := range in {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].(string) < out[j].(string) })
	return out
}
