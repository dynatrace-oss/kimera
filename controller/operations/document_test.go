package operations_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

func requireEmbedded(t *testing.T) *operations.Document {
	t.Helper()
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatalf("load embedded registry: %v", err)
	}
	return document
}

func TestEmbeddedDocumentShape(t *testing.T) {
	document := requireEmbedded(t)
	if document.Version != "operation-registry/v1" {
		t.Fatalf("version = %q", document.Version)
	}
	if document.Revision != 1 {
		t.Fatalf("revision = %d", document.Revision)
	}
	wantRisk := []string{"read_only", "ephemeral_workload", "mutate_owned", "mutate_preexisting", "destructive"}
	if strings.Join(document.RiskOrder, ",") != strings.Join(wantRisk, ",") {
		t.Fatalf("risk order = %#v", document.RiskOrder)
	}
	wantResults := []string{"PASS", "FAIL", "INCONCLUSIVE", "UNAVAILABLE", "ERROR"}
	if strings.Join(document.AssertionResults, ",") != strings.Join(wantResults, ",") {
		t.Fatalf("assertion results = %#v", document.AssertionResults)
	}
	wantFamilies := []string{"mutate_deployment", "mutate_network_policy", "mutate_rbac", "mutate_namespace", "run_probe_pod"}
	if strings.Join(document.MutationFamilies, ",") != strings.Join(wantFamilies, ",") {
		t.Fatalf("mutation families = %#v", document.MutationFamilies)
	}
	wantActions := []string{"create_owned_object", "patch_deployment", "rollback_deployment", "patch_namespace_labels", "delete_owned_object", "delete_collection"}
	if strings.Join(document.EffectActions, ",") != strings.Join(wantActions, ",") {
		t.Fatalf("effect actions = %#v", document.EffectActions)
	}
	if len(document.DeniedEffectActions) != 1 || document.DeniedEffectActions[0] != "delete_collection" {
		t.Fatalf("denied effect actions = %#v", document.DeniedEffectActions)
	}
	if len(document.Entries) != 5 {
		t.Fatalf("entries = %d", len(document.Entries))
	}
	ids := make([]string, 0, len(document.Entries))
	for _, entry := range document.Entries {
		ids = append(ids, entry.OperationType)
	}
	wantIDs := []string{"admission_dry_run", "assess_namespace", "permission_probe", "host_namespace_assessment", "limits_assessment"}
	if strings.Join(ids, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("entry order = %#v", ids)
	}
}

func TestEmbeddedInitialEntries(t *testing.T) {
	document := requireEmbedded(t)
	for _, entry := range document.Entries {
		if entry.OperationClass != "experiment" || !entry.RecipeVisible {
			t.Errorf("%s class/visibility = %s/%v", entry.OperationType, entry.OperationClass, entry.RecipeVisible)
		}
		if entry.Description == "" || len(entry.Description) > 512 {
			t.Errorf("%s invalid description length", entry.OperationType)
		}
		for _, r := range entry.Description {
			if r < 0x20 || r > 0x7e {
				t.Errorf("%s description contains non-printable or non-ASCII %q", entry.OperationType, r)
			}
		}
		if entry.Target.Kind != "namespace" || len(entry.Target.WorkloadKinds) != 0 {
			t.Errorf("%s target = %#v", entry.OperationType, entry.Target)
		}
		if entry.Execution.Mode != "controller_direct" || entry.Execution.RunnerClass != "none" || entry.Execution.KubernetesAPI {
			t.Errorf("%s execution = %#v", entry.OperationType, entry.Execution)
		}
		if entry.Risk != "read_only" || entry.MutationCost != 0 || entry.CleanupCost != 0 {
			t.Errorf("%s risk/costs = %s/%d/%d", entry.OperationType, entry.Risk, entry.MutationCost, entry.CleanupCost)
		}
		if entry.Idempotency.KeyFormat != "operation-invocation/v1" || entry.Idempotency.AmbiguousAttempt != "no_effect" {
			t.Errorf("%s idempotency = %#v", entry.OperationType, entry.Idempotency)
		}
		if entry.Cleanup.Strategy != "none" || entry.Cleanup.Implementation != "none" || entry.Cleanup.Verifier != "not_required" {
			t.Errorf("%s cleanup = %#v", entry.OperationType, entry.Cleanup)
		}
		if entry.TimeoutSeconds != 30 {
			t.Errorf("%s timeout = %d", entry.OperationType, entry.TimeoutSeconds)
		}
		if entry.OutputLimit.MaxBytes != 8192 || entry.OutputLimit.MaxAssertions != 8 || entry.OutputLimit.MaxEvidenceRefs != 32 {
			t.Errorf("%s output limit = %#v", entry.OperationType, entry.OutputLimit)
		}
		if entry.Network.Egress != "none" {
			t.Errorf("%s egress = %q", entry.OperationType, entry.Network.Egress)
		}
		if entry.Observation.ObjectAdoption != "none" || len(entry.Observation.OwnedObjectKinds) != 0 {
			t.Errorf("%s observation = %#v", entry.OperationType, entry.Observation)
		}
		if len(entry.MutationMapping.Families) != 0 || len(entry.MutationMapping.EffectActions) != 0 {
			t.Errorf("%s mutation mapping = %#v", entry.OperationType, entry.MutationMapping)
		}
	}

	assess := document.Entries[1]
	if len(assess.Input.Parameters) != 0 || len(assess.SideEffects) != 0 {
		t.Errorf("assess input/side effects = %#v/%#v", assess.Input.Parameters, assess.SideEffects)
	}
	if len(assess.Verbs) != 5 {
		t.Fatalf("assess verb rows = %d", len(assess.Verbs))
	}
	if len(assess.Output.Facts) != 4 || len(assess.Output.Assertions) != 2 {
		t.Fatalf("assess output declarations = %d facts/%d assertions", len(assess.Output.Facts), len(assess.Output.Assertions))
	}

	permission := document.Entries[2]
	if len(permission.Input.Parameters) != 2 {
		t.Fatalf("permission parameters = %d", len(permission.Input.Parameters))
	}
	if len(permission.Output.Facts) != 5 || len(permission.Output.Assertions) != 2 {
		t.Fatalf("permission output declarations = %d facts/%d assertions", len(permission.Output.Facts), len(permission.Output.Assertions))
	}

	admission := document.Entries[0]
	if len(admission.Input.Parameters) != 1 || admission.Input.Parameters[0].Name != "case_id" {
		t.Fatalf("admission parameters = %#v", admission.Input.Parameters)
	}
	if len(admission.Output.Facts) != 2 || len(admission.Output.Assertions) != 2 {
		t.Fatalf("admission output declarations = %d facts/%d assertions", len(admission.Output.Facts), len(admission.Output.Assertions))
	}
}

func TestDocumentHashIsEmbeddedByteHash(t *testing.T) {
	requireEmbedded(t)
	sum := sha256.Sum256(operations.EmbeddedDocumentBytes())
	if got := operations.EmbeddedDocumentSHA256(); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("document hash = %q, want %x", got, sum)
	}
	if len(operations.EmbeddedDocumentSHA256()) != 64 {
		t.Fatalf("document hash length = %d", len(operations.EmbeddedDocumentSHA256()))
	}
}

func TestParseDocumentRejections(t *testing.T) {
	valid := string(operations.EmbeddedDocumentBytes())
	cases := []struct {
		name string
		data string
		want error
	}{
		{"malformed", `{`, operations.ErrInvalid},
		{"unknown-member", strings.Replace(valid, `"version"`, `"unexpected":true,"version"`, 1), operations.ErrInvalid},
		{"missing-version", strings.Replace(valid, `"version": "operation-registry/v1",`, ``, 1), operations.ErrInvalid},
		{"explicit-null", strings.Replace(valid, `"version": "operation-registry/v1"`, `"version":null`, 1), operations.ErrInvalid},
		{"duplicate-key", `{"version":"operation-registry/v1","version":"operation-registry/v1"}`, operations.ErrInvalid},
		{"escaped-duplicate-key", `{"version":"operation-registry/v1","versio\u006e":"operation-registry/v1"}`, operations.ErrInvalid},
		{"unsupported-version", strings.Replace(valid, `"version": "operation-registry/v1"`, `"version":"operation-registry/v2"`, 1), operations.ErrSkew},
		{"revision-zero", strings.Replace(valid, `"revision": 1`, `"revision":0`, 1), operations.ErrSkew},
		{"revision-two", strings.Replace(valid, `"revision": 1`, `"revision":2`, 1), operations.ErrSkew},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := operations.ParseDocument([]byte(tc.data))
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want errors.Is(..., %v)", err, tc.want)
			}
		})
	}
}
