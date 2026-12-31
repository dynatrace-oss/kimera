package settle

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
	"github.com/dynatrace-oss/kimera/controller/kindharness/writeinventory"
)

func preflightPlan() Plan {
	return Plan{Shapes: []string{"shape"}, InactiveReads: []string{}, Workers: []Worker{
		{ID: "read/1", Role: RoleRead, Verb: "list", Reads: []writeinventory.SupplementalReadTarget{{APIGroup: "batch", Resource: "jobs", Namespace: ManagedNamespace}}},
		{ID: "watch/1", Role: RoleWatch, Scope: Target{Resource: "validation.kimera.dev/validationruns", Namespace: OperatorNamespace}},
	}}
}

func ssarRecord(permission Permission, allowed bool) string {
	attrs := fmt.Sprintf(`"verb":%q,"resource":%q`, permission.Verb, permission.Resource)
	if permission.Group != "" {
		attrs += fmt.Sprintf(`,"group":%q`, permission.Group)
	}
	if permission.Namespace != "" {
		attrs += fmt.Sprintf(`,"namespace":%q`, permission.Namespace)
	}
	if permission.ResourceName != "" {
		attrs += fmt.Sprintf(`,"name":%q`, permission.ResourceName)
	}
	return fmt.Sprintf(`{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"resourceAttributes":{%s}},"status":{"allowed":%v}}`, attrs, allowed)
}

func TestValidateAuthorizationRecords(t *testing.T) {
	plan := preflightPlan()
	var lines []string
	for _, permission := range SSARPermissions(plan) {
		lines = append(lines, ssarRecord(permission, true))
	}
	valid := strings.Join(lines, "\n") + "\n"
	if reasons := validateAuthorizationRecords([]byte(valid), plan); len(reasons) != 0 {
		t.Fatalf("valid preflight rejected: %v", reasons)
	}
	if reasons := validateAuthorizationRecords([]byte(strings.Join(lines[1:], "\n")+"\n"), plan); len(reasons) == 0 {
		t.Fatal("missing permission accepted")
	}
	denied := ssarRecord(SSARPermissions(plan)[0], false)
	if reasons := validateAuthorizationRecords([]byte(denied+"\n"), plan); len(reasons) == 0 {
		t.Fatal("denied preflight accepted")
	}
	if reasons := validateAuthorizationRecords([]byte("{not json\n"), plan); len(reasons) == 0 {
		t.Fatal("malformed preflight accepted")
	}
	extra := ssarRecord(Permission{Verb: "delete", Resource: "pods"}, true)
	if reasons := validateAuthorizationRecords([]byte(valid+extra+"\n"), plan); len(reasons) == 0 {
		t.Fatal("unexpected permission accepted")
	}
}

func activationInventory() auditcompare.Inventory {
	hash := strings.Repeat("ab", 32)
	return auditcompare.Inventory{Entries: []auditcompare.InventoryEntry{
		{PolicyName: "kimera-run-deletion.validation.kimera.dev", BindingName: "kimera-run-deletion-binding", PolicyDigest: hash, BindingDigest: hash},
		{PolicyName: "kimera-finalizer.validation.kimera.dev", BindingName: "kimera-finalizer-binding", PolicyDigest: hash, BindingDigest: hash},
		{PolicyName: "kimera-runner-admission.validation.kimera.dev", BindingName: "kimera-runner-admission-binding", PolicyDigest: hash, BindingDigest: hash},
	}}
}

func sarPreflightRecord() string {
	return `{"recordType":"sar-preflight","time":"2025-01-01T00:00:00Z","spec":{"user":"system:serviceaccount:kimera-system:kimera-controller","resourceAttributes":{"verb":"delete","group":"batch","resource":"jobs","namespace":"unguard"}},"status":{"allowed":true},"error":"<nil>"}`
}

func canaryRecord(entry auditcompare.InventoryEntry, trial string, proven bool) string {
	pair := strings.TrimSuffix(entry.PolicyName, ".validation.kimera.dev")
	result := `{"code":422,"reason":"Invalid","causes":["` + entry.CausePrefix() + `message"]}`
	if !proven {
		result = `{"error":"not yet denied"}`
	}
	record := fmt.Sprintf(`{"time":"2025-01-01T00:00:00Z","trial":%q,"pair":%q,"dryRun":true,"proven":%v,"result":%s}`, trial, pair, proven, result)
	if pair == "kimera-run-deletion" {
		record = record[:len(record)-1] + `,"impersonateUser":"system:serviceaccount:kimera-system:kimera-controller","impersonateGroups":["system:masters"]}`
	}
	return record
}

// exemptionRecords returns one proven record per exemption check, each with its required outcome.
func exemptionRecords(inventory auditcompare.Inventory, trial string) []string {
	records := []string{}
	for _, check := range harnesskit.ExemptionChecks() {
		var entry auditcompare.InventoryEntry
		for _, candidate := range inventory.Entries {
			if strings.TrimSuffix(candidate.PolicyName, ".validation.kimera.dev") == check.Pair {
				entry = candidate
			}
		}
		result := `{"code":201,"reason":""}`
		if check.Outcome == harnesskit.ExemptionDenied {
			result = `{"code":422,"reason":"Invalid","causes":["` + entry.CausePrefix() + `message"]}`
		}
		labels, _ := json.Marshal(check.Labels)
		records = append(records, fmt.Sprintf(`{"time":"2025-01-01T00:00:00Z","trial":%q,"exemption":%q,"identity":%q,"labels":%s,"dryRun":%v,"proven":true,"result":%s}`,
			trial, check.Name, check.Identity, labels, check.DryRun, result))
	}
	return records
}

// editExemption replaces the first occurrence of old in the named exemption record.
func editExemption(records []string, name, old, replacement string) []string {
	for i, record := range records {
		if strings.Contains(record, `"exemption":"`+name+`"`) {
			records[i] = strings.Replace(record, old, replacement, 1)
			return records
		}
	}
	return records
}

func activationFixture(t *testing.T, mutate func(records []string) []string) string {
	t.Helper()
	inventory := activationInventory()
	trials := []string{"m1-s00-a1"}
	records := []string{}
	// initial gate, then pre-trial and post-trial gates.
	for range []int{0, 1, 2} {
		records = append(records, sarPreflightRecord())
	}
	records = append(records, exemptionRecords(inventory, "initial")...)
	for _, entry := range inventory.Entries {
		records = append(records, canaryRecord(entry, "initial", true))
	}
	for _, trial := range trials {
		for range 2 {
			records = append(records, exemptionRecords(inventory, trial)...)
			for _, entry := range inventory.Entries {
				records = append(records, canaryRecord(entry, trial, true))
			}
		}
	}
	if mutate != nil {
		records = mutate(records)
	}
	dir := t.TempDir()
	content := strings.Join(records, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "admission-activation.jsonl"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func activationEvidence() Evidence {
	return Evidence{Trials: []TrialRecord{{TrialID: "m1-s00-a1"}}}
}

func TestValidateActivationEvidence(t *testing.T) {
	inventory := activationInventory()
	if err := validateActivationEvidence(activationFixture(t, nil), activationEvidence(), inventory); err != nil {
		t.Fatalf("valid activation evidence rejected: %v", err)
	}
	cases := map[string]func(records []string) []string{
		"missing trial proof": func(records []string) []string { return records[:len(records)-1] },
		"extra unknown key": func(records []string) []string {
			records[len(records)-1] = strings.TrimSuffix(records[len(records)-1], "}") + `,"extra":1}`
			return records
		},
		"forbidden outcome": func(records []string) []string {
			records[len(records)-1] = strings.Replace(records[len(records)-1], `"code":422`, `"code":403`, 1)
			return records
		},
		"wrong cause": func(records []string) []string {
			records[len(records)-1] = strings.Replace(records[len(records)-1], "denied request", "other denial", 1)
			return records
		},
		"unproven final": func(records []string) []string {
			entry := inventory.Entries[len(inventory.Entries)-1]
			return append(records, canaryRecord(entry, "m1-s00-a1", false))
		},
		"unknown trial": func(records []string) []string {
			records[len(records)-1] = strings.Replace(records[len(records)-1], `"trial":"m1-s00-a1"`, `"trial":"other"`, 1)
			return records
		},
		"exemption wrong outcome": func(records []string) []string {
			return editExemption(records, "admission-exemption-unlabeled", `"code":422`, `"code":201`)
		},
		"exemption forbidden outcome": func(records []string) []string {
			return editExemption(records, "admission-exemption-run-labeled", `"code":422`, `"code":403`)
		},
		"exemption unknown name": func(records []string) []string {
			return editExemption(records, "admission-exemption-labeled", `"exemption":"admission-exemption-labeled"`, `"exemption":"admission-exemption-other"`)
		},
		"exemption wrong identity": func(records []string) []string {
			return editExemption(records, "admission-exemption-labeled", `"identity":"system:serviceaccount:kimera-system:kimera-controller"`, `"identity":"someone"`)
		},
		"exemption missing labels": func(records []string) []string {
			return editExemption(records, "admission-exemption-unlabeled", `"labels":{},`, ``)
		},
		"exemption missing proof": func(records []string) []string {
			kept := []string{}
			for _, record := range records {
				if !strings.Contains(record, `"exemption":"admission-exemption-false-label"`) {
					kept = append(kept, record)
				}
			}
			return kept
		},
	}
	for name, mutate := range cases {
		if err := validateActivationEvidence(activationFixture(t, mutate), activationEvidence(), inventory); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func admissionObject(kind, name string, spec, extra map[string]any) unstructured.Unstructured {
	object := map[string]any{
		"kind": kind,
		"metadata": map[string]any{
			"name": name, "uid": name + "-uid", "resourceVersion": "7", "generation": json.Number("1"),
		},
		"spec": spec,
	}
	for key, value := range extra {
		object[key] = value
	}
	return unstructured.Unstructured{Object: object}
}

func admissionFixture() (snapshot []unstructured.Unstructured, desired []*unstructured.Unstructured) {
	policySpec := map[string]any{"validations": []any{map[string]any{"expression": "true"}}}
	bindingSpec := map[string]any{"policyName": "kimera-run-deletion.validation.kimera.dev"}
	settled := map[string]any{"observedGeneration": json.Number("1"), "typeChecking": map[string]any{}}
	policy := admissionObject("ValidatingAdmissionPolicy", "kimera-run-deletion.validation.kimera.dev", policySpec, map[string]any{"status": settled})
	binding := admissionObject("ValidatingAdmissionPolicyBinding", "kimera-run-deletion-binding", bindingSpec, nil)
	desiredPolicy := admissionObject("ValidatingAdmissionPolicy", "kimera-run-deletion.validation.kimera.dev", policySpec, nil)
	desiredBinding := admissionObject("ValidatingAdmissionPolicyBinding", "kimera-run-deletion-binding", bindingSpec, nil)
	return []unstructured.Unstructured{policy, binding}, []*unstructured.Unstructured{&desiredPolicy, &desiredBinding}
}

func TestValidateAdmissionBoundary(t *testing.T) {
	snapshot, desired := admissionFixture()
	inventory := activationInventory()
	if err := validateAdmissionBoundary(snapshot, desired, inventory); err != nil {
		t.Fatalf("valid boundary rejected: %v", err)
	}

	mutated, _ := admissionFixture()
	validations := mutated[0].Object["spec"].(map[string]any)["validations"].([]any)
	validations[0].(map[string]any)["expression"] = "false"
	if err := validateAdmissionBoundary(mutated, desired, inventory); err == nil {
		t.Error("spec mismatch accepted")
	}

	unsettled, _ := admissionFixture()
	delete(unsettled[0].Object["status"].(map[string]any), "typeChecking")
	if err := validateAdmissionBoundary(unsettled, desired, inventory); err == nil {
		t.Error("missing typeChecking accepted")
	}

	unobserved, _ := admissionFixture()
	unobserved[0].Object["status"].(map[string]any)["observedGeneration"] = json.Number("0")
	if err := validateAdmissionBoundary(unobserved, desired, inventory); err == nil {
		t.Error("stale observedGeneration accepted")
	}

	extra, _ := admissionFixture()
	extra = append(extra, admissionObject("ValidatingAdmissionPolicy", "other.validation.kimera.dev", map[string]any{}, nil))
	if err := validateAdmissionBoundary(extra, desired, inventory); err == nil {
		t.Error("unexpected live object accepted")
	}

	missing, _ := admissionFixture()
	if err := validateAdmissionBoundary(missing[:1], desired, inventory); err == nil {
		t.Error("missing live object accepted")
	}
}

func TestLiveDigestSnapshot(t *testing.T) {
	snapshot, _ := admissionFixture()
	digest, err := LiveDigest(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !validSHA256Hex(digest) {
		t.Errorf("digest %q malformed", digest)
	}
	reordered := []unstructured.Unstructured{snapshot[1], snapshot[0]}
	again, err := LiveDigest(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if again != digest {
		t.Error("live digest depends on input order")
	}
	mutated, _ := admissionFixture()
	mutated[0].Object["metadata"].(map[string]any)["resourceVersion"] = "8"
	changed, err := LiveDigest(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if changed == digest {
		t.Error("live digest ignores resourceVersion")
	}
}

func TestValidateFixtureDigests(t *testing.T) {
	keys := map[string]bool{}
	for _, spec := range setupFixtures {
		keys[spec.key] = true
		if spec.key != FixtureRunFinalizer {
			keys[spec.resource] = true
		}
	}
	parts := []string{}
	for key := range keys {
		parts = append(parts, fmt.Sprintf("%q:%q", key, strings.Repeat("ab", 32)))
	}
	valid := "{" + strings.Join(parts, ",") + "}"
	if err := validateFixtureDigests([]byte(valid)); err != nil {
		t.Fatalf("valid fixture digests rejected: %v", err)
	}
	if err := validateFixtureDigests([]byte("{}")); err == nil {
		t.Error("empty fixture digests accepted")
	}
	malformed := strings.Replace(valid, strings.Repeat("ab", 32), "nothex", 1)
	if err := validateFixtureDigests([]byte(malformed)); err == nil {
		t.Error("malformed digest accepted")
	}
}

func TestScanTrialParentReasons(t *testing.T) {
	base := TrialScan{
		Plan: Plan{}, Minor: "1.30", TrialID: "m1-s00-a1", T0: 1000,
		Persist:      PersistResult{FsyncCompleted: true, SHA256: strings.Repeat("ab", 32)},
		ReadyPresent: true, ProbeExit: "signal: killed",
		EnvRaw:   []byte(`{"childEnvKeys":[],"kubeFeatureEnvKeys":[]}`),
		AuthzRaw: nil,
	}
	verdict, censored, pinInput := ScanTrial(base)
	if len(verdict.Reasons) != 0 {
		t.Fatalf("clean scan invalid: %v", verdict.Reasons)
	}
	if censored || pinInput != 0 {
		t.Fatalf("clean scan censored=%v pin=%v", censored, pinInput)
	}

	crash := base
	crash.ReadyPresent, crash.ProbeExit = false, "exit status 1"
	verdict, _, _ = ScanTrial(crash)
	wantPrefix := []string{"probe exited before ready: exit status 1", "probe did not die by SIGKILL: exit status 1"}
	if len(verdict.Reasons) < len(wantPrefix) {
		t.Fatalf("crash reasons = %v", verdict.Reasons)
	}
	for index, want := range wantPrefix {
		if verdict.Reasons[index] != want {
			t.Errorf("reason %d = %q, want %q", index, verdict.Reasons[index], want)
		}
	}

	timeout := base
	timeout.ReadyPresent, timeout.ProbeExit = false, ""
	verdict, _, _ = ScanTrial(timeout)
	if len(verdict.Reasons) < 2 || verdict.Reasons[0] != "probe not ready within 2m0s" || verdict.Reasons[1] != "probe not reaped within 5s: death unproven" {
		t.Errorf("timeout reasons = %v", verdict.Reasons)
	}

	noise := base
	noise.Noisy, noise.NoiseWrites = true, 0
	verdict, _, _ = ScanTrial(noise)
	found := false
	for _, reason := range verdict.Reasons {
		found = found || reason == "noise load produced no write"
	}
	if !found {
		t.Errorf("noise reason missing: %v", verdict.Reasons)
	}

	envBad := base
	envBad.EnvRaw = []byte(`{"childEnvKeys":["HOME"],"kubeFeatureEnvKeys":[]}`)
	verdict, _, _ = ScanTrial(envBad)
	found = false
	for _, reason := range verdict.Reasons {
		found = found || strings.HasPrefix(reason, "child environment record:")
	}
	if !found {
		t.Errorf("child environment reason missing: %v", verdict.Reasons)
	}

	corrupt := base
	corrupt.JournalBytes = []byte("{broken\n")
	verdict, censored, pinInput = ScanTrial(corrupt)
	found = false
	for _, reason := range verdict.Reasons {
		found = found || strings.HasPrefix(reason, "journal corruption:")
	}
	if !found {
		t.Errorf("journal corruption reason missing: %v", verdict.Reasons)
	}
	if censored || pinInput != 0 {
		t.Errorf("corrupt journal censoring = %v pin %v, want zero values", censored, pinInput)
	}
	if len(verdict.Coverage) != 0 || verdict.Coverage == nil {
		t.Errorf("corrupt journal coverage = %v, want initialized empty map", verdict.Coverage)
	}
}

func TestScanTrialCensoring(t *testing.T) {
	base := TrialScan{
		Plan: Plan{}, Minor: "1.30", TrialID: "m1-s00-a1", T0: 1000,
		Persist:      PersistResult{FsyncCompleted: true, SHA256: strings.Repeat("ab", 32)},
		ReadyPresent: true, ProbeExit: "signal: killed",
		EnvRaw: []byte(`{"childEnvKeys":[],"kubeFeatureEnvKeys":[]}`),
	}
	event := Observation{FirstSeen: 1000 + int64(10*time.Second)}
	base.Events = []Observation{event}
	_, censored, pinInput := ScanTrial(base)
	if censored || pinInput != 10*time.Second {
		t.Errorf("pin input = %v censored %v, want 10s false", pinInput, censored)
	}
}

func TestEvidenceStrictRoundTrip(t *testing.T) {
	evidence := verificationEvidence("1.30", 100*time.Second)
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Evidence
	if err := DecodeStrictJSON(raw, &decoded); err != nil {
		t.Fatalf("strict decode of measurement-shaped evidence: %v", err)
	}
	equal, err := CanonicalJSONEqual(evidence, decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !equal {
		t.Fatal("strict round-trip is not canonically equal")
	}
	tampered := strings.Replace(string(raw), `"kubernetesMinor":"1.30"`, `"kubernetesMinor":"1.30","extra":1`, 1)
	if err := DecodeStrictJSON([]byte(tampered), &decoded); err == nil {
		t.Fatal("unknown top-level key accepted")
	}
}

func TestTrialRecordStrictRoundTrip(t *testing.T) {
	evidence := verificationEvidence("1.30", 100*time.Second)
	if len(evidence.Trials) == 0 {
		t.Fatal("fixture has no trials")
	}
	raw, err := json.Marshal(evidence.Trials[0])
	if err != nil {
		t.Fatal(err)
	}
	var decoded TrialRecord
	if err := DecodeStrictJSON(raw, &decoded); err != nil {
		t.Fatalf("strict decode of trial record: %v", err)
	}
	equal, err := CanonicalJSONEqual(evidence.Trials[0], decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !equal {
		t.Fatal("trial strict round-trip is not canonically equal")
	}
}

func TestProbeConfigStrictRoundTrip(t *testing.T) {
	config := ProbeConfig{
		Trial: "m1-s00-a1", Host: "https://127.0.0.1:6443", CAData: []byte("ca"), TokenFile: "/secrets/m1-s00-a1.token",
		Plan:   preflightPlan(),
		RunUID: "uid", QueriesPath: "/t/queries.jsonl", ReadyPath: "/t/ready", EnvPath: "/t/child-env.json", AuthzPath: "/t/authorization-preflight.jsonl",
		Names: map[string]string{"validationruns|kimera-system": "run-status"},
	}
	config.Fixtures = map[string]*unstructured.Unstructured{"run-status": {Object: map[string]any{"kind": "ValidationRun"}}}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	var decoded ProbeConfig
	if err := DecodeStrictJSON(raw, &decoded); err != nil {
		t.Fatalf("strict decode of probe config: %v", err)
	}
	equal, err := CanonicalJSONEqual(config, decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !equal {
		t.Fatal("probe config strict round-trip is not canonically equal")
	}
}
