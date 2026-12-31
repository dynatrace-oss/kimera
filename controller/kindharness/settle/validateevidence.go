package settle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// EvidenceValidationInputs are the tree-regenerated inputs of raw-evidence validation.
type EvidenceValidationInputs struct {
	Plan               Plan
	Tree               Evidence
	Oracle             OracleManifest
	AdmissionInventory auditcompare.Inventory
	DesiredAdmission   []*unstructured.Unstructured
}

// ValidatedMinorEvidence carries the validated evidence and the output digests of one minor.
type ValidatedMinorEvidence struct {
	Evidence        Evidence
	EvidenceSHA256  string
	ManifestSHA256  string
	FileSetSHA256   string
	OracleSHA256    string
	RawEvidenceRoot string
}

func strictJSONLines(name string, data []byte) ([][]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, fmt.Errorf("%s has a partial final line", name)
	}
	parts := bytes.Split(data, []byte{'\n'})
	return parts[:len(parts)-1], nil
}

func strictJSONObject(name string, data []byte) (map[string]any, error) {
	model, err := parseStrictJSON(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	object, ok := model.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", name)
	}
	return object, nil
}

func readMandatoryFile(dir, name string) ([]byte, error) {
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("mandatory file %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("mandatory file %s is not regular", name)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read mandatory file %s: %w", name, err)
	}
	return data, nil
}

func validateHashFields(evidence Evidence) error {
	hashes := map[string]string{
		"admissionInventoryDigest":             evidence.Digests.AdmissionInventory,
		"controllerWriteInventoryDigest":       evidence.Digests.ControllerWriteInventory,
		"admissionLiveInventoryDigest":         evidence.Digests.AdmissionLiveInventory,
		"clientGoModuleContentDigest":          evidence.Digests.ClientGoContent,
		"clientGoWriteSurfaceDigest":           evidence.Digests.ClientGoWriteSurface,
		"controllerRuntimeModuleContentDigest": evidence.Digests.ControllerRuntimeContent,
		"apiServerModuleContentDigest":         evidence.Digests.APIServerContent,
		"settleMeasurementOracleDigest":        evidence.Digests.SettleMeasurementOracle,
	}
	for name, value := range hashes {
		if !validSHA256Hex(value) {
			return fmt.Errorf("%s is malformed", name)
		}
	}
	return nil
}

func validateTrialScalarShapes(record TrialRecord) error {
	if record.KillIntent < 0 || record.Reap < 0 || record.NoiseWrites < 0 || record.Persist.PartialTailBytes < 0 {
		return fmt.Errorf("trial %s has a negative count or nanosecond field", record.TrialID)
	}
	if record.Health.Before.RestartCount < 0 || record.Health.After.RestartCount < 0 {
		return fmt.Errorf("trial %s restart count is negative", record.TrialID)
	}
	for name, value := range map[string]time.Time{"killIntentWallUTC": record.KillIntentWall, "reapWallUTC": record.ReapWall} {
		if value.IsZero() {
			return fmt.Errorf("trial %s %s is zero", record.TrialID, name)
		}
		if _, offset := value.Zone(); offset != 0 {
			return fmt.Errorf("trial %s %s is not UTC", record.TrialID, name)
		}
	}
	expires, err := time.Parse(time.RFC3339, record.TokenExpires)
	if err != nil {
		return fmt.Errorf("trial %s tokenExpiresAt: %w", record.TrialID, err)
	}
	if _, offset := expires.Zone(); offset != 0 {
		return fmt.Errorf("trial %s tokenExpiresAt is not UTC", record.TrialID)
	}
	if !validSHA256Hex(record.TokenSHA256) || !validSHA256Hex(record.Persist.SHA256) || !validSHA256Hex(record.AdmissionLiveDigest) {
		return fmt.Errorf("trial %s has a malformed SHA-256 field", record.TrialID)
	}
	if record.ProbeExit == "" {
		return fmt.Errorf("trial %s probeExitStatus is empty", record.TrialID)
	}
	return nil
}

func parseAuditObservations(data []byte, trialID string) ([]Observation, error) {
	lines, err := strictJSONLines("audit-first-seen.jsonl", data)
	if err != nil {
		return nil, err
	}
	out := []Observation{}
	for index, line := range lines {
		var wire struct {
			FirstSeen int64           `json:"firstSeenMonoNanos"`
			Event     json.RawMessage `json:"event"`
		}
		if err := DecodeStrictJSON(line, &wire); err != nil {
			return nil, fmt.Errorf("audit record %d: %w", index+1, err)
		}
		if wire.FirstSeen <= 0 {
			return nil, fmt.Errorf("audit record %d has nonpositive firstSeenMonoNanos", index+1)
		}
		events, err := auditcompare.DecodeEvents(bytes.NewReader(append(bytes.Clone(wire.Event), '\n')))
		if err != nil {
			return nil, fmt.Errorf("audit record %d event: %w", index+1, err)
		}
		if len(events) != 1 {
			return nil, fmt.Errorf("audit record %d has %d events", index+1, len(events))
		}
		if events[0].UserAgent == UserAgentPrefix+trialID {
			out = append(out, Observation{FirstSeen: wire.FirstSeen, Event: events[0]})
		}
	}
	return out, nil
}

func objectMember(object map[string]any, path ...string) (any, bool) {
	current := object
	for index, key := range path {
		value, ok := current[key]
		if !ok {
			return nil, false
		}
		if index == len(path)-1 {
			return value, true
		}
		next, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		current = next
	}
	return nil, false
}

func objectBool(object map[string]any, path ...string) (bool, bool) {
	value, ok := objectMember(object, path...)
	if !ok {
		return false, false
	}
	out, ok := value.(bool)
	return out, ok
}

func objectString(object map[string]any, path ...string) (string, bool) {
	value, ok := objectMember(object, path...)
	if !ok {
		return "", false
	}
	out, ok := value.(string)
	return out, ok
}

func objectInteger(object map[string]any, path ...string) (int64, bool) {
	value, ok := objectMember(object, path...)
	if !ok {
		return 0, false
	}
	switch number := value.(type) {
	case json.Number:
		out, err := strconv.ParseInt(number.String(), 10, 64)
		return out, err == nil
	case int64:
		return number, true
	case float64:
		out := int64(number)
		return out, float64(out) == number
	default:
		return 0, false
	}
}

func permissionKey(permission Permission) string {
	return strings.Join([]string{permission.Verb, permission.Group, permission.Resource, permission.Subresource, permission.Namespace, permission.ResourceName}, "\x00")
}

// validateAuthorizationRecords recomputes the preflight coverage and clean-allow outcomes; defects invalidate the trial.
func validateAuthorizationRecords(data []byte, plan Plan) []string {
	lines, err := strictJSONLines("authorization-preflight.jsonl", data)
	if err != nil {
		return []string{err.Error()}
	}
	expected := map[string]bool{}
	for _, permission := range SSARPermissions(plan) {
		expected[permissionKey(permission)] = true
	}
	seen := map[string]bool{}
	invalid := []string{}
	for index, line := range lines {
		object, err := strictJSONObject(fmt.Sprintf("authorization record %d", index+1), line)
		if err != nil {
			return []string{err.Error()}
		}
		apiVersion, _ := objectString(object, "apiVersion")
		kind, _ := objectString(object, "kind")
		if apiVersion != "authorization.k8s.io/v1" || kind != "SelfSubjectAccessReview" {
			invalid = append(invalid, fmt.Sprintf("authorization record %d identity", index+1))
		}
		allowed, allowedOK := objectBool(object, "status", "allowed")
		denied, _ := objectBool(object, "status", "denied")
		evaluation, _ := objectString(object, "status", "evaluationError")
		if !allowedOK || !allowed || denied || evaluation != "" {
			invalid = append(invalid, fmt.Sprintf("authorization record %d is not cleanly allowed", index+1))
		}
		attributes := Permission{}
		attributes.Verb, _ = objectString(object, "spec", "resourceAttributes", "verb")
		attributes.Group, _ = objectString(object, "spec", "resourceAttributes", "group")
		attributes.Resource, _ = objectString(object, "spec", "resourceAttributes", "resource")
		attributes.Subresource, _ = objectString(object, "spec", "resourceAttributes", "subresource")
		attributes.Namespace, _ = objectString(object, "spec", "resourceAttributes", "namespace")
		attributes.ResourceName, _ = objectString(object, "spec", "resourceAttributes", "name")
		if attributes.Verb == "" || attributes.Resource == "" {
			invalid = append(invalid, fmt.Sprintf("authorization record %d has no resource attributes", index+1))
			continue
		}
		key := permissionKey(attributes)
		if seen[key] {
			invalid = append(invalid, fmt.Sprintf("authorization record %d duplicates a permission", index+1))
		}
		seen[key] = true
	}
	unexpected, missing := []string{}, []string{}
	for key := range seen {
		if !expected[key] {
			unexpected = append(unexpected, key)
		}
	}
	for key := range expected {
		if !seen[key] {
			missing = append(missing, key)
		}
	}
	slices.Sort(unexpected)
	slices.Sort(missing)
	for range unexpected {
		invalid = append(invalid, "authorization preflight has an unexpected permission")
	}
	for range missing {
		invalid = append(invalid, "authorization preflight misses a required permission")
	}
	return invalid
}

func validateFixtureDigests(data []byte) error {
	object, err := strictJSONObject("fixture-digests.json", data)
	if err != nil {
		return err
	}
	expected := map[string]bool{}
	for _, spec := range setupFixtures {
		expected[spec.key] = true
		if spec.key != FixtureRunFinalizer {
			expected[spec.resource] = true
		}
	}
	if len(object) != len(expected) {
		return fmt.Errorf("fixture digest count = %d, want %d", len(object), len(expected))
	}
	for key, value := range object {
		if !expected[key] {
			return fmt.Errorf("unexpected fixture digest %q", key)
		}
		digest, ok := value.(string)
		if !ok || !validSHA256Hex(digest) {
			return fmt.Errorf("fixture digest %q is malformed", key)
		}
	}
	for key := range expected {
		if _, ok := object[key]; !ok {
			return fmt.Errorf("fixture digest %q is missing", key)
		}
	}
	return nil
}

func validateProbeConfig(data []byte, trialID, trialDir string, plan Plan) error {
	var config ProbeConfig
	if err := DecodeStrictJSON(data, &config); err != nil {
		return fmt.Errorf("decode probe-config.json: %w", err)
	}
	if config.Trial != trialID || config.RunUID == "" || config.Host == "" || len(config.CAData) == 0 {
		return fmt.Errorf("probe config identity is incomplete")
	}
	equal, err := CanonicalJSONEqual(config.Plan, plan)
	if err != nil {
		return err
	}
	if !equal {
		return fmt.Errorf("probe config plan differs from the regenerated plan")
	}
	names := map[string]string{
		"queriesPath": "queries.jsonl", "readyPath": "ready", "envPath": "child-env.json", "authorizationPath": "authorization-preflight.jsonl",
	}
	for field, want := range names {
		path := map[string]string{
			"queriesPath": config.QueriesPath, "readyPath": config.ReadyPath, "envPath": config.EnvPath, "authorizationPath": config.AuthzPath,
		}[field]
		if filepath.Base(path) != want {
			return fmt.Errorf("probe config %s does not name %s", field, want)
		}
	}
	cleanToken, cleanDir := filepath.Clean(config.TokenFile), filepath.Clean(trialDir)
	if filepath.Base(config.TokenFile) != trialID+".token" || strings.HasPrefix(cleanToken, cleanDir+string(filepath.Separator)) {
		return fmt.Errorf("probe config token file is invalid")
	}
	return nil
}

func readinessCompleted(plan Plan, journal Journal) bool {
	successes := map[string]int{}
	for _, op := range journal.Ops {
		if op.Result != nil && op.Result.OutcomeClass == "success" {
			successes[op.Start.WorkerID]++
		}
	}
	opened := map[string]bool{}
	for _, watch := range journal.Watches {
		if watch.Open != nil {
			opened[watch.Start.WorkerID] = true
		}
	}
	for _, worker := range plan.Workers {
		switch worker.Role {
		case RolePrimary, RoleRead:
			if successes[worker.ID] < readyAfter {
				return false
			}
		case RoleWatch:
			if !opened[worker.ID] {
				return false
			}
		}
	}
	return true
}

func validateAuditHealth(record TrialRecord, evidence Evidence) error {
	health := record.Health
	if !health.Healthy || len(health.Failures) != 0 {
		return fmt.Errorf("trial %s audit health is unhealthy", record.TrialID)
	}
	if health.Baseline.Errors != 0 || health.Final.Errors != health.Baseline.Errors {
		return fmt.Errorf("trial %s audit errors are not zero", record.TrialID)
	}
	if !health.Baseline.EventsFound || !health.Final.EventsFound || health.Final.Events <= health.Baseline.Events {
		return fmt.Errorf("trial %s audit event counters are invalid", record.TrialID)
	}
	if health.Before != health.After || health.Before != evidence.Reference {
		return fmt.Errorf("trial %s apiserver identity does not match the evidence reference", record.TrialID)
	}
	return nil
}

func validateOneTrial(evidenceRoot string, evidence Evidence, summary TrialRecord, inputs EvidenceValidationInputs) error {
	trialDir := filepath.Join(evidenceRoot, "trials", summary.TrialID)
	info, err := os.Lstat(trialDir)
	if err != nil {
		return fmt.Errorf("trial %s directory: %w", summary.TrialID, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("trial %s is not a directory", summary.TrialID)
	}
	trialRaw, err := readMandatoryFile(trialDir, "trial.json")
	if err != nil {
		return err
	}
	var record TrialRecord
	if err := DecodeStrictJSON(trialRaw, &record); err != nil {
		return fmt.Errorf("trial %s trial.json: %w", summary.TrialID, err)
	}
	equal, err := CanonicalJSONEqual(summary, record)
	if err != nil {
		return err
	}
	if !equal {
		return fmt.Errorf("trial %s summary differs from trial.json", summary.TrialID)
	}
	if err := validateTrialScalarShapes(record); err != nil {
		return err
	}
	for _, name := range []string{"audit-first-seen.jsonl", "queries.jsonl", "authorization-preflight.jsonl", "probe-config.json", "probe-stderr.log", "fixture-digests.json", "child-env.json"} {
		if _, err := readMandatoryFile(trialDir, name); err != nil {
			return err
		}
	}
	journalBytes, err := readMandatoryFile(trialDir, "operation-journal.jsonl")
	if err != nil {
		return err
	}
	if digestBytes(journalBytes) != record.Persist.SHA256 {
		return fmt.Errorf("trial %s journalFileSHA256 does not match operation-journal.jsonl", record.TrialID)
	}
	probeConfigRaw, err := readMandatoryFile(trialDir, "probe-config.json")
	if err != nil {
		return err
	}
	if err := validateProbeConfig(probeConfigRaw, record.TrialID, trialDir, inputs.Plan); err != nil {
		return err
	}
	fixtureRaw, err := readMandatoryFile(trialDir, "fixture-digests.json")
	if err != nil {
		return err
	}
	if err := validateFixtureDigests(fixtureRaw); err != nil {
		return err
	}
	auditRaw, err := readMandatoryFile(trialDir, "audit-first-seen.jsonl")
	if err != nil {
		return err
	}
	events, err := parseAuditObservations(auditRaw, record.TrialID)
	if err != nil {
		return err
	}
	readyBytes, readyErr := os.ReadFile(filepath.Join(trialDir, "ready"))
	readyPresent := readyErr == nil
	if readyPresent && !bytes.Equal(readyBytes, []byte("ready\n")) {
		return fmt.Errorf("trial %s ready bytes are malformed", record.TrialID)
	}
	if readyErr != nil && !os.IsNotExist(readyErr) {
		return fmt.Errorf("trial %s ready: %w", record.TrialID, readyErr)
	}

	journal, journalErr := ParseJournal(journalBytes, record.TrialID, inputs.Plan.Declarations())
	if journalErr == nil {
		if readyPresent != readinessCompleted(inputs.Plan, journal) {
			return fmt.Errorf("trial %s ready presence does not match recomputed readiness", record.TrialID)
		}
	}
	queriesRaw, err := readMandatoryFile(trialDir, "queries.jsonl")
	if err != nil {
		return err
	}
	envRaw, err := readMandatoryFile(trialDir, "child-env.json")
	if err != nil {
		return err
	}
	authzRaw, err := readMandatoryFile(trialDir, "authorization-preflight.jsonl")
	if err != nil {
		return err
	}
	if err := validateAuditHealth(record, evidence); err != nil {
		return err
	}
	verdict, censored, pinInput := ScanTrial(TrialScan{
		Plan: inputs.Plan, Minor: evidence.Minor, TrialID: record.TrialID, Assigned: record.Assigned,
		Noisy: record.Noisy, NoiseWrites: record.NoiseWrites, ProbeExit: record.ProbeExit,
		T0: record.KillIntent, Persist: record.Persist, ReadyPresent: readyPresent,
		JournalBytes: journalBytes, QueriesRaw: queriesRaw, EnvRaw: envRaw, AuthzRaw: authzRaw, Events: events,
	})
	judgementEqual, err := CanonicalJSONEqual(verdict, record.Judgement)
	if err != nil {
		return err
	}
	if !judgementEqual {
		return fmt.Errorf("trial %s recomputed judgment differs from the record", record.TrialID)
	}
	if censored != record.Censored || pinInput != record.PinInput {
		return fmt.Errorf("trial %s recomputed censoring or pin input differs", record.TrialID)
	}
	if record.Valid != (len(record.Judgement.Reasons) == 0) {
		return fmt.Errorf("trial %s protocolValid contradicts its invalidity reasons", record.TrialID)
	}
	return nil
}

func validateTrialDirectoryBijection(evidenceRoot string, evidence Evidence) error {
	trialsRoot := filepath.Join(evidenceRoot, "trials")
	info, err := os.Lstat(trialsRoot)
	if err != nil {
		return fmt.Errorf("trials directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("trials is not a directory")
	}
	entries, err := os.ReadDir(trialsRoot)
	if err != nil {
		return fmt.Errorf("read trials directory: %w", err)
	}
	if len(entries) != len(evidence.Trials) {
		return fmt.Errorf("trials directory count = %d, trial records = %d", len(entries), len(evidence.Trials))
	}
	names := map[string]bool{}
	for _, entry := range entries {
		if !entry.IsDir() {
			return fmt.Errorf("trials child %s is not a directory", entry.Name())
		}
		names[entry.Name()] = true
	}
	for _, trial := range evidence.Trials {
		if !names[trial.TrialID] {
			return fmt.Errorf("trial %s has no same-named directory", trial.TrialID)
		}
	}
	return nil
}

func validateActivationTime(object map[string]any, index int) error {
	timeText, ok := objectString(object, "time")
	if !ok {
		return fmt.Errorf("activation record %d has no time", index)
	}
	parsed, err := time.Parse(time.RFC3339Nano, timeText)
	if err != nil {
		return fmt.Errorf("activation record %d time: %w", index, err)
	}
	if _, offset := parsed.Zone(); offset != 0 {
		return fmt.Errorf("activation record %d time is not UTC", index)
	}
	return nil
}

// validateSARPreflight validates one run-deletion RBAC propagation record and reports a cleanly allowed final answer.
func validateSARPreflight(object map[string]any, index int) (bool, error) {
	for key := range object {
		if !slices.Contains([]string{"recordType", "spec", "status", "error", "time"}, key) {
			return false, fmt.Errorf("activation record %d sar-preflight has unknown key %s", index, key)
		}
	}
	if err := validateActivationTime(object, index); err != nil {
		return false, err
	}
	user, _ := objectString(object, "spec", "user")
	verb, _ := objectString(object, "spec", "resourceAttributes", "verb")
	group, _ := objectString(object, "spec", "resourceAttributes", "group")
	resource, _ := objectString(object, "spec", "resourceAttributes", "resource")
	namespace, _ := objectString(object, "spec", "resourceAttributes", "namespace")
	if user != "system:serviceaccount:kimera-system:kimera-controller" || verb != "delete" || group != "batch" || resource != "jobs" || namespace != ManagedNamespace {
		return false, fmt.Errorf("activation record %d sar-preflight spec mismatch", index)
	}
	allowed, ok := objectBool(object, "status", "allowed")
	if !ok {
		return false, fmt.Errorf("activation record %d sar-preflight allowed is missing", index)
	}
	denied, _ := objectBool(object, "status", "denied")
	evaluation, _ := objectString(object, "status", "evaluationError")
	if denied || evaluation != "" {
		return false, fmt.Errorf("activation record %d sar-preflight is denied or errored", index)
	}
	return allowed, nil
}

func validateCanaryRecord(object map[string]any, index int, inventory auditcompare.Inventory, trialIDs map[string]bool, proven, lastProven map[string]int) error {
	required := []string{"time", "trial", "pair", "dryRun", "proven", "result"}
	for _, key := range required {
		if _, ok := object[key]; !ok {
			return fmt.Errorf("activation record %d misses %s", index, key)
		}
	}
	for key := range object {
		if !slices.Contains(required, key) && key != "impersonateUser" && key != "impersonateGroups" {
			return fmt.Errorf("activation record %d has unknown key %s", index, key)
		}
	}
	if err := validateActivationTime(object, index); err != nil {
		return err
	}
	trial, _ := objectString(object, "trial")
	pair, _ := objectString(object, "pair")
	dryRun, dryOK := objectBool(object, "dryRun")
	isProven, provenOK := objectBool(object, "proven")
	if !dryOK || !dryRun || !provenOK {
		return fmt.Errorf("activation record %d dryRun or proven is malformed", index)
	}
	if trial != "initial" && !trialIDs[trial] {
		return fmt.Errorf("activation record %d uses unknown trial %q", index, trial)
	}
	entries := map[string]auditcompare.InventoryEntry{}
	for _, entry := range inventory.Entries {
		entries[strings.TrimSuffix(entry.PolicyName, ".validation.kimera.dev")] = entry
	}
	entry, ok := entries[pair]
	if !ok {
		return fmt.Errorf("activation record %d uses unknown pair %q", index, pair)
	}
	result, ok := object["result"].(map[string]any)
	if !ok {
		return fmt.Errorf("activation record %d result is not an object", index)
	}
	code, codeOK := objectInteger(result, "code")
	reason, _ := objectString(result, "reason")
	if codeOK && code == 403 {
		return fmt.Errorf("activation record %d is a construction-forbidden outcome", index)
	}
	key := trial + "\x00" + pair
	if isProven {
		if !codeOK || code != 422 || reason != "Invalid" {
			return fmt.Errorf("activation record %d proven outcome is not 422 Invalid", index)
		}
		causes, ok := result["causes"].([]any)
		if !ok || !slices.ContainsFunc(causes, func(value any) bool {
			text, ok := value.(string)
			return ok && strings.HasPrefix(text, entry.CausePrefix())
		}) {
			return fmt.Errorf("activation record %d lacks the pair-identifying cause", index)
		}
		proven[key]++
		lastProven[key] = 1
	} else {
		lastProven[key] = 0
	}
	_, hasUser := object["impersonateUser"]
	_, hasGroups := object["impersonateGroups"]
	if hasUser != hasGroups || (hasUser && pair != "kimera-run-deletion") {
		return fmt.Errorf("activation record %d impersonation metadata is malformed", index)
	}
	if hasUser {
		user, _ := objectString(object, "impersonateUser")
		groups, _ := object["impersonateGroups"].([]any)
		if user != "system:serviceaccount:kimera-system:kimera-controller" || len(groups) != 1 || groups[0] != "system:masters" {
			return fmt.Errorf("activation record %d impersonation dimensions mismatch", index)
		}
	}
	return nil
}

// validateExemptionRecord checks one exemption request against its plan row.
func validateExemptionRecord(object map[string]any, index int, inventory auditcompare.Inventory, trialIDs map[string]bool, proven, lastProven map[string]int) error {
	required := []string{"time", "trial", "exemption", "identity", "labels", "dryRun", "proven", "result"}
	for _, key := range required {
		if _, ok := object[key]; !ok {
			return fmt.Errorf("activation record %d misses %s", index, key)
		}
	}
	for key := range object {
		if !slices.Contains(required, key) {
			return fmt.Errorf("activation record %d has unknown key %s", index, key)
		}
	}
	if err := validateActivationTime(object, index); err != nil {
		return err
	}
	trial, _ := objectString(object, "trial")
	if trial != "initial" && !trialIDs[trial] {
		return fmt.Errorf("activation record %d uses unknown trial %q", index, trial)
	}
	name, _ := objectString(object, "exemption")
	var check *harnesskit.ExemptionCheck
	for _, candidate := range harnesskit.ExemptionChecks() {
		if candidate.Name == name {
			check = &candidate
		}
	}
	if check == nil {
		return fmt.Errorf("activation record %d uses unknown exemption %q", index, name)
	}
	if identity, _ := objectString(object, "identity"); identity != check.Identity {
		return fmt.Errorf("activation record %d identity does not match exemption %s", index, name)
	}
	labels, ok := object["labels"].(map[string]any)
	if !ok || len(labels) != len(check.Labels) {
		return fmt.Errorf("activation record %d labels do not match exemption %s", index, name)
	}
	for key, value := range check.Labels {
		if labels[key] != value {
			return fmt.Errorf("activation record %d labels do not match exemption %s", index, name)
		}
	}
	if dryRun, ok := objectBool(object, "dryRun"); !ok || dryRun != check.DryRun {
		return fmt.Errorf("activation record %d dryRun does not match exemption %s", index, name)
	}
	isProven, ok := objectBool(object, "proven")
	if !ok {
		return fmt.Errorf("activation record %d proven is malformed", index)
	}
	result, ok := object["result"].(map[string]any)
	if !ok {
		return fmt.Errorf("activation record %d result is not an object", index)
	}
	code, codeOK := objectInteger(result, "code")
	if codeOK && code == 403 {
		return fmt.Errorf("activation record %d is a construction-forbidden outcome", index)
	}
	matched := false
	switch check.Outcome {
	case harnesskit.ExemptionAllowed:
		matched = codeOK && code >= 200 && code <= 299
	case harnesskit.ExemptionDenied:
		var entry *auditcompare.InventoryEntry
		for i, candidate := range inventory.Entries {
			if strings.TrimSuffix(candidate.PolicyName, ".validation.kimera.dev") == check.Pair {
				entry = &inventory.Entries[i]
			}
		}
		if entry == nil {
			return fmt.Errorf("exemption %s pair %s is not inventoried", name, check.Pair)
		}
		reason, _ := objectString(result, "reason")
		causes, _ := result["causes"].([]any)
		matched = codeOK && code == 422 && reason == "Invalid" && slices.ContainsFunc(causes, func(value any) bool {
			text, ok := value.(string)
			return ok && strings.HasPrefix(text, entry.CausePrefix())
		})
	}
	if isProven != matched {
		return fmt.Errorf("activation record %d outcome does not match exemption %s", index, name)
	}
	key := trial + "\x00exemption/" + name
	if isProven {
		proven[key]++
		lastProven[key] = 1
	} else {
		lastProven[key] = 0
	}
	return nil
}

func validateActivationEvidence(evidenceRoot string, evidence Evidence, inventory auditcompare.Inventory) error {
	data, err := readMandatoryFile(evidenceRoot, "admission-activation.jsonl")
	if err != nil {
		return err
	}
	lines, err := strictJSONLines("admission-activation.jsonl", data)
	if err != nil {
		return err
	}
	trialIDs := map[string]bool{}
	for _, trial := range evidence.Trials {
		trialIDs[trial.TrialID] = true
	}
	proven, lastProven := map[string]int{}, map[string]int{}
	sarAllowed := 0
	for index, line := range lines {
		object, err := strictJSONObject(fmt.Sprintf("activation record %d", index+1), line)
		if err != nil {
			return err
		}
		if recordType, _ := objectString(object, "recordType"); recordType == "sar-preflight" {
			allowed, err := validateSARPreflight(object, index+1)
			if err != nil {
				return err
			}
			if allowed {
				sarAllowed++
			}
			continue
		}
		if _, exemption := object["exemption"]; exemption {
			if err := validateExemptionRecord(object, index+1, inventory, trialIDs, proven, lastProven); err != nil {
				return err
			}
			continue
		}
		if err := validateCanaryRecord(object, index+1, inventory, trialIDs, proven, lastProven); err != nil {
			return err
		}
	}
	// Coverage is at-least: a resumed measurement honestly repeats the initial gate.
	gates := 1 + 2*len(evidence.Trials)
	if sarAllowed < gates {
		return fmt.Errorf("run-deletion SAR gate count = %d, want at least %d", sarAllowed, gates)
	}
	subjects := []string{}
	for _, entry := range inventory.Entries {
		subjects = append(subjects, strings.TrimSuffix(entry.PolicyName, ".validation.kimera.dev"))
	}
	for _, check := range harnesskit.ExemptionChecks() {
		subjects = append(subjects, "exemption/"+check.Name)
	}
	for _, subject := range subjects {
		for _, trial := range append([]string{"initial"}, trialIDsSorted(evidence)...) {
			key := trial + "\x00" + subject
			want := 2
			if trial == "initial" {
				want = 1
			}
			if proven[key] < want {
				return fmt.Errorf("%s trial %s activation proof count = %d, want at least %d", subject, trial, proven[key], want)
			}
			if lastProven[key] != 1 {
				return fmt.Errorf("%s trial %s final activation record is not proven", subject, trial)
			}
		}
	}
	return nil
}

func trialIDsSorted(evidence Evidence) []string {
	ids := []string{}
	for _, trial := range evidence.Trials {
		ids = append(ids, trial.TrialID)
	}
	slices.Sort(ids)
	return ids
}

func decodeAdmissionSnapshot(data []byte) ([]unstructured.Unstructured, error) {
	model, err := parseStrictJSON(data)
	if err != nil {
		return nil, fmt.Errorf("decode admission-live-snapshot.json: %w", err)
	}
	array, ok := model.([]any)
	if !ok {
		return nil, fmt.Errorf("admission-live-snapshot.json is not an array")
	}
	objects := []unstructured.Unstructured{}
	for index, member := range array {
		object, ok := member.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("admission snapshot object %d is not an object", index+1)
		}
		objects = append(objects, unstructured.Unstructured{Object: object})
	}
	return objects, nil
}

func validatePolicyStatus(object unstructured.Unstructured) error {
	generation, ok := objectInteger(object.Object, "metadata", "generation")
	if !ok || generation < 1 {
		return fmt.Errorf("policy %s has no positive generation", object.GetName())
	}
	observed, ok := objectInteger(object.Object, "status", "observedGeneration")
	if !ok || observed < generation {
		return fmt.Errorf("policy %s status is not settled", object.GetName())
	}
	if _, ok := objectMember(object.Object, "status", "typeChecking"); !ok {
		return fmt.Errorf("policy %s has no typeChecking status", object.GetName())
	}
	return nil
}

func validateAdmissionBoundary(snapshot []unstructured.Unstructured, desired []*unstructured.Unstructured, inventory auditcompare.Inventory) error {
	type key struct{ kind, name string }
	desiredObjects := map[key]*unstructured.Unstructured{}
	for _, object := range desired {
		desiredObjects[key{object.GetKind(), object.GetName()}] = object
	}
	snapshotObjects := map[key]unstructured.Unstructured{}
	for _, object := range snapshot {
		id := key{object.GetKind(), object.GetName()}
		if snapshotObjects[id].Object != nil {
			return fmt.Errorf("duplicate live admission object %s/%s", id.kind, id.name)
		}
		snapshotObjects[id] = object
	}
	if len(snapshotObjects) != len(desiredObjects) {
		return fmt.Errorf("live admission object count = %d, desired %d", len(snapshotObjects), len(desiredObjects))
	}
	inventoryPairs := map[string]bool{}
	for _, entry := range inventory.Entries {
		inventoryPairs[entry.PolicyName] = true
	}
	for id, live := range snapshotObjects {
		want, ok := desiredObjects[id]
		if !ok {
			return fmt.Errorf("unexpected live admission object %s/%s", id.kind, id.name)
		}
		liveSpec, liveOK := live.Object["spec"].(map[string]any)
		wantSpec, wantOK := want.Object["spec"].(map[string]any)
		if !liveOK || !wantOK {
			return fmt.Errorf("admission object %s lacks a spec object", id.name)
		}
		equal, err := CanonicalJSONEqual(liveSpec, wantSpec)
		if err != nil {
			return err
		}
		if !equal {
			return fmt.Errorf("live admission object %s spec differs from desired", id.name)
		}
		if id.kind == "ValidatingAdmissionPolicy" {
			if !inventoryPairs[id.name] {
				return fmt.Errorf("live policy %s is outside the active pair inventory", id.name)
			}
			if err := validatePolicyStatus(live); err != nil {
				return err
			}
		}
	}
	for id := range desiredObjects {
		if _, ok := snapshotObjects[id]; !ok {
			return fmt.Errorf("desired admission object %s/%s is absent live", id.kind, id.name)
		}
	}
	return nil
}

func validateAdmissionSnapshot(evidenceRoot string, evidence Evidence, inputs EvidenceValidationInputs) error {
	data, err := readMandatoryFile(evidenceRoot, "admission-live-snapshot.json")
	if err != nil {
		return err
	}
	objects, err := decodeAdmissionSnapshot(data)
	if err != nil {
		return err
	}
	digest, err := LiveDigest(objects)
	if err != nil {
		return err
	}
	if digest != evidence.Digests.AdmissionLiveInventory {
		return fmt.Errorf("live snapshot digest %s, recorded %s", digest, evidence.Digests.AdmissionLiveInventory)
	}
	for _, trial := range evidence.Trials {
		if trial.AdmissionLiveDigest != digest {
			return fmt.Errorf("trial %s live digest differs from the snapshot", trial.TrialID)
		}
	}
	return validateAdmissionBoundary(objects, inputs.DesiredAdmission, inputs.AdmissionInventory)
}

// ValidateMinorEvidence performs byte, schema and semantic validation of one per-minor raw evidence root.
func ValidateMinorEvidence(repositoryRoot, minor string, inputs EvidenceValidationInputs) (ValidatedMinorEvidence, error) {
	root := filepath.Join(repositoryRoot, "tmp", "kind-harness-settle", minor)
	out := ValidatedMinorEvidence{RawEvidenceRoot: root}
	manifest, err := ValidateEvidenceManifest(root, minor)
	if err != nil {
		return out, err
	}
	for _, name := range []string{"evidence.json", "oracle-manifest.json", "admission-activation.jsonl", "admission-live-snapshot.json"} {
		if _, err := readMandatoryFile(root, name); err != nil {
			return out, err
		}
	}
	for _, entry := range manifest.Files {
		if strings.HasSuffix(entry.Path, ".token") {
			return out, fmt.Errorf("token file %s entered the evidence root", entry.Path)
		}
	}
	oraclePath := filepath.Join(root, OracleManifestName)
	if _, err := ValidateOracleManifest(repositoryRoot, oraclePath, inputs.Oracle); err != nil {
		return out, err
	}
	evidenceRaw, err := readMandatoryFile(root, "evidence.json")
	if err != nil {
		return out, err
	}
	var evidence Evidence
	if err := DecodeStrictJSON(evidenceRaw, &evidence); err != nil {
		return out, fmt.Errorf("decode evidence.json: %w", err)
	}
	if evidence.Minor != minor {
		return out, fmt.Errorf("evidence minor %q, want %q", evidence.Minor, minor)
	}
	if evidence.Smoke || evidence.Fatal != "" {
		return out, fmt.Errorf("evidence is smoke or measurement-fatal output")
	}
	if err := validateHashFields(evidence); err != nil {
		return out, err
	}
	if evidence.Digests.Tree() != inputs.Tree.Digests.Tree() {
		return out, fmt.Errorf("tree digests differ from the checkout")
	}
	modulesEqual, err := SameModuleResolutions(evidence.Modules, inputs.Tree.Modules)
	if err != nil {
		return out, err
	}
	if !modulesEqual {
		return out, fmt.Errorf("module resolutions differ from the checkout")
	}
	if !slices.Equal(evidence.Shapes, inputs.Plan.Shapes) || !slices.Equal(evidence.InactiveReads, inputs.Plan.InactiveReads) {
		return out, fmt.Errorf("shape or inactive-read projection differs from the checkout")
	}
	schedule, err := Schedule(evidence.Shapes)
	if err != nil {
		return out, err
	}
	scheduleEqual, err := CanonicalJSONEqual(evidence.Schedule, schedule)
	if err != nil {
		return out, err
	}
	workersEqual, err := CanonicalJSONEqual(evidence.Workers, inputs.Plan.Workers)
	if err != nil {
		return out, err
	}
	if !scheduleEqual || !workersEqual {
		return out, fmt.Errorf("coverage schedule or worker inventory differs from the regenerated plan")
	}
	if err := verifyPlatform(minor, reducePlatform(evidence.Platform)); err != nil {
		return out, err
	}
	if evidence.Reference.PodUID == "" || evidence.Reference.ContainerID == "" || evidence.Reference.RestartCount < 0 {
		return out, fmt.Errorf("apiserver reference is incomplete")
	}
	if err := validateTrialDirectoryBijection(root, evidence); err != nil {
		return out, err
	}
	for _, trial := range evidence.Trials {
		if err := validateOneTrial(root, evidence, trial, inputs); err != nil {
			return out, err
		}
	}
	if err := evidence.Complete(); err != nil {
		return out, err
	}
	if err := validateActivationEvidence(root, evidence, inputs.AdmissionInventory); err != nil {
		return out, err
	}
	if err := validateAdmissionSnapshot(root, evidence, inputs); err != nil {
		return out, err
	}
	manifestRaw, err := readMandatoryFile(root, EvidenceManifestName)
	if err != nil {
		return out, err
	}
	out.Evidence = evidence
	out.EvidenceSHA256 = digestBytes(evidenceRaw)
	out.ManifestSHA256 = digestBytes(manifestRaw)
	out.FileSetSHA256 = manifest.FileSetSHA256
	out.OracleSHA256 = inputs.Oracle.Digest
	return out, nil
}
