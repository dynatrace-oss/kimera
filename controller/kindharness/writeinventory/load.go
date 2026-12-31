package writeinventory

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	yamlv3 "go.yaml.in/yaml/v3"
	"sigs.k8s.io/yaml"
)

// yamlNodeError rejects aliases, merge keys, duplicate keys and non-string keys.
func yamlNodeError(node *yamlv3.Node, path string) error {
	if node.Kind == yamlv3.AliasNode {
		return fmt.Errorf("%s: YAML alias", path)
	}
	if node.Kind != yamlv3.MappingNode {
		for index, child := range node.Content {
			if err := yamlNodeError(child, fmt.Sprintf("%s/%d", path, index)); err != nil {
				return err
			}
		}
		return nil
	}
	if len(node.Content)%2 != 0 {
		return fmt.Errorf("%s: malformed mapping", path)
	}
	seen := map[string]bool{}
	for index := 0; index < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Value == "<<" || key.Tag == "tag:yaml.org,2002:merge" || key.Tag == "!!merge" {
			return fmt.Errorf("%s: YAML merge key", path)
		}
		if key.Kind != yamlv3.ScalarNode || key.Tag != "!!str" {
			return fmt.Errorf("%s: non-string mapping key %q", path, key.Value)
		}
		if seen[key.Value] {
			return fmt.Errorf("%s: duplicate key %q", path, key.Value)
		}
		seen[key.Value] = true
		if err := yamlNodeError(value, path+"/"+key.Value); err != nil {
			return err
		}
	}
	return nil
}

// canonicalYAML validates exactly one canonical YAML document and returns compact JSON.
func canonicalYAML(raw []byte) ([]byte, error) {
	decoder := yamlv3.NewDecoder(bytes.NewReader(raw))
	var document yamlv3.Node
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("decode YAML: %w", err)
	}
	if document.Kind != yamlv3.DocumentNode || len(document.Content) != 1 {
		return nil, errors.New("input is not one YAML document")
	}
	if err := yamlNodeError(document.Content[0], "$"); err != nil {
		return nil, err
	}
	var second yamlv3.Node
	if err := decoder.Decode(&second); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("input has more than one YAML document")
		}
		return nil, fmt.Errorf("decode YAML document boundary: %w", err)
	}
	encoded, err := yaml.YAMLToJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("convert YAML to JSON: %w", err)
	}
	jsonDecoder := json.NewDecoder(bytes.NewReader(encoded))
	jsonDecoder.UseNumber()
	var value any
	if err := jsonDecoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode canonical JSON: %w", err)
	}
	var extra any
	if err := jsonDecoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("canonical JSON has trailing data")
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode canonical JSON: %w", err)
	}
	return canonical, nil
}

func strictDecode(canonical []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("decode strict inventory: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("strict inventory has trailing data")
	}
	return nil
}

func objectList(value any) []map[string]any {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		object, ok := item.(map[string]any)
		if !ok {
			return nil
		}
		out = append(out, object)
	}
	return out
}

func requireKeys(object map[string]any, required []string, optional []string, what string) error {
	allowed := map[string]bool{}
	for _, key := range append(slices.Clone(required), optional...) {
		allowed[key] = true
	}
	for _, key := range required {
		if _, ok := object[key]; !ok {
			return fmt.Errorf("%s must carry exactly the required schema keys; missing %s", what, key)
		}
	}
	for key := range object {
		if !allowed[key] {
			return fmt.Errorf("%s must carry exactly the schema keys; unexpected %s", what, key)
		}
	}
	return nil
}

func rejectEmptyOptionalStrings(object map[string]any, keys []string, what string) error {
	for _, key := range keys {
		value, present := object[key]
		if !present {
			continue
		}
		if text, ok := value.(string); ok && text == "" {
			return fmt.Errorf("%s optional key %s must be nonempty when present", what, key)
		}
	}
	return nil
}

// validateRawSchemaPresence checks key presence that typed decoding cannot distinguish from omission.
func validateRawSchemaPresence(canonical []byte) error {
	var root map[string]any
	if err := json.Unmarshal(canonical, &root); err != nil {
		return fmt.Errorf("decode raw schema model: %w", err)
	}
	entryKeys := []string{"class", "origin", "executionIdentity", "coverageClass", "coverageReason", "reachability", "persistenceFamily", "deletePreconditions", "propagationPolicy", "verb", "apiGroup", "resource", "subresource", "scope", "dryRun", "patchType", "fieldOwner", "activation", "instances", "sources"}
	for index, entry := range objectList(root["entries"]) {
		what := fmt.Sprintf("entry %d", index)
		if err := requireKeys(entry, entryKeys, []string{"shapeID", "force"}, what); err != nil {
			return err
		}
		if err := rejectEmptyOptionalStrings(entry, []string{"shapeID"}, what); err != nil {
			return err
		}
		if force, present := entry["force"]; present && force != true {
			return fmt.Errorf("%s force must be true when present", what)
		}
		for instanceIndex, instance := range objectList(entry["instances"]) {
			instanceWhat := fmt.Sprintf("%s instance %d", what, instanceIndex)
			if err := requireKeys(instance, []string{"namespace"}, []string{"name", "namePrefix"}, instanceWhat); err != nil {
				return err
			}
			if err := rejectEmptyOptionalStrings(instance, []string{"name", "namePrefix"}, instanceWhat); err != nil {
				return err
			}
		}
	}
	readKeys := []string{"label", "verb", "activation", "inactiveReason", "executionIdentity", "targets"}
	for index, read := range objectList(root["supplementalReads"]) {
		label, _ := read["label"].(string)
		what := fmt.Sprintf("supplemental read %d %s", index, label)
		if err := requireKeys(read, readKeys, nil, what); err != nil {
			return err
		}
		for targetIndex, target := range objectList(read["targets"]) {
			targetWhat := fmt.Sprintf("%s target %d", what, targetIndex)
			if err := requireKeys(target, []string{"apiGroup", "resource"}, []string{"namespace", "objectName", "fixtureKey", "labelSelector"}, targetWhat); err != nil {
				return err
			}
			if err := rejectEmptyOptionalStrings(target, []string{"namespace", "objectName", "fixtureKey", "labelSelector"}, targetWhat); err != nil {
				return err
			}
		}
	}
	return nil
}

// canonicalValue converts a typed object into the map-based canonical JSON model.
func canonicalValue(value any) (any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode typed canonical value: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var out any
	if err := decoder.Decode(&out); err != nil {
		return nil, fmt.Errorf("decode typed canonical value: %w", err)
	}
	return out, nil
}

func sortedCanonicalArray(values []any) ([]any, error) {
	type encodedValue struct {
		value   any
		encoded string
	}
	encoded := make([]encodedValue, 0, len(values))
	for _, value := range values {
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("encode canonical array entry: %w", err)
		}
		encoded = append(encoded, encodedValue{value: value, encoded: string(raw)})
	}
	slices.SortFunc(encoded, func(a, b encodedValue) int { return strings.Compare(a.encoded, b.encoded) })
	out := make([]any, 0, len(encoded))
	for _, value := range encoded {
		out = append(out, value.value)
	}
	return out, nil
}

// canonicalManifest is the sorted semantic-entry and closure-record array used as digest input.
func canonicalManifest(manifest Manifest) ([]byte, error) {
	records := []any{}
	appendRecord := func(value any) error {
		canonical, err := canonicalValue(value)
		if err != nil {
			return err
		}
		records = append(records, canonical)
		return nil
	}
	for _, entry := range manifest.Entries {
		entry.Sources = nil
		value, err := canonicalValue(entry)
		if err != nil {
			return nil, err
		}
		object, ok := value.(map[string]any)
		if !ok {
			return nil, errors.New("inventory entry is not a JSON object")
		}
		if instances, ok := object["instances"].([]any); ok {
			if object["instances"], err = sortedCanonicalArray(instances); err != nil {
				return nil, err
			}
		}
		records = append(records, object)
	}
	for _, entry := range manifest.FrameworkEntries {
		if err := appendRecord(entry); err != nil {
			return nil, err
		}
	}
	domainRecords := map[string]any{
		"schemaVersion":                          manifest.SchemaVersion,
		"supplementalReads":                      manifest.SupplementalReads,
		"externalImportClosure":                  manifest.ExternalImportClosure,
		"restConfigInputProjection":              manifest.RestConfigInputProjection,
		"operatorDeploymentCredentialProjection": manifest.OperatorDeploymentCredentialProjection,
		"frameworkConfigurationProjection":       manifest.FrameworkConfigurationProjection,
		"censusFileSet":                          manifest.CensusFileSet,
		"clientGoModuleResolution":               manifest.ClientGoModuleResolution,
		"clientGoModuleContentDigest":            manifest.ClientGoModuleContentDigest,
		"clientGoWriteSurfaceDigest":             manifest.ClientGoWriteSurfaceDigest,
		"controllerRuntimeModuleResolution":      manifest.ControllerRuntimeModuleResolution,
		"controllerRuntimeModuleContentDigest":   manifest.ControllerRuntimeModuleContentDigest,
		"apiServerModuleResolution":              manifest.APIServerModuleResolution,
		"apiServerModuleContentDigest":           manifest.APIServerModuleContentDigest,
	}
	for _, domain := range slices.Sorted(maps.Keys(domainRecords)) {
		if err := appendRecord(map[string]any{"domain": domain, "value": domainRecords[domain]}); err != nil {
			return nil, err
		}
	}
	sorted, err := sortedCanonicalArray(records)
	if err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(sorted)
	if err != nil {
		return nil, fmt.Errorf("encode canonical write inventory: %w", err)
	}
	return canonical, nil
}

func validHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func validateCensusFileSet(fileSet CensusFileSet) error {
	if fileSet.SchemaVersion != "kimera-kindharness/census-file-set/v1" {
		return fmt.Errorf("census file set schema %q", fileSet.SchemaVersion)
	}
	if fileSet.PathCount != len(fileSet.Files) || fileSet.PathCount < 0 {
		return fmt.Errorf("census file set path count %d for %d files", fileSet.PathCount, len(fileSet.Files))
	}
	for index, file := range fileSet.Files {
		if file.Path == "" || file.Size < 0 || !validHexDigest(file.SHA256) {
			return fmt.Errorf("census file entry %d invalid", index)
		}
		if index > 0 && fileSet.Files[index-1].Path >= file.Path {
			return fmt.Errorf("census file set is not path sorted at %s", file.Path)
		}
	}
	digest, err := digestCensusFiles(fileSet.Files)
	if err != nil {
		return err
	}
	if digest != fileSet.SHA256 {
		return fmt.Errorf("census file set digest mismatch")
	}
	return nil
}

func validateZeroProof(proof *ZeroCandidateProof, fileSet CensusFileSet, class string) error {
	if proof == nil {
		return nil
	}
	if proof.ProofState != "zero-candidates" {
		return fmt.Errorf("%s zero proof state %q", class, proof.ProofState)
	}
	for name, count := range map[string]int{"importCount": proof.ImportCount, "constructorCount": proof.ConstructorCount, "useCount": proof.UseCount, "candidateCount": proof.CandidateCount} {
		if count != 0 {
			return fmt.Errorf("%s zero proof %s = %d", class, name, count)
		}
	}
	if proof.ScannedFileCount != fileSet.PathCount {
		return fmt.Errorf("%s zero proof scanned file count mismatch", class)
	}
	if proof.CensusFileSetDigest != fileSet.SHA256 {
		return fmt.Errorf("%s zero proof census digest mismatch", class)
	}
	return nil
}

func exactKeys(object map[string]any, want ...string) bool {
	if len(object) != len(want) {
		return false
	}
	for _, key := range want {
		if _, ok := object[key]; !ok {
			return false
		}
	}
	return true
}

func validateCredentialProjection(value any) error {
	object, ok := value.(map[string]any)
	if !ok || !exactKeys(object, "container", "environment", "imageBuildClosure", "pod", "schemaVersion", "serviceAccount", "systemEnvironmentKeys", "volumeMounts", "volumes") {
		return fmt.Errorf("operator credential projection keys invalid")
	}
	if object["schemaVersion"] != "kimera-kindharness/operator-deployment-credential/v1" {
		return fmt.Errorf("operator credential projection schema %v", object["schemaVersion"])
	}
	environment, ok := object["environment"].(map[string]any)
	if !ok || !exactKeys(environment, "allowlist", "entries") {
		return fmt.Errorf("operator credential environment keys invalid")
	}
	allowlist, ok := environment["allowlist"].([]any)
	if !ok || len(allowlist) != 20 {
		return fmt.Errorf("operator credential environment allowlist invalid")
	}
	entries, ok := environment["entries"].([]any)
	if !ok || len(entries) != len(allowlist) {
		return fmt.Errorf("operator credential environment entries invalid")
	}
	for index, item := range entries {
		entry, ok := item.(map[string]any)
		if !ok || !exactKeys(entry, "name", "value") || entry["name"] != allowlist[index] {
			return fmt.Errorf("operator credential environment entry %d invalid", index)
		}
	}
	image, ok := object["imageBuildClosure"].(map[string]any)
	if !ok || !exactKeys(image, "additionalInstructions", "base", "copiedEntries", "dockerfilePath", "dockerfileSHA256", "entrypoint", "imageEnvironmentKeys", "mode", "numericUser") {
		return fmt.Errorf("operator credential image closure keys invalid")
	}
	if image["mode"] != "harness-build" || image["base"] != "scratch" || image["dockerfilePath"] != "controller/kindharness/image/Dockerfile.operator" {
		return fmt.Errorf("operator credential image closure invalid")
	}
	if digest, _ := image["dockerfileSHA256"].(string); !validHexDigest(digest) {
		return fmt.Errorf("operator credential image digest invalid")
	}
	account, ok := object["serviceAccount"].(map[string]any)
	if !ok || !exactKeys(account, "name", "namespace", "objectAutomountKey", "objectImagePullSecretEntries", "objectSecretReferences", "podAutomountToken", "podServiceAccountName") {
		return fmt.Errorf("operator credential service account keys invalid")
	}
	if account["name"] != "kimera-controller" || account["namespace"] != "kimera-system" || account["podServiceAccountName"] != "kimera-controller" {
		return fmt.Errorf("operator credential service account invalid")
	}
	keys, ok := object["systemEnvironmentKeys"].([]any)
	if !ok || len(keys) != 8 {
		return fmt.Errorf("operator credential system environment keys invalid")
	}
	return nil
}

func validateRestConfigProjection(rest RestConfigProjection) error {
	if rest.SchemaVersion != "kimera-kindharness/rest-config-input/v2" {
		return fmt.Errorf("rest.Config projection schema %q", rest.SchemaVersion)
	}
	if rest.FieldCount != 38 {
		return fmt.Errorf("rest.Config projection field count %d", rest.FieldCount)
	}
	seam := rest.ConfigSeam
	if seam.Constructor == "" || seam.StaticOccurrences < 1 || seam.ProcessOccurrences < 1 || seam.ProcessOccurrences > seam.StaticOccurrences || seam.ExecutionMutex == "" {
		return fmt.Errorf("rest.Config seam invalid")
	}
	if seam.CopySeams == nil || seam.MutationSeams == nil {
		return fmt.Errorf("rest.Config seam copySeams or mutationSeams invalid")
	}
	if len(rest.Configs) == 0 {
		return fmt.Errorf("rest.Config projection has no configs")
	}
	identities := map[string]bool{}
	for index, config := range rest.Configs {
		switch config.Identity {
		case "manager-shared", "leader-election", "leader-lock", "hook-tooling", "lock-policy-server-probe":
		default:
			return fmt.Errorf("rest.Config identity %q", config.Identity)
		}
		if identities[config.Identity] {
			return fmt.Errorf("rest.Config identity %s duplicate", config.Identity)
		}
		identities[config.Identity] = true
		if index > 0 && rest.Configs[index-1].Identity >= config.Identity {
			return fmt.Errorf("rest.Config identities are not sorted at %s", config.Identity)
		}
		if config.Construction == "" || len(config.Consumers) == 0 {
			return fmt.Errorf("rest.Config identity %s incomplete", config.Identity)
		}
		for _, consumer := range config.Consumers {
			if consumer == "" {
				return fmt.Errorf("rest.Config identity %s has an empty consumer", config.Identity)
			}
		}
		if len(config.Fields) != rest.FieldCount {
			return fmt.Errorf("rest.Config projection identity %s field count %d", config.Identity, len(config.Fields))
		}
		for fieldIndex, field := range config.Fields {
			if field.Path == "" || field.Class == "" || field.Disposition == "" || field.Effective == "" {
				return fmt.Errorf("rest.Config identity %s field %d incomplete", config.Identity, fieldIndex)
			}
			if fieldIndex > 0 && config.Fields[fieldIndex-1].Path >= field.Path {
				return fmt.Errorf("rest.Config identity %s fields are not path sorted at %s", config.Identity, field.Path)
			}
		}
	}
	return nil
}

func validateEntryClassification(entry Entry) error {
	origin := map[string]string{
		"direct.operator": "direct-operator", "framework.controller-runtime": "framework-controller-runtime",
		"lifecycle.subcommand": "lifecycle-subcommand", "executor.production-registry": "direct-operator",
	}
	wantOrigin, ok := origin[entry.Class]
	if !ok || entry.Origin != wantOrigin {
		return fmt.Errorf("inventory entry %s class/origin %q/%q", entry.Resource, entry.Class, entry.Origin)
	}
	if !validExecutionIdentity(entry.ExecutionIdentity) {
		return fmt.Errorf("inventory entry %s executionIdentity %q", entry.Resource, entry.ExecutionIdentity)
	}
	if entry.Class == "lifecycle.subcommand" {
		if entry.ExecutionIdentity == "operator-manager" {
			return fmt.Errorf("inventory entry %s executionIdentity %q", entry.Resource, entry.ExecutionIdentity)
		}
		if entry.CoverageClass != "lifecycle-hook" {
			return fmt.Errorf("inventory entry %s lifecycle class coverage %q", entry.Resource, entry.CoverageClass)
		}
	} else if entry.ExecutionIdentity != "operator-manager" {
		return fmt.Errorf("inventory entry %s executionIdentity %q", entry.Resource, entry.ExecutionIdentity)
	}
	if entry.Class != "lifecycle.subcommand" && entry.CoverageClass == "lifecycle-hook" {
		return fmt.Errorf("inventory entry %s lifecycle coverage outside lifecycle class", entry.Resource)
	}
	switch entry.CoverageClass {
	case "continuous-runtime":
		if entry.CoverageReason != "" {
			return fmt.Errorf("inventory entry %s coverageReason %q", entry.Resource, entry.CoverageReason)
		}
	case "startup-transition":
		if entry.CoverageReason != "startup-or-leadership-transition-not-steady-state" {
			return fmt.Errorf("inventory entry %s coverageReason %q", entry.Resource, entry.CoverageReason)
		}
	case "lifecycle-hook":
		if entry.CoverageReason != "lifecycle-identity-outside-controller-serviceaccount" {
			return fmt.Errorf("inventory entry %s coverageReason %q", entry.Resource, entry.CoverageReason)
		}
		if entry.ExecutionIdentity == "operator-manager" {
			return fmt.Errorf("inventory entry %s lifecycle executionIdentity %q", entry.Resource, entry.ExecutionIdentity)
		}
	case "inactive":
		if entry.CoverageReason == "" || entry.CoverageReason != entry.Reachability {
			return fmt.Errorf("inventory entry %s coverageReason %q", entry.Resource, entry.CoverageReason)
		}
	default:
		return fmt.Errorf("inventory entry %s coverageClass %q", entry.Resource, entry.CoverageClass)
	}
	if entry.Activation == inactive && entry.CoverageClass != "inactive" || entry.Activation == active && entry.CoverageClass == "inactive" {
		return fmt.Errorf("inventory entry %s activation/coverage mismatch", entry.Resource)
	}
	if entry.Force != nil && !*entry.Force {
		return fmt.Errorf("inventory entry %s force false", entry.Resource)
	}
	return nil
}

func validateManifest(manifest Manifest) error {
	if manifest.SchemaVersion != schemaVersion {
		return fmt.Errorf("schemaVersion %q", manifest.SchemaVersion)
	}
	if err := validateCensusFileSet(manifest.CensusFileSet); err != nil {
		return err
	}
	if err := validateCredentialProjection(manifest.OperatorDeploymentCredentialProjection); err != nil {
		return err
	}
	if err := validateRestConfigProjection(manifest.RestConfigInputProjection); err != nil {
		return err
	}
	if err := validateSupplementalReads(manifest.SupplementalReads); err != nil {
		return err
	}
	if len(manifest.ClientGoWriteSurfaceDigest) != 64 || !validHexDigest(manifest.ClientGoWriteSurfaceDigest) {
		return fmt.Errorf("client-go write surface digest invalid")
	}
	if len(manifest.Entries) == 0 {
		return fmt.Errorf("inventory entries are empty")
	}
	continuous := 0
	for _, entry := range manifest.Entries {
		if entry.Verb == "" || entry.Resource == "" || entry.Scope == "" || entry.PersistenceFamily == "" || entry.Class == "" || entry.Reachability == "" ||
			entry.Origin == "" || entry.ExecutionIdentity == "" || entry.CoverageClass == "" {
			return fmt.Errorf("inventory entry %s/%s incomplete", entry.APIGroup, entry.Resource)
		}
		if err := validateEntryClassification(entry); err != nil {
			return err
		}
		if entry.Scope != scopeCluster && entry.Scope != scopeNamespaced {
			return fmt.Errorf("inventory entry %s scope %q", entry.Resource, entry.Scope)
		}
		if entry.Activation != active && entry.Activation != inactive {
			return fmt.Errorf("inventory entry %s activation %q", entry.Resource, entry.Activation)
		}
		if entry.Activation == active && entry.Reachability != "active-production" {
			return fmt.Errorf("inventory entry %s reachability %q", entry.Resource, entry.Reachability)
		}
		if entry.CoverageClass != "continuous-runtime" && entry.ShapeID != "" {
			return fmt.Errorf("inventory entry %s carries shape ID %s outside continuous-runtime", entry.Resource, entry.ShapeID)
		}
		for _, instance := range entry.Instances {
			if instance.Name != "" && instance.NamePrefix != "" {
				return fmt.Errorf("inventory entry %s instance has at most one of name and namePrefix required", entry.Resource)
			}
			if entry.Scope == scopeNamespaced && instance.Namespace == "" || entry.Scope == scopeCluster && instance.Namespace != "" {
				return fmt.Errorf("inventory entry %s instance scope mismatch", entry.Resource)
			}
		}
		if entry.DryRun != "absent" && entry.DryRun != "All" {
			return fmt.Errorf("inventory entry %s dry-run %q", entry.Resource, entry.DryRun)
		}
		if entry.PatchType == "" || entry.FieldOwner == "" || entry.DeletePreconditions == "" || entry.PropagationPolicy == "" {
			return fmt.Errorf("inventory entry %s wire metadata incomplete", entry.Resource)
		}
		if entry.Verb == "delete" {
			if entry.PropagationPolicy == "not-applicable" {
				return fmt.Errorf("inventory entry %s delete propagation invalid", entry.Resource)
			}
		} else if entry.DeletePreconditions != "not-applicable" || entry.PropagationPolicy != "not-applicable" {
			return fmt.Errorf("inventory entry %s non-delete preconditions invalid", entry.Resource)
		}
		if len(entry.Sources) == 0 {
			return fmt.Errorf("inventory entry %s lacks source evidence", entry.Resource)
		}
		if entry.Activation == active && len(entry.Instances) == 0 {
			return fmt.Errorf("active inventory entry %s lacks measurement instances", entry.Resource)
		}
	}
	for index := 1; index < len(manifest.Entries); index++ {
		comparison := compareEntriesCanonical(manifest.Entries[index-1], manifest.Entries[index])
		if comparison == 0 {
			return fmt.Errorf("duplicate semantic inventory entry %s/%s", manifest.Entries[index].APIGroup, manifest.Entries[index].Resource)
		}
		if comparison > 0 {
			return fmt.Errorf("inventory entries are not in canonical semantic order at %s/%s", manifest.Entries[index].APIGroup, manifest.Entries[index].Resource)
		}
	}
	for _, entry := range manifest.Entries {
		if entry.CoverageClass != "continuous-runtime" {
			continue
		}
		continuous++
		if want := fmt.Sprintf("W%02d", continuous); entry.ShapeID != want {
			return fmt.Errorf("continuous inventory entry %s shape ID %q, want %s", entry.Resource, entry.ShapeID, want)
		}
	}
	for _, entry := range manifest.FrameworkEntries {
		switch entry.State {
		case active, inactive:
		default:
			return fmt.Errorf("framework entry %s state %q", entry.Class, entry.State)
		}
		if entry.FrameworkModule == "" || entry.FrameworkVersion == "" || entry.ActivationCondition == "" || entry.MeasurementActivationRule == "" || len(entry.SourceEvidence) == 0 {
			return fmt.Errorf("framework entry %s incomplete", entry.Class)
		}
		for _, key := range []string{"dryRun", "fieldOwner", "fieldValidation"} {
			if entry.WireOptions[key] == "" {
				return fmt.Errorf("framework entry %s lacks wire option %s", entry.Class, key)
			}
		}
		for _, write := range entry.Writes {
			if write.Verb == "" || write.Resource == "" || write.Scope == "" || write.PersistenceFamily == "" || write.DeletePreconditions == "" || write.PropagationPolicy == "" {
				return fmt.Errorf("framework entry %s conditional write incomplete", entry.Class)
			}
		}
		if err := validateZeroProof(entry.ZeroCandidateProof, manifest.CensusFileSet, entry.Class); err != nil {
			return err
		}
	}
	return nil
}

// Load reads a checked-in manifest and returns it with its canonical SHA-256.
func Load(path string) (Manifest, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, "", fmt.Errorf("read write inventory: %w", err)
	}
	canonical, err := canonicalYAML(raw)
	if err != nil {
		return Manifest{}, "", fmt.Errorf("decode write inventory: %w", err)
	}
	var manifest Manifest
	if err := strictDecode(canonical, &manifest); err != nil {
		return Manifest{}, "", fmt.Errorf("decode write inventory: %w", err)
	}
	if err := validateRawSchemaPresence(canonical); err != nil {
		return Manifest{}, "", fmt.Errorf("validate write inventory key presence: %w", err)
	}
	if err := validateManifest(manifest); err != nil {
		return Manifest{}, "", fmt.Errorf("validate write inventory: %w", err)
	}
	digest, err := Digest(manifest)
	return manifest, digest, err
}

// Digest is the canonical SHA-256 of a manifest without its source evidence.
func Digest(manifest Manifest) (string, error) {
	canonical, err := canonicalManifest(manifest)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
