package writeinventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/dynatrace-oss/kimera/controller/kindharness/credclosure"
)

const (
	schemaVersion     = "kimera-kindharness/controller-write-inventory/v3"
	operatorNamespace = "kimera-system"
	managedNamespace  = "unguard"
)

var leaseInstances = []Instance{{Namespace: operatorNamespace, NamePrefix: "kimera-ms-"}, {Namespace: managedNamespace, NamePrefix: "kimera-tl-w-"}}

// instances lists the measurement instances of each namespaced resource.
var instances = map[string][]Instance{
	"validationruns":      {{Namespace: operatorNamespace}},
	"validationapprovals": {{Namespace: operatorNamespace}},
	"operationoutputs":    {{Namespace: operatorNamespace}},
	"leases":              leaseInstances,
	"events":              {{Namespace: operatorNamespace}, {Namespace: managedNamespace}},
	"pods":                {{Namespace: managedNamespace}},
}

// dispositions lists every census hit that is not an API write.
var dispositions = []disposition{
	{"api/remediation/v1alpha1/zz_generated.deepcopy.go", "Rollback", 2, "deepcopy of the Rollback field"},
	{"cmd/operator/main.go", "Eventf", 2, "recorder emission through the reviewed explicit event sink"},
	{"internal/nonceretention/reconciler.go", "Eventf", 1, "recorder emission through the reviewed explicit event sink"},
	{"internal/kubeerr/kubeerr.go", "Verb", 2, "permission operation field"},
	{"internal/recoveryreconcile/reconciler.go", "Bind", 1, "runplan.Bind plan binding"},
	{"internal/recoveryreconcile/reconciler.go", "Delete", 1, "slices.Delete on finalizers"},
	{"internal/runexec/errors.go", "Verb", 1, "permission operation field"},
	{"internal/runexec/operation_adapter.go", "Verb", 1, "permission operation field"},
	{"internal/runplan/binding.go", "Verb", 2, "access requirement field"},
	{"internal/runreconcile/guard.go", "Eventf", 2, "recorder emission through the reviewed explicit event sink"},
	{"internal/runreconcile/operations.go", "Bind", 1, "runplan.Bind plan binding"},
	{"internal/runreconcile/preflight.go", "Verb", 3, "access requirement field"},
	{"internal/runreconcile/preparing_phases.go", "Eventf", 1, "recorder emission through the reviewed explicit event sink"},
	{"internal/runreconcile/preparing_phases.go", "Verb", 1, "access requirement field"},
	{"internal/runreconcile/reconciler.go", "Eventf", 2, "recorder emission through the reviewed explicit event sink"},
	{"internal/runreconcile/suspend.go", "Eventf", 1, "recorder emission through the reviewed explicit event sink"},
	{"operations/errors.go", "Verb", 1, "permission operation field"},
	{"permdeny/classify.go", "Verb", 3, "permission operation field"},
}

// Projection carries the surface and module digests bound into the inventory.
type Projection struct {
	ClientGoModuleContentDigest          string
	ClientGoWriteSurfaceDigest           string
	ControllerRuntimeModuleContentDigest string
	APIServerModuleContentDigest         string
}

// Result is one generation: the manifest, its checked-in encoding and its digest.
type Result struct {
	Manifest      Manifest
	YAML          []byte
	Digest        string
	Surface       SurfaceManifest
	SurfaceYAML   []byte
	SurfaceDigest string
	Projection    Projection
}

type analysis struct {
	Entries                          []Entry
	FrameworkConfigurationProjection FrameworkConfigurationProjection
	FrameworkEntries                 []FrameworkEntry
	CensusFileSet                    CensusFileSet
}

// analyze keeps the fixture-facing entry-only API.
func analyze(t *tree, surface SurfaceManifest) ([]Entry, error) {
	modules, err := loadModules(context.Background(), t.dir)
	if err != nil {
		return nil, err
	}
	result, err := analyzeWithModules(t, surface, modules)
	if err != nil {
		return nil, err
	}
	return result.Entries, nil
}

// analyzeWithModules runs every closure check, the typed extraction, census comparison and framework audit.
func analyzeWithModules(t *tree, surface SurfaceManifest, modules ModuleSet) (analysis, error) {
	if _, err := checkClosure(t); err != nil {
		return analysis{}, err
	}
	packages, err := typeCheck(t)
	if err != nil {
		return analysis{}, err
	}
	if err := checkConfigFlow(packages); err != nil {
		return analysis{}, err
	}
	if err := checkActivation(packages); err != nil {
		return analysis{}, err
	}
	fileSet, err := censusFileSet(t)
	if err != nil {
		return analysis{}, err
	}
	frameworkProjection, frameworkEntries, err := analyzeFramework(t, packages, modules, fileSet)
	if err != nil {
		return analysis{}, err
	}
	crds, err := crdResources(t.dir)
	if err != nil {
		return analysis{}, err
	}
	writes, err := extractWrites(packages, crds)
	if err != nil {
		return analysis{}, err
	}
	jobs, err := jobsActive(t.dir)
	if err != nil {
		return analysis{}, err
	}
	directEntries, err := shapes(writes, jobs)
	if err != nil {
		return analysis{}, err
	}
	candidates, err := census(t, censusVocabulary(surface))
	if err != nil {
		return analysis{}, err
	}
	if err := compareCensus(candidates, directEntries, dispositions); err != nil {
		return analysis{}, err
	}
	frameworkWrites, err := materializeFrameworkWrites(frameworkEntries)
	if err != nil {
		return analysis{}, err
	}
	entries, err := canonicalizeEntries(append(directEntries, frameworkWrites...))
	if err != nil {
		return analysis{}, err
	}
	return analysis{Entries: entries, FrameworkConfigurationProjection: frameworkProjection, FrameworkEntries: frameworkEntries, CensusFileSet: fileSet}, nil
}

// shapes merges direct writes into semantic entries and assigns activation and instances.
func shapes(writes []write, jobs bool) ([]Entry, error) {
	merged := map[string]*Entry{}
	owners := map[string][]string{}
	for _, w := range writes {
		key := fmt.Sprintf("%s %s/%s/%s %s", w.verb, w.resource.group, w.resource.plural, w.subresource, w.dryRun)
		entry := merged[key]
		if entry == nil {
			entry = &Entry{Verb: w.verb, APIGroup: w.resource.group, Resource: w.resource.plural, Subresource: w.subresource,
				Scope: w.resource.scope, DryRun: w.dryRun, PatchType: w.patchType, DeletePreconditions: w.deletePreconditions,
				PropagationPolicy: w.propagationPolicy, Activation: active, Instances: []Instance{}, Class: "direct.operator",
				Origin: "direct-operator", ExecutionIdentity: "operator-manager", CoverageClass: "continuous-runtime",
				Reachability: "active-production", PersistenceFamily: "persistent", FieldOwner: defaultFieldOwner}
			merged[key] = entry
		}
		if entry.PatchType != w.patchType {
			return nil, fmt.Errorf("unresolved write: %s has two patch types", key)
		}
		if entry.DeletePreconditions != w.deletePreconditions {
			return nil, fmt.Errorf("unresolved write: %s has two delete precondition shapes", key)
		}
		if entry.PropagationPolicy != w.propagationPolicy {
			return nil, fmt.Errorf("unresolved write: %s has two propagation policies", key)
		}
		entry.Sources = append(entry.Sources, w.source)
		owner := w.owner
		if owner == "" {
			owner = defaultFieldOwner
		}
		owners[key] = append(owners[key], owner)
	}
	entries := make([]Entry, 0, len(merged))
	for key, entry := range merged {
		slices.Sort(entry.Sources)
		entry.Sources = slices.Compact(entry.Sources)
		slices.Sort(owners[key])
		if set := slices.Compact(owners[key]); !slices.Equal(set, []string{defaultFieldOwner}) {
			entry.FieldOwner = strings.Join(set, ",")
		}
		semanticDryRun := entry.DryRun
		if entry.DryRun == "" {
			entry.DryRun = "absent"
		}
		if entry.PatchType == "" {
			entry.PatchType = "not-applicable"
		}
		if entry.Resource == "jobs" && !jobs {
			entry.Activation = inactive
			entry.CoverageClass = "inactive"
			entry.Reachability = "inactive-production-registry-no-runner-job"
			entry.CoverageReason = entry.Reachability
		} else if entry.Scope == scopeCluster {
			entry.Instances = []Instance{{}}
		} else if entry.Instances = instances[entry.Resource]; entry.Instances == nil {
			return nil, fmt.Errorf("active write %q has no measurement instance", key)
		}
		if semanticDryRun != "" || entry.Resource == "selfsubjectaccessreviews" {
			entry.PersistenceFamily = "nonpersistent"
		}
		if entry.Verb != "delete" {
			entry.DeletePreconditions = "not-applicable"
			entry.PropagationPolicy = "not-applicable"
		} else {
			if entry.DeletePreconditions == "" {
				entry.DeletePreconditions = "none"
			}
			if entry.PropagationPolicy == "" {
				entry.PropagationPolicy = "absent"
			}
		}
		if entry.Resource == "jobs" {
			entry.Class = "executor.production-registry"
		}
		entries = append(entries, *entry)
	}
	return entries, nil
}

func conditionalInstance(write ConditionalWrite) (Instance, error) {
	if write.Instance == "cluster" {
		return Instance{}, nil
	}
	fields := strings.Fields(write.Instance)
	if len(fields) != 2 || !strings.HasPrefix(fields[0], "namespace=") {
		return Instance{}, fmt.Errorf("framework write %s/%s instance %q", write.APIGroup, write.Resource, write.Instance)
	}
	instance := Instance{Namespace: strings.TrimPrefix(fields[0], "namespace=")}
	switch {
	case strings.HasPrefix(fields[1], "name="):
		instance.Name = strings.TrimPrefix(fields[1], "name=")
	case fields[1] == "generated-name":
		involved := strings.Fields(write.InvolvedObject)
		for _, field := range involved {
			if strings.HasPrefix(field, "name=") {
				instance.NamePrefix = strings.TrimPrefix(field, "name=") + "."
			}
		}
		if instance.NamePrefix == "." {
			return Instance{}, fmt.Errorf("framework write %s/%s generated instance lacks involved object name", write.APIGroup, write.Resource)
		}
	default:
		return Instance{}, fmt.Errorf("framework write %s/%s instance %q", write.APIGroup, write.Resource, write.Instance)
	}
	return instance, nil
}

// materializeFrameworkWrites flattens active framework conditional writes into schema-v3 entries.
func materializeFrameworkWrites(frameworkEntries []FrameworkEntry) ([]Entry, error) {
	byIdentity := map[string]int{}
	out := []Entry{}
	for _, framework := range frameworkEntries {
		if framework.State != active {
			continue
		}
		for _, write := range framework.Writes {
			instance, err := conditionalInstance(write)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", framework.Class, err)
			}
			coverageClass, coverageReason := "continuous-runtime", ""
			if strings.HasPrefix(framework.Class, "cr.manager.leader-election.") && (write.Resource != "leases" || write.Verb != "update") {
				coverageClass, coverageReason = "startup-transition", "startup-or-leadership-transition-not-steady-state"
			}
			dryRun := write.DryRun
			if dryRun == "" {
				dryRun = "absent"
			}
			patchType := write.PatchType
			if patchType == "" {
				patchType = "not-applicable"
				if write.Verb == "patch" && write.Resource == "events" {
					patchType = "application/strategic-merge-patch+json"
				}
			}
			fieldOwner := write.FieldOwner
			if fieldOwner == "" || fieldOwner == "framework-default" {
				fieldOwner = defaultFieldOwner
			}
			entry := Entry{
				Class: "framework.controller-runtime", Origin: "framework-controller-runtime", ExecutionIdentity: "operator-manager",
				CoverageClass: coverageClass, CoverageReason: coverageReason, Reachability: "active-production",
				PersistenceFamily: write.PersistenceFamily, DeletePreconditions: write.DeletePreconditions, PropagationPolicy: write.PropagationPolicy,
				Verb: write.Verb, APIGroup: write.APIGroup, Resource: write.Resource, Subresource: write.Subresource, Scope: write.Scope,
				DryRun: dryRun, PatchType: patchType, FieldOwner: fieldOwner, Activation: active,
				Instances: []Instance{instance}, Sources: slices.Clone(framework.SourceEvidence),
			}
			identity := strings.Join(semanticEntryTuple(entry), "\x00")
			if index, ok := byIdentity[identity]; ok {
				existing := &out[index]
				if !slices.Contains(existing.Instances, instance) {
					existing.Instances = append(existing.Instances, instance)
				}
				for _, source := range entry.Sources {
					if !slices.Contains(existing.Sources, source) {
						existing.Sources = append(existing.Sources, source)
					}
				}
				slices.Sort(existing.Sources)
				continue
			}
			byIdentity[identity] = len(out)
			out = append(out, entry)
		}
	}
	return out, nil
}

func semanticEntryTuple(entry Entry) []string {
	force := ""
	if entry.Force != nil && *entry.Force {
		force = "true"
	}
	return []string{
		entry.Class, entry.Origin, entry.ExecutionIdentity, entry.CoverageClass, entry.Verb, entry.APIGroup, entry.Resource,
		entry.Subresource, entry.Scope, entry.DryRun, entry.PatchType, entry.FieldOwner, force, entry.DeletePreconditions, entry.PropagationPolicy,
	}
}

func compareEntriesCanonical(a, b Entry) int {
	left, right := semanticEntryTuple(a), semanticEntryTuple(b)
	for index := range left {
		if left[index] < right[index] {
			return -1
		}
		if left[index] > right[index] {
			return 1
		}
	}
	return 0
}

// canonicalizeEntries sorts semantic entries and assigns local W labels to continuous-runtime entries only.
func canonicalizeEntries(entries []Entry) ([]Entry, error) {
	out := slices.Clone(entries)
	slices.SortFunc(out, compareEntriesCanonical)
	continuous := 0
	for index := range out {
		if index > 0 && compareEntriesCanonical(out[index-1], out[index]) == 0 {
			return nil, fmt.Errorf("duplicate semantic write entry %s/%s %s", out[index].APIGroup, out[index].Resource, out[index].Verb)
		}
		out[index].ShapeID = ""
		if out[index].CoverageClass == "continuous-runtime" {
			continuous++
			out[index].ShapeID = fmt.Sprintf("W%02d", continuous)
		}
	}
	return out, nil
}

// censusFileSet records the exact production inputs scanned by negative proofs.
func censusFileSet(t *tree) (CensusFileSet, error) {
	files := []CensusFile{}
	for _, path := range t.names() {
		sum := sha256.Sum256(t.files[path])
		files = append(files, CensusFile{Path: path, SHA256: hex.EncodeToString(sum[:]), Size: len(t.files[path])})
	}
	digest, err := digestCensusFiles(files)
	if err != nil {
		return CensusFileSet{}, err
	}
	return CensusFileSet{SchemaVersion: "kimera-kindharness/census-file-set/v1", PathCount: len(files), Files: files, SHA256: digest}, nil
}

func digestCensusFiles(files []CensusFile) (string, error) {
	value, err := canonicalValue(files)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("encode census file set: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// operatorCredentialProjection is the cluster-independent deployment credential closure.
func operatorCredentialProjection(controllerDir string) (any, error) {
	dockerfile, err := os.ReadFile(filepath.Join(controllerDir, "kindharness", "image", "Dockerfile.operator"))
	if err != nil {
		return nil, fmt.Errorf("read operator Dockerfile: %w", err)
	}
	projection, err := credclosure.StaticProjection(credclosure.Build{Mode: credclosure.HarnessBuild, Dockerfile: dockerfile})
	if err != nil {
		return nil, err
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(projection))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode operator credential projection: %w", err)
	}
	return value, nil
}

// Generate derives the controller write inventory from the tree below controllerDir.
func Generate(controllerDir string) (Result, error) {
	t, err := loadTree(controllerDir)
	if err != nil {
		return Result{}, err
	}
	modules, err := loadModules(context.Background(), t.dir)
	if err != nil {
		return Result{}, err
	}
	surface, surfaceYAML, err := GenerateSurface(controllerDir, modules)
	if err != nil {
		return Result{}, err
	}
	analysisResult, err := analyzeWithModules(t, surface, modules)
	if err != nil {
		return Result{}, err
	}
	entries := analysisResult.Entries
	closure, err := checkClosure(t)
	if err != nil {
		return Result{}, err
	}
	clientGo, runtime, apiServer := modules[clientGoModule], modules[controllerRuntimeModule], modules[apiServerModule]
	surfaceDigest, err := DigestSurface(surface)
	if err != nil {
		return Result{}, err
	}
	credentialProjection, err := operatorCredentialProjection(controllerDir)
	if err != nil {
		return Result{}, err
	}
	fileSet := analysisResult.CensusFileSet
	manifest := Manifest{
		SchemaVersion: schemaVersion, Entries: entries, SupplementalReads: CanonicalSupplementalReads(), ExternalImportClosure: closure, ClientGoWriteSurfaceDigest: surfaceDigest,
		RestConfigInputProjection: restConfigInputProjection(), OperatorDeploymentCredentialProjection: credentialProjection, CensusFileSet: fileSet,
		FrameworkConfigurationProjection: analysisResult.FrameworkConfigurationProjection, FrameworkEntries: analysisResult.FrameworkEntries,
		ClientGoModuleResolution: clientGo.Resolution, ClientGoModuleContentDigest: clientGo.Resolution.digest(),
		ControllerRuntimeModuleResolution: runtime.Resolution, ControllerRuntimeModuleContentDigest: runtime.Resolution.digest(),
		APIServerModuleResolution: apiServer.Resolution, APIServerModuleContentDigest: apiServer.Resolution.digest(),
	}
	encoded, err := yaml.Marshal(manifest)
	if err != nil {
		return Result{}, fmt.Errorf("encode write inventory: %w", err)
	}
	digest, err := Digest(manifest)
	if err != nil {
		return Result{}, err
	}
	return Result{Manifest: manifest, YAML: encoded, Digest: digest, Surface: surface, SurfaceYAML: surfaceYAML, SurfaceDigest: surfaceDigest, Projection: Projection{
		ClientGoModuleContentDigest: clientGo.Resolution.digest(), ClientGoWriteSurfaceDigest: surfaceDigest,
		ControllerRuntimeModuleContentDigest: runtime.Resolution.digest(), APIServerModuleContentDigest: apiServer.Resolution.digest(),
	}}, nil
}

// Verify regenerates the inventory and requires byte equality with the checked-in manifest.
func Verify(controllerDir string) (string, Projection, error) {
	result, err := Generate(controllerDir)
	if err != nil {
		return "", Projection{}, err
	}
	path := filepath.Join(controllerDir, ManifestPath)
	checkedIn, err := os.ReadFile(path)
	if err != nil {
		return "", Projection{}, fmt.Errorf("read write inventory: %w", err)
	}
	if !bytes.Equal(checkedIn, result.YAML) {
		return "", Projection{}, fmt.Errorf("write inventory %s drifted from the tree; run harnessctl inventory-writes -write", ManifestPath)
	}
	surfacePath := filepath.Join(controllerDir, SurfacePath)
	surfaceCheckedIn, err := os.ReadFile(surfacePath)
	if err != nil {
		return "", Projection{}, fmt.Errorf("read client-go write surface: %w", err)
	}
	if !bytes.Equal(surfaceCheckedIn, result.SurfaceYAML) {
		return "", Projection{}, fmt.Errorf("client-go write surface %s drifted from the tree; run harnessctl inventory-writes -write", SurfacePath)
	}
	if _, surfaceDigest, err := LoadSurface(surfacePath); err != nil || surfaceDigest != result.SurfaceDigest {
		return "", Projection{}, errors.Join(err, fmt.Errorf("client-go write surface digest mismatch"))
	}
	_, digest, err := Load(path)
	if err != nil {
		return "", Projection{}, err
	}
	return digest, result.Projection, nil
}
