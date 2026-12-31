// Package writeinventory derives and verifies the controller write inventory.
package writeinventory

// Instance is one required measurement instance of a write shape.
type Instance struct {
	Namespace  string `json:"namespace"`
	Name       string `json:"name,omitempty"`
	NamePrefix string `json:"namePrefix,omitempty"`
}

// Entry is one semantic write shape. Activation is "active" or "inactive".
type Entry struct {
	ShapeID             string     `json:"shapeID,omitempty"`
	Class               string     `json:"class"`
	Origin              string     `json:"origin"`
	ExecutionIdentity   string     `json:"executionIdentity"`
	CoverageClass       string     `json:"coverageClass"`
	CoverageReason      string     `json:"coverageReason"`
	Reachability        string     `json:"reachability"`
	PersistenceFamily   string     `json:"persistenceFamily"`
	DeletePreconditions string     `json:"deletePreconditions"`
	PropagationPolicy   string     `json:"propagationPolicy"`
	Verb                string     `json:"verb"`
	APIGroup            string     `json:"apiGroup"`
	Resource            string     `json:"resource"`
	Subresource         string     `json:"subresource"`
	Scope               string     `json:"scope"` // cluster or namespaced
	DryRun              string     `json:"dryRun"`
	PatchType           string     `json:"patchType"`
	FieldOwner          string     `json:"fieldOwner"`
	Force               *bool      `json:"force,omitempty"`
	Activation          string     `json:"activation"`
	Instances           []Instance `json:"instances"`
	Sources             []string   `json:"sources"`
}

// SupplementalReadTarget is one API target of a supplemental read.
type SupplementalReadTarget struct {
	APIGroup      string `json:"apiGroup"`
	Resource      string `json:"resource"`
	Namespace     string `json:"namespace,omitempty"`
	ObjectName    string `json:"objectName,omitempty"`
	FixtureKey    string `json:"fixtureKey,omitempty"`
	LabelSelector string `json:"labelSelector,omitempty"`
}

// SupplementalRead is one entry of the schema-v3 read registry.
type SupplementalRead struct {
	Label             string                   `json:"label"`
	Verb              string                   `json:"verb"`
	Activation        string                   `json:"activation"`
	InactiveReason    string                   `json:"inactiveReason"`
	ExecutionIdentity string                   `json:"executionIdentity"`
	Targets           []SupplementalReadTarget `json:"targets"`
}

// ImportClosure is the exact external direct-import list of the operator's in-module packages.
type ImportClosure struct {
	SchemaVersion string   `json:"schemaVersion"`
	ImportCount   int      `json:"importCount"`
	Imports       []string `json:"imports"`
}

// ModuleReplacement is a terminal replacement identity; it has no nested replace key.
type ModuleReplacement struct {
	Path      string `json:"path"`
	Version   string `json:"version"`
	GoVersion string `json:"goVersion"`
	Sum       string `json:"sum"`
	GoModSum  string `json:"goModSum"`
	Main      bool   `json:"main"`
	Indirect  bool   `json:"indirect"`
	Local     bool   `json:"local"`
}

// ModuleRecord is the machine-path-free identity of one resolved module.
type ModuleRecord struct {
	Path      string             `json:"path"`
	Version   string             `json:"version"`
	GoVersion string             `json:"goVersion"`
	Sum       string             `json:"sum"`
	GoModSum  string             `json:"goModSum"`
	Main      bool               `json:"main"`
	Indirect  bool               `json:"indirect"`
	Local     bool               `json:"local"`
	Replace   *ModuleReplacement `json:"replace"`
}

// ModuleResolution binds a module identity to the digest of its effective content.
type ModuleResolution struct {
	Module                               ModuleRecord `json:"module"`
	WorkspaceMode                        string       `json:"workspaceMode"`
	ModuleMode                           string       `json:"moduleMode"`
	ClientGoModuleContentDigest          string       `json:"clientGoModuleContentDigest,omitempty"`
	ControllerRuntimeModuleContentDigest string       `json:"controllerRuntimeModuleContentDigest,omitempty"`
	APIServerModuleContentDigest         string       `json:"apiServerModuleContentDigest,omitempty"`
}

// CensusFile is one scanned production input.
type CensusFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

// CensusFileSet binds every negative scan to the exact scanned files.
type CensusFileSet struct {
	SchemaVersion string       `json:"schemaVersion"`
	PathCount     int          `json:"pathCount"`
	Files         []CensusFile `json:"files"`
	SHA256        string       `json:"sha256"`
}

// Manifest is the checked-in controller-write inventory.
type Manifest struct {
	SchemaVersion                          string                           `json:"schemaVersion"`
	Entries                                []Entry                          `json:"entries"`
	SupplementalReads                      []SupplementalRead               `json:"supplementalReads"`
	ExternalImportClosure                  ImportClosure                    `json:"externalImportClosure"`
	RestConfigInputProjection              RestConfigProjection             `json:"restConfigInputProjection"`
	OperatorDeploymentCredentialProjection any                              `json:"operatorDeploymentCredentialProjection"`
	CensusFileSet                          CensusFileSet                    `json:"censusFileSet"`
	FrameworkConfigurationProjection       FrameworkConfigurationProjection `json:"frameworkConfigurationProjection"`
	FrameworkEntries                       []FrameworkEntry                 `json:"frameworkEntries"`
	ClientGoModuleResolution               ModuleResolution                 `json:"clientGoModuleResolution"`
	ClientGoModuleContentDigest            string                           `json:"clientGoModuleContentDigest"`
	ClientGoWriteSurfaceDigest             string                           `json:"clientGoWriteSurfaceDigest"`
	ControllerRuntimeModuleResolution      ModuleResolution                 `json:"controllerRuntimeModuleResolution"`
	ControllerRuntimeModuleContentDigest   string                           `json:"controllerRuntimeModuleContentDigest"`
	APIServerModuleResolution              ModuleResolution                 `json:"apiServerModuleResolution"`
	APIServerModuleContentDigest           string                           `json:"apiServerModuleContentDigest"`
}

// ManifestPath is the checked-in manifest below controller/.
const ManifestPath = "kindharness/config/controller-write-inventory.yaml"
