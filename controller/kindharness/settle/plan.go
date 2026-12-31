package settle

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/dynatrace-oss/kimera/controller/kindharness/writeinventory"
)

// Namespaces of the measured mix.
const (
	OperatorNamespace = "kimera-system"
	ManagedNamespace  = "unguard"
)

// Worker roles. Only primary workers satisfy assigned coverage.
const (
	RolePrimary = "primary"
	RoleSupply  = "supply"
	RoleRead    = "read"
	RoleWatch   = "watch"
	RoleList    = "informer-list"
	RoleControl = "control"
)

const (
	clusterInstance = "cluster"
	readInstance    = "all"
	suppliers       = 2
	validationGroup = "validation.kimera.dev"
)

// Target is one request target of a write, watch or control worker.
type Target struct {
	Resource   string `json:"resource"`
	Namespace  string `json:"namespace,omitempty"`
	ObjectName string `json:"-"`
}

func measurementObjectName(worker Worker) string {
	if worker.Scope.ObjectName != "" {
		return worker.Scope.ObjectName
	}
	if index := strings.LastIndex(worker.Instance, "/"); index >= 0 {
		return worker.Instance[index+1:]
	}
	return ""
}

// Worker is one manifest-declared worker.
type Worker struct {
	ID       string                                  `json:"id"`
	Shape    string                                  `json:"shapeId"`
	Instance string                                  `json:"measurementInstance"`
	Role     string                                  `json:"role"`
	Verb     string                                  `json:"verb"`
	Entry    *writeinventory.Entry                   `json:"entry,omitempty"`
	Scope    Target                                  `json:"target"`
	Prefix   string                                  `json:"namePrefix,omitempty"`
	Reads    []writeinventory.SupplementalReadTarget `json:"reads,omitempty"`
}

// Plan is the worker manifest derived from the write inventory.
type Plan struct {
	Shapes        []string `json:"shapes"`
	Workers       []Worker `json:"workers"`
	InactiveReads []string `json:"inactiveSupplementalReads"`
}

// writeActions lists every write this probe can construct, keyed by verb, group/resource/subresource.
var writeActions = []string{
	"create authorization.k8s.io/selfsubjectaccessreviews",
	"create validation.kimera.dev/approvalnonces",
	"delete validation.kimera.dev/approvalnonces",
	"update validation.kimera.dev/validationruns/status",
	"update validation.kimera.dev/validationapprovals/status",
	"update validation.kimera.dev/validationruns",
	"patch validation.kimera.dev/validationruns",
	"update coordination.k8s.io/leases",
	"create validation.kimera.dev/targetquarantines",
	"update validation.kimera.dev/targetquarantines/status",
	"delete validation.kimera.dev/targetquarantines",
	"create coordination.k8s.io/leases",
	"delete coordination.k8s.io/leases",
	"update validation.kimera.dev/runrecoveryrecords/status",
	"patch validation.kimera.dev/validationruns/status",
	"patch validation.kimera.dev/runrecoveryrecords/status",
	"update validation.kimera.dev/emergencycontrols/status",
	"create /events",
	"patch /events",
	"create validation.kimera.dev/operationoutputs",
	"create /pods",
}

// ActionKey is the semantic key of a write.
func ActionKey(verb, group, resource, subresource string) string {
	key := verb + " " + group + "/" + resource
	if subresource != "" {
		key += "/" + subresource
	}
	return key
}

// Resource maps a resource name to its API version.
func Resource(resource string) schema.GroupVersionResource {
	groups := map[string]schema.GroupVersion{
		"selfsubjectaccessreviews": {Group: "authorization.k8s.io", Version: "v1"},
		"leases":                   {Group: "coordination.k8s.io", Version: "v1"},
		"events":                   {Version: "v1"}, "pods": {Version: "v1"}, "services": {Version: "v1"}, "namespaces": {Version: "v1"},
		"deployments": {Group: "apps", Version: "v1"}, "statefulsets": {Group: "apps", Version: "v1"}, "daemonsets": {Group: "apps", Version: "v1"},
		"networkpolicies": {Group: "networking.k8s.io", Version: "v1"}, "jobs": {Group: "batch", Version: "v1"},
	}
	version, ok := groups[resource]
	if !ok {
		version = schema.GroupVersion{Group: validationGroup, Version: "v1alpha1"}
	}
	return version.WithResource(resource)
}

// Watches are the five metadata-only production informer streams in WF order.
var Watches = []Target{
	{Resource: "validationruns", Namespace: OperatorNamespace},
	{Resource: "emergencycontrols"},
	{Resource: "targetquarantines"},
	{Resource: "runrecoveryrecords"},
	{Resource: "approvalnonces"},
}

// controlNames are the control operations in lexicographic order.
func controlNames() []string {
	names := []string{"canary-read", "canary-watch", "canary-write", "fixture-create", "ssar-preflight"}
	for _, watch := range Watches {
		names = append(names, "informer-list-"+watch.Resource)
	}
	slices.Sort(names)
	return names
}

// ControlWorker returns the declared control or informer-list worker of one name.
func (p Plan) ControlWorker(name string) Worker {
	for _, worker := range p.Workers {
		if worker.ID == "control/"+name {
			return worker
		}
	}
	return Worker{}
}

var shapeID = regexp.MustCompile(`^W[0-9]{2,}$`)

// BuildPlan derives the workers from the inventory. granted cross-checks the RBAC
// activation recorded in the manifest's supplemental-read registry.
func BuildPlan(manifest writeinventory.Manifest, granted func(group, resource, verb string) bool) (Plan, error) {
	plan := Plan{InactiveReads: []string{}}
	for index := range manifest.Entries {
		entry := &manifest.Entries[index]
		if entry.Activation == "inactive" {
			continue
		}
		key := ActionKey(entry.Verb, entry.APIGroup, entry.Resource, entry.Subresource)
		if entry.Activation != "active" {
			return Plan{}, fmt.Errorf("%s: activation %q", key, entry.Activation)
		}
		switch entry.CoverageClass {
		case "startup-transition", "lifecycle-hook":
			if entry.ShapeID != "" {
				return Plan{}, fmt.Errorf("%s: %s carries shape ID %q", key, entry.CoverageClass, entry.ShapeID)
			}
			continue
		case "continuous-runtime":
		default:
			return Plan{}, fmt.Errorf("%s: coverage class %q", key, entry.CoverageClass)
		}
		switch {
		case !shapeID.MatchString(entry.ShapeID) || slices.Contains(plan.Shapes, entry.ShapeID):
			return Plan{}, fmt.Errorf("%s: shape ID %q missing or duplicate", key, entry.ShapeID)
		case !slices.Contains(writeActions, key):
			return Plan{}, fmt.Errorf("active shape %s (%s) has no fixture builder or worker", entry.ShapeID, key)
		case entry.Resource == "pods" && entry.DryRun != "All":
			return Plan{}, fmt.Errorf("%s: pods are written only with dryRun=All", key)
		case entry.DryRun != "" && entry.DryRun != "absent" && entry.DryRun != "All":
			return Plan{}, fmt.Errorf("%s: dryRun %q", key, entry.DryRun)
		}
		if entry.Verb == "patch" {
			if _, err := patchType(entry.PatchType); err != nil {
				return Plan{}, fmt.Errorf("%s: %w", key, err)
			}
		}
		plan.Shapes = append(plan.Shapes, entry.ShapeID)
		instances := entry.Instances
		if len(instances) == 0 {
			if entry.Scope != "cluster" {
				return Plan{}, fmt.Errorf("%s: namespaced shape without instances", key)
			}
			instances = []writeinventory.Instance{{}}
		}
		for _, instance := range instances {
			name := instance.Namespace
			if name == "" {
				name = clusterInstance
			}
			if instance.Name != "" {
				name += "/" + instance.Name
			}
			plan.Workers = append(plan.Workers, Worker{
				ID: entry.ShapeID + "/" + name, Shape: entry.ShapeID, Instance: name, Role: RolePrimary, Verb: entry.Verb,
				Entry: entry, Scope: Target{Resource: entry.Resource, Namespace: instance.Namespace, ObjectName: instance.Name}, Prefix: instance.NamePrefix,
			})
		}
	}
	slices.Sort(plan.Shapes)
	if err := plan.addSuppliers(); err != nil {
		return Plan{}, err
	}
	if len(manifest.SupplementalReads) == 0 {
		return Plan{}, errors.New("write inventory lacks supplemental read registry")
	}
	reads := slices.Clone(manifest.SupplementalReads)
	slices.SortFunc(reads, func(a, b writeinventory.SupplementalRead) int { return strings.Compare(a.Label, b.Label) })
	plan.InactiveReads = writeinventory.InactiveSupplementalReadProjection(reads)
	active := 0
	for _, read := range reads {
		for _, target := range read.Targets {
			allowed := granted(target.APIGroup, target.Resource, read.Verb)
			switch {
			case read.Activation == "active" && !allowed:
				return Plan{}, fmt.Errorf("%s: controller RBAC grants no %s for active %s/%s", read.Label, read.Verb, target.APIGroup, target.Resource)
			case read.Activation == "inactive" && allowed:
				return Plan{}, fmt.Errorf("%s: controller RBAC grants %s for inactive %s/%s", read.Label, read.Verb, target.APIGroup, target.Resource)
			}
		}
		if read.Activation != "active" {
			continue
		}
		active++
		id := shapeName("R", active)
		plan.Workers = append(plan.Workers, Worker{ID: id, Shape: id, Instance: readInstance, Role: RoleRead, Verb: read.Verb, Reads: slices.Clone(read.Targets)})
	}
	controls := controlNames()
	for index, name := range controls {
		id := shapeName("C", index+1)
		worker := Worker{ID: "control/" + name, Shape: id, Instance: readInstance, Role: RoleControl}
		if resource, ok := strings.CutPrefix(name, "informer-list-"); ok {
			worker.Role, worker.Verb, worker.Scope = RoleList, "list", Target{Resource: resource}
		}
		plan.Workers = append(plan.Workers, worker)
	}
	for index, watch := range Watches {
		instance := watch.Namespace
		if instance == "" {
			instance = clusterInstance
		}
		plan.Workers = append(plan.Workers, Worker{ID: "watch/" + watch.Resource, Shape: shapeName("WF", index+1), Instance: instance, Role: RoleWatch, Verb: "watch", Scope: watch})
	}
	return plan, nil
}

// addSuppliers duplicates only the create shape that feeds each delete worker.
func (p *Plan) addSuppliers() error {
	supplied := []Worker{}
	for _, deleter := range p.Workers {
		if deleter.Verb != "delete" {
			continue
		}
		index := slices.IndexFunc(p.Workers, func(w Worker) bool {
			return w.Verb == "create" && w.Scope == deleter.Scope && w.Prefix == deleter.Prefix
		})
		if index < 0 {
			return errors.New(deleter.ID + ": delete shape without a paired create instance")
		}
		for n := range suppliers {
			supplier := p.Workers[index]
			supplier.Role, supplier.ID = RoleSupply, fmt.Sprintf("supply/%s/%d", deleter.ID, n)
			supplied = append(supplied, supplier)
		}
	}
	p.Workers = append(p.Workers, supplied...)
	return nil
}

// Declarations is the worker-to-shape assignment used to validate the journal.
func (p Plan) Declarations() Declarations {
	out := Declarations{}
	for _, worker := range p.Workers {
		out[worker.ID] = Declaration{Shape: worker.Shape, Instance: worker.Instance, Verb: worker.Verb}
	}
	return out
}
