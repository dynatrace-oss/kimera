package writeinventory_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/dynatrace-oss/kimera/controller/kindharness/settle"
	"github.com/dynatrace-oss/kimera/controller/kindharness/writeinventory"
)

const controllerRoot = "../.."

func TestCanonicalSupplementalReadRegistry(t *testing.T) {
	reads := writeinventory.CanonicalSupplementalReads()
	wantLabels := []string{
		"get approvalnonces", "get emergencycontrols", "get jobs", "get leases", "get namespaces", "get operationoutputs",
		"get runrecoveryrecords", "get target objects", "get targetquarantines", "get validationapprovals", "get validationrecipes",
		"get validationruns", "list approvalnonces", "list emergencycontrols", "list jobs", "list leases", "list pods",
		"list runrecoveryrecords", "list target objects", "list targetquarantines", "list validationruns",
	}
	if len(reads) != len(wantLabels) {
		t.Fatalf("registry entries = %d, want %d", len(reads), len(wantLabels))
	}
	var labels []string
	activation := map[string]int{"active": 0, "inactive": 0, "registration-inactive": 0}
	for _, read := range reads {
		labels = append(labels, read.Label)
		activation[read.Activation]++
		if read.ExecutionIdentity != "operator-manager" {
			t.Errorf("%s execution identity = %q", read.Label, read.ExecutionIdentity)
		}
	}
	if !slices.Equal(labels, wantLabels) {
		t.Fatalf("labels = %v, want %v", labels, wantLabels)
	}
	if activation["active"] != 17 || activation["inactive"] != 3 || activation["registration-inactive"] != 1 {
		t.Fatalf("activation cardinality = %v", activation)
	}
	byLabel := map[string]writeinventory.SupplementalRead{}
	for _, read := range reads {
		byLabel[read.Label] = read
	}
	operation := byLabel["get operationoutputs"]
	if operation.Activation != "active" || len(operation.Targets) != 1 || operation.Targets[0].Resource != "operationoutputs" || operation.Targets[0].Namespace != "kimera-system" || operation.Targets[0].FixtureKey != "operationoutputs" {
		t.Errorf("get operationoutputs = %+v", operation)
	}
	for _, absent := range []string{"list validationapprovals", "list validationrecipes"} {
		if _, ok := byLabel[absent]; ok {
			t.Errorf("%s present", absent)
		}
	}
	targetGet := byLabel["get target objects"]
	if targetGet.Activation != "registration-inactive" || targetGet.InactiveReason != "operation registry admits namespace targets only" {
		t.Fatalf("get target objects activation = %+v", targetGet)
	}
	var targetOrder []string
	for _, target := range targetGet.Targets {
		targetOrder = append(targetOrder, target.APIGroup+"/"+target.Resource+"/"+target.Namespace)
	}
	wantOrder := []string{
		"/services/unguard", "apps/daemonsets/unguard", "apps/deployments/unguard", "apps/statefulsets/unguard", "networking.k8s.io/networkpolicies/unguard",
	}
	if !slices.Equal(targetOrder, wantOrder) {
		t.Fatalf("target get order = %v, want %v", targetOrder, wantOrder)
	}
	leases := byLabel["get leases"]
	if len(leases.Targets) != 2 || leases.Targets[0].Namespace != "kimera-system" || leases.Targets[1].Namespace != "unguard" {
		t.Errorf("lease target order = %+v", leases.Targets)
	}
	namespaces := byLabel["get namespaces"]
	if len(namespaces.Targets) != 2 || namespaces.Targets[0].ObjectName != "kube-system" || namespaces.Targets[1].ObjectName != "unguard" {
		t.Errorf("namespace target order = %+v", namespaces.Targets)
	}
}

func registryPlan(t *testing.T, manifest writeinventory.Manifest) settle.Plan {
	t.Helper()
	grants, err := settle.ControllerGrants(filepath.Join(controllerRoot, "config", "rbac"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := settle.BuildPlan(manifest, grants)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestReadRegistryRNumberingAndInactiveProjection(t *testing.T) {
	reads := writeinventory.CanonicalSupplementalReads()
	plan := registryPlan(t, writeinventory.Manifest{SupplementalReads: reads})
	want := map[string]string{
		"R01": "get approvalnonces", "R02": "get emergencycontrols", "R03": "get leases", "R04": "get namespaces",
		"R05": "get operationoutputs", "R06": "get runrecoveryrecords", "R07": "get targetquarantines", "R08": "get validationapprovals",
		"R09": "get validationrecipes", "R10": "get validationruns", "R11": "list approvalnonces", "R12": "list emergencycontrols",
		"R13": "list leases", "R14": "list runrecoveryrecords", "R15": "list target objects", "R16": "list targetquarantines",
		"R17": "list validationruns",
	}
	activeLabels := []string{}
	for _, read := range reads {
		if read.Activation == "active" {
			activeLabels = append(activeLabels, read.Label)
		}
	}
	readWorkers := []settle.Worker{}
	for _, worker := range plan.Workers {
		if worker.Role == settle.RoleRead {
			readWorkers = append(readWorkers, worker)
		}
	}
	if len(readWorkers) != len(want) {
		t.Fatalf("read workers = %d, want %d", len(readWorkers), len(want))
	}
	for index, worker := range readWorkers {
		label := activeLabels[index]
		if worker.ID != fmt.Sprintf("R%02d", index+1) || want[worker.ID] != label {
			t.Errorf("read worker %d id=%s label=%s", index, worker.ID, label)
		}
		if worker.Verb != strings.Split(label, " ")[0] {
			t.Errorf("%s verb = %s, label %s", worker.ID, worker.Verb, label)
		}
	}
	for _, worker := range readWorkers {
		for _, target := range worker.Reads {
			if worker.Verb == "get" && slices.Contains([]string{"services", "daemonsets", "deployments", "statefulsets", "networkpolicies"}, target.Resource) {
				t.Errorf("registration-inactive target-object get worker present: %+v", worker)
			}
			if target.Resource == "jobs" || target.Resource == "pods" {
				t.Errorf("RBAC-inactive read worker present: %+v", worker)
			}
		}
	}
	wantInactive := []string{
		"get jobs: controller RBAC grants no get",
		"list jobs: controller RBAC grants no list",
		"list pods: controller RBAC grants no list",
	}
	if !slices.Equal(plan.InactiveReads, wantInactive) {
		t.Fatalf("inactive projection = %v, want %v", plan.InactiveReads, wantInactive)
	}
}

func mutateInventoryYAML(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	path := filepath.Join(controllerRoot, writeinventory.ManifestPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := yaml.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	mutate(object)
	encoded, err := yaml.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "inventory.yaml")
	if err := os.WriteFile(out, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

func supplementalEntries(t *testing.T, object map[string]any) []any {
	t.Helper()
	entries, ok := object["supplementalReads"].([]any)
	if !ok {
		t.Fatalf("supplementalReads is %T", object["supplementalReads"])
	}
	return entries
}

func TestReadRegistryValidationNegativeControls(t *testing.T) {
	cases := map[string]struct {
		mutate func([]any) []any
		want   string
	}{
		"canonical member missing": {
			func(entries []any) []any {
				for index, item := range entries {
					if item.(map[string]any)["label"] == "get operationoutputs" {
						return append(entries[:index], entries[index+1:]...)
					}
				}
				return entries
			}, "canonical supplemental read registry",
		},
		"target ordering": {
			func(entries []any) []any {
				for _, item := range entries {
					entry := item.(map[string]any)
					if entry["label"] == "get leases" {
						targets := entry["targets"].([]any)
						targets[0], targets[1] = targets[1], targets[0]
					}
				}
				return entries
			}, "canonical target order",
		},
		"get target exclusivity": {
			func(entries []any) []any {
				for _, item := range entries {
					entry := item.(map[string]any)
					if entry["label"] == "get namespaces" {
						entry["targets"].([]any)[0].(map[string]any)["fixtureKey"] = "namespaces"
					}
				}
				return entries
			}, "exactly one",
		},
		"list target fixture rejected": {
			func(entries []any) []any {
				for _, item := range entries {
					entry := item.(map[string]any)
					if entry["label"] == "list approvalnonces" {
						entry["targets"].([]any)[0].(map[string]any)["fixtureKey"] = "approvalnonces"
					}
				}
				return entries
			}, "list target",
		},
		"explicit empty target namespace": {
			func(entries []any) []any {
				for _, item := range entries {
					entry := item.(map[string]any)
					if entry["label"] == "get leases" {
						entry["targets"].([]any)[0].(map[string]any)["namespace"] = ""
					}
				}
				return entries
			}, "nonempty when present",
		},
		"missing inactiveReason key": {
			func(entries []any) []any {
				delete(entries[0].(map[string]any), "inactiveReason")
				return entries
			}, "exactly",
		},
		"activation vocabulary": {
			func(entries []any) []any { entries[0].(map[string]any)["activation"] = "sometimes"; return entries }, "activation",
		},
		"activation reason pair": {
			func(entries []any) []any {
				entries[0].(map[string]any)["inactiveReason"] = "controller RBAC grants no get"
				return entries
			}, "inactiveReason",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := mutateInventoryYAML(t, func(object map[string]any) {
				entries := supplementalEntries(t, object)
				entries = tc.mutate(entries)
				object["supplementalReads"] = entries
			})
			if _, _, err := writeinventory.Load(path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func continuousWrite(shape, verb, group, resource, subresource, patchType string, instances []writeinventory.Instance) writeinventory.Entry {
	return writeinventory.Entry{
		ShapeID: shape, Class: "direct.operator", Origin: "direct-operator", ExecutionIdentity: "operator-manager",
		CoverageClass: "continuous-runtime", Reachability: "active-production", PersistenceFamily: "persistent",
		DeletePreconditions: "not-applicable", PropagationPolicy: "not-applicable", Verb: verb, APIGroup: group,
		Resource: resource, Subresource: subresource, Scope: "namespaced", DryRun: "absent", PatchType: patchType,
		FieldOwner: "(default)", Activation: "active", Instances: instances, Sources: []string{"synthetic-postmerge.go:1"},
	}
}

func nonContinuousWrite(class, origin, identity, coverage, reason, verb, group, resource string) writeinventory.Entry {
	return writeinventory.Entry{
		Class: class, Origin: origin, ExecutionIdentity: identity, CoverageClass: coverage, CoverageReason: reason,
		Reachability: "active-production", PersistenceFamily: "persistent", DeletePreconditions: "not-applicable",
		PropagationPolicy: "not-applicable", Verb: verb, APIGroup: group, Resource: resource, Scope: "namespaced",
		DryRun: "absent", PatchType: "not-applicable", FieldOwner: "(default)", Activation: "active",
		Instances: []writeinventory.Instance{{Namespace: "kimera-system", Name: "synthetic"}}, Sources: []string{"synthetic-postmerge.go:2"},
	}
}

func syntheticPostMergeManifest(t *testing.T) writeinventory.Manifest {
	t.Helper()
	manifest, _, err := writeinventory.Load(filepath.Join(controllerRoot, writeinventory.ManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	for index := range manifest.Entries {
		if manifest.Entries[index].Resource == "events" {
			manifest.Entries[index].Instances = []writeinventory.Instance{{Namespace: "kimera-system"}}
		}
	}
	patchRun := continuousWrite("W90", "patch", "validation.kimera.dev", "validationruns", "", "application/merge-patch+json", []writeinventory.Instance{{Namespace: "kimera-system"}})
	custody := continuousWrite("W91", "update", "coordination.k8s.io", "leases", "", "not-applicable", []writeinventory.Instance{
		{Namespace: "kimera-system", Name: "kimera-ms-00"}, {Namespace: "unguard", NamePrefix: "kimera-tl-w-"},
	})
	election := continuousWrite("W92", "update", "coordination.k8s.io", "leases", "", "not-applicable", []writeinventory.Instance{{Namespace: "kimera-system", Name: "kimera-controller-leader"}})
	election.Class, election.Origin = "framework.controller-runtime", "framework-controller-runtime"
	startupReason := "startup-or-leadership-transition-not-steady-state"
	lifecycleReason := "lifecycle-identity-outside-controller-serviceaccount"
	extra := []writeinventory.Entry{
		patchRun, custody, election,
		nonContinuousWrite("framework.controller-runtime", "framework-controller-runtime", "operator-manager", "startup-transition", startupReason, "create", "coordination.k8s.io", "leases"),
		nonContinuousWrite("framework.controller-runtime", "framework-controller-runtime", "operator-manager", "startup-transition", startupReason, "create", "", "events"),
		nonContinuousWrite("framework.controller-runtime", "framework-controller-runtime", "operator-manager", "startup-transition", startupReason, "patch", "", "events"),
		nonContinuousWrite("lifecycle.subcommand", "lifecycle-subcommand", "subcommand.ensure-controls", "lifecycle-hook", lifecycleReason, "create", "validation.kimera.dev", "emergencycontrols"),
		nonContinuousWrite("lifecycle.subcommand", "lifecycle-subcommand", "subcommand.ensure-lock-policy", "lifecycle-hook", lifecycleReason, "create", "coordination.k8s.io", "leases"),
	}
	manifest.Entries = append(manifest.Entries, extra...)
	return manifest
}

func permissionKey(permission settle.Permission) string {
	return strings.Join([]string{permission.Verb, permission.Group, permission.Resource, permission.Subresource, permission.Namespace, permission.ResourceName}, "|")
}

func addPermission(want map[string]bool, verb, group, resource, subresource, namespace, resourceName string) {
	want[strings.Join([]string{verb, group, resource, subresource, namespace, resourceName}, "|")] = true
}

func exactPostMergeSSARUnion() map[string]bool {
	want := map[string]bool{}
	add := func(verb, group, resource, subresource, namespace, resourceName string) {
		addPermission(want, verb, group, resource, subresource, namespace, resourceName)
	}
	add("create", "authorization.k8s.io", "selfsubjectaccessreviews", "", "", "")
	for _, verb := range []string{"create", "delete", "get", "list", "watch"} {
		add(verb, "validation.kimera.dev", "approvalnonces", "", "", "")
	}
	for _, verb := range []string{"get", "list", "watch", "patch", "update"} {
		add(verb, "validation.kimera.dev", "validationruns", "", "kimera-system", "")
	}
	add("patch", "validation.kimera.dev", "validationruns", "status", "kimera-system", "")
	add("get", "validation.kimera.dev", "validationapprovals", "", "kimera-system", "")
	add("update", "validation.kimera.dev", "validationapprovals", "status", "kimera-system", "")
	for _, verb := range []string{"create", "delete", "get", "list", "watch"} {
		add(verb, "validation.kimera.dev", "targetquarantines", "", "", "")
	}
	add("update", "validation.kimera.dev", "targetquarantines", "status", "", "")
	for _, namespace := range []string{"kimera-system", "unguard"} {
		for _, verb := range []string{"create", "delete", "get", "list"} {
			add(verb, "coordination.k8s.io", "leases", "", namespace, "")
		}
	}
	add("update", "coordination.k8s.io", "leases", "", "unguard", "")
	add("update", "coordination.k8s.io", "leases", "", "kimera-system", "kimera-ms-00")
	add("update", "coordination.k8s.io", "leases", "", "kimera-system", "kimera-controller-leader")
	for _, verb := range []string{"get", "list", "watch"} {
		add(verb, "validation.kimera.dev", "runrecoveryrecords", "", "", "")
	}
	add("patch", "validation.kimera.dev", "runrecoveryrecords", "status", "", "")
	for _, verb := range []string{"get", "list", "watch"} {
		add(verb, "validation.kimera.dev", "emergencycontrols", "", "", "")
	}
	add("update", "validation.kimera.dev", "emergencycontrols", "status", "", "")
	for _, verb := range []string{"create", "patch"} {
		add(verb, "", "events", "", "kimera-system", "")
	}
	for _, verb := range []string{"create", "get"} {
		add(verb, "validation.kimera.dev", "operationoutputs", "", "kimera-system", "")
	}
	add("create", "", "pods", "", "unguard", "")
	add("get", "", "namespaces", "", "", "")
	add("get", "validation.kimera.dev", "validationrecipes", "", "", "")
	for _, target := range []struct{ group, resource string }{
		{"", "services"}, {"apps", "deployments"}, {"apps", "statefulsets"}, {"apps", "daemonsets"}, {"networking.k8s.io", "networkpolicies"},
	} {
		add("list", target.group, target.resource, "", "unguard", "")
	}
	return want
}

func TestSyntheticPostMergeSSARUnion(t *testing.T) {
	manifest := syntheticPostMergeManifest(t)
	plan := registryPlan(t, manifest)
	for _, shape := range []string{"W90", "W91", "W92"} {
		if !slices.Contains(plan.Shapes, shape) {
			t.Errorf("continuous post-merge shape %s missing from plan", shape)
		}
	}
	got := map[string]bool{}
	for _, permission := range settle.SSARPermissions(plan) {
		key := permissionKey(permission)
		if got[key] {
			t.Errorf("duplicate SSAR check %s", key)
		}
		got[key] = true
	}
	want := exactPostMergeSSARUnion()
	if len(want) != 51 {
		t.Fatalf("test oracle expansion = %d, want 51", len(want))
	}
	if len(got) != 51 {
		keys := mapsKeys(got)
		slices.Sort(keys)
		t.Fatalf("SSAR checks = %d, want 51; got %v", len(got), keys)
	}
	for key := range want {
		if !got[key] {
			t.Errorf("missing SSAR check %s", key)
		}
	}
	for key := range got {
		if !want[key] {
			t.Errorf("unexpected SSAR check %s", key)
		}
	}
	encoded, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip settle.Plan
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(settle.SSARPermissions(roundTrip), settle.SSARPermissions(plan)) {
		t.Error("SSAR permission union changed across probe-config serialization")
	}
	for _, forbidden := range []string{
		"list|validation.kimera.dev|validationapprovals|||",
		"list|validation.kimera.dev|validationrecipes|||",
		"get|batch|jobs||unguard|",
		"list|batch|jobs||unguard|",
		"list||pods||unguard|",
		"get||services||unguard|",
	} {
		if got[forbidden] {
			t.Errorf("forbidden inactive or registration-inactive check present %s", forbidden)
		}
	}
}

func mapsKeys(values map[string]bool) []string {
	out := []string{}
	for key := range values {
		out = append(out, key)
	}
	return out
}
