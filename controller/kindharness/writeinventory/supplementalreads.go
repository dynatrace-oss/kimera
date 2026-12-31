package writeinventory

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

var supplementalLabelPattern = regexp.MustCompile(`^[a-z][a-z0-9 -]{0,127}$`)

func readTarget(apiGroup, resource, namespace, objectName, fixtureKey, labelSelector string) SupplementalReadTarget {
	return SupplementalReadTarget{APIGroup: apiGroup, Resource: resource, Namespace: namespace, ObjectName: objectName, FixtureKey: fixtureKey, LabelSelector: labelSelector}
}

func supplementalRead(label, verb, activation, reason string, targets ...SupplementalReadTarget) SupplementalRead {
	return SupplementalRead{Label: label, Verb: verb, Activation: activation, InactiveReason: reason, ExecutionIdentity: "operator-manager", Targets: targets}
}

// CanonicalSupplementalReads returns the sole schema-v3 supplemental read registry.
func CanonicalSupplementalReads() []SupplementalRead {
	reads := []SupplementalRead{
		supplementalRead("get approvalnonces", "get", "active", "",
			readTarget("validation.kimera.dev", "approvalnonces", "", "", "approvalnonces", "")),
		supplementalRead("get emergencycontrols", "get", "active", "",
			readTarget("validation.kimera.dev", "emergencycontrols", "", "", "emergencycontrols", "")),
		supplementalRead("get jobs", "get", "inactive", "controller RBAC grants no get",
			readTarget("batch", "jobs", "unguard", "", "jobs", "")),
		supplementalRead("get leases", "get", "active", "",
			readTarget("coordination.k8s.io", "leases", "kimera-system", "", "leases", ""),
			readTarget("coordination.k8s.io", "leases", "unguard", "", "leases", "")),
		supplementalRead("get namespaces", "get", "active", "",
			readTarget("", "namespaces", "", "kube-system", "", ""),
			readTarget("", "namespaces", "", "unguard", "", "")),
		supplementalRead("get operationoutputs", "get", "active", "",
			readTarget("validation.kimera.dev", "operationoutputs", "kimera-system", "", "operationoutputs", "")),
		supplementalRead("get runrecoveryrecords", "get", "active", "",
			readTarget("validation.kimera.dev", "runrecoveryrecords", "", "", "runrecoveryrecords", "")),
		supplementalRead("get target objects", "get", "registration-inactive", "operation registry admits namespace targets only",
			readTarget("", "services", "unguard", "", "services", ""),
			readTarget("apps", "daemonsets", "unguard", "", "daemonsets", ""),
			readTarget("apps", "deployments", "unguard", "", "deployments", ""),
			readTarget("apps", "statefulsets", "unguard", "", "statefulsets", ""),
			readTarget("networking.k8s.io", "networkpolicies", "unguard", "", "networkpolicies", "")),
		supplementalRead("get targetquarantines", "get", "active", "",
			readTarget("validation.kimera.dev", "targetquarantines", "", "", "targetquarantines", "")),
		supplementalRead("get validationapprovals", "get", "active", "",
			readTarget("validation.kimera.dev", "validationapprovals", "kimera-system", "", "validationapprovals", "")),
		supplementalRead("get validationrecipes", "get", "active", "",
			readTarget("validation.kimera.dev", "validationrecipes", "", "", "validationrecipes", "")),
		supplementalRead("get validationruns", "get", "active", "",
			readTarget("validation.kimera.dev", "validationruns", "kimera-system", "", "validationruns", "")),
		supplementalRead("list approvalnonces", "list", "active", "",
			readTarget("validation.kimera.dev", "approvalnonces", "", "", "", "")),
		supplementalRead("list emergencycontrols", "list", "active", "",
			readTarget("validation.kimera.dev", "emergencycontrols", "", "", "", "")),
		supplementalRead("list jobs", "list", "inactive", "controller RBAC grants no list",
			readTarget("batch", "jobs", "unguard", "", "", "kimera.dev/run-id=<fixture-run-uid>")),
		supplementalRead("list leases", "list", "active", "",
			readTarget("coordination.k8s.io", "leases", "kimera-system", "", "", ""),
			readTarget("coordination.k8s.io", "leases", "unguard", "", "", "")),
		supplementalRead("list pods", "list", "inactive", "controller RBAC grants no list",
			readTarget("", "pods", "unguard", "", "", "kimera.dev/run-id=<fixture-run-uid>")),
		supplementalRead("list runrecoveryrecords", "list", "active", "",
			readTarget("validation.kimera.dev", "runrecoveryrecords", "", "", "", "")),
		supplementalRead("list target objects", "list", "active", "",
			readTarget("", "services", "unguard", "", "", ""),
			readTarget("apps", "daemonsets", "unguard", "", "", ""),
			readTarget("apps", "deployments", "unguard", "", "", ""),
			readTarget("apps", "statefulsets", "unguard", "", "", ""),
			readTarget("networking.k8s.io", "networkpolicies", "unguard", "", "", "")),
		supplementalRead("list targetquarantines", "list", "active", "",
			readTarget("validation.kimera.dev", "targetquarantines", "", "", "", "")),
		supplementalRead("list validationruns", "list", "active", "",
			readTarget("validation.kimera.dev", "validationruns", "kimera-system", "", "", "")),
	}
	out := make([]SupplementalRead, 0, len(reads))
	for _, read := range reads {
		read.Targets = slices.Clone(read.Targets)
		out = append(out, read)
	}
	return out
}

func compareSupplementalReadTargets(a, b SupplementalReadTarget) int {
	for _, pair := range [][2]string{
		{a.APIGroup, b.APIGroup}, {a.Resource, b.Resource}, {a.Namespace, b.Namespace},
		{a.ObjectName, b.ObjectName}, {a.FixtureKey, b.FixtureKey}, {a.LabelSelector, b.LabelSelector},
	} {
		if pair[0] < pair[1] {
			return -1
		}
		if pair[0] > pair[1] {
			return 1
		}
	}
	return 0
}

func validExecutionIdentity(identity string) bool {
	switch identity {
	case "operator-manager", "subcommand.ensure-controls", "subcommand.ensure-lock-policy", "subcommand.uninstall-check":
		return true
	}
	return false
}

func validateSupplementalReads(reads []SupplementalRead) error {
	canonical := CanonicalSupplementalReads()
	if len(reads) != len(canonical) {
		return fmt.Errorf("manifest is not the canonical supplemental read registry")
	}
	canonicalLabels := map[string]bool{}
	for _, read := range canonical {
		canonicalLabels[read.Label] = true
	}
	for _, read := range reads {
		if !canonicalLabels[read.Label] {
			return fmt.Errorf("manifest is not the canonical supplemental read registry")
		}
	}
	labels := []string{}
	for index, read := range reads {
		if !supplementalLabelPattern.MatchString(read.Label) || strings.Contains(read.Label, "  ") || strings.HasSuffix(read.Label, " ") {
			return fmt.Errorf("supplemental read %d label %q", index, read.Label)
		}
		if slices.Contains(labels, read.Label) {
			return fmt.Errorf("supplemental read label %q duplicate", read.Label)
		}
		labels = append(labels, read.Label)
		if index > 0 && reads[index-1].Label >= read.Label {
			return fmt.Errorf("supplemental read registry is not in canonical label order at %s", read.Label)
		}
		if read.Verb != "get" && read.Verb != "list" {
			return fmt.Errorf("supplemental read %s verb %q", read.Label, read.Verb)
		}
		switch read.Activation {
		case "active":
			if read.InactiveReason != "" {
				return fmt.Errorf("supplemental read %s inactiveReason %q", read.Label, read.InactiveReason)
			}
		case "inactive":
			want := "controller RBAC grants no " + read.Verb
			if read.InactiveReason != want {
				return fmt.Errorf("supplemental read %s inactiveReason %q", read.Label, read.InactiveReason)
			}
		case "registration-inactive":
			if read.InactiveReason != "operation registry admits namespace targets only" {
				return fmt.Errorf("supplemental read %s inactiveReason %q", read.Label, read.InactiveReason)
			}
		default:
			return fmt.Errorf("supplemental read %s activation %q", read.Label, read.Activation)
		}
		if !validExecutionIdentity(read.ExecutionIdentity) {
			return fmt.Errorf("supplemental read %s execution identity %q", read.Label, read.ExecutionIdentity)
		}
		if len(read.Targets) == 0 {
			return fmt.Errorf("supplemental read %s has no targets", read.Label)
		}
		for targetIndex, target := range read.Targets {
			if target.Resource == "" {
				return fmt.Errorf("supplemental read %s target %d lacks resource", read.Label, targetIndex)
			}
			if targetIndex > 0 {
				comparison := compareSupplementalReadTargets(read.Targets[targetIndex-1], target)
				if comparison == 0 {
					return fmt.Errorf("supplemental read %s has duplicate targets", read.Label)
				}
				if comparison > 0 {
					return fmt.Errorf("supplemental read %s targets are not in canonical target order", read.Label)
				}
			}
			if read.Verb == "get" {
				if (target.ObjectName == "") == (target.FixtureKey == "") {
					return fmt.Errorf("supplemental read %s get target must carry exactly one of objectName and fixtureKey", read.Label)
				}
				if target.LabelSelector != "" {
					return fmt.Errorf("supplemental read %s get target carries labelSelector", read.Label)
				}
			} else if target.ObjectName != "" || target.FixtureKey != "" {
				return fmt.Errorf("supplemental read %s list target carries objectName or fixtureKey", read.Label)
			}
		}
	}
	if !reflect.DeepEqual(reads, CanonicalSupplementalReads()) {
		return fmt.Errorf("manifest is not the canonical supplemental read registry")
	}
	return nil
}

// InactiveSupplementalReadProjection derives the RBAC-inactive projection in canonical label order.
func InactiveSupplementalReadProjection(reads []SupplementalRead) []string {
	out := []string{}
	for _, read := range reads {
		if read.Activation == "inactive" {
			out = append(out, read.Label+": "+read.InactiveReason)
		}
	}
	return out
}
