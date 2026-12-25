package handlers

import (
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func listOptions() metav1.ListOptions {
	return metav1.ListOptions{}
}

func sortedRefs(refs []string) []string {
	out := slices.Clone(refs)
	slices.Sort(out)
	return out
}

// permissionCheck is one parsed canonical permission check.
type permissionCheck struct {
	canonical   string
	verb        string
	namespaced  bool
	group       string
	resource    string
	subresource string
}

// parsePermissionCheck parses the exact canonical grammar
// <verb>=<ns|cluster>:<group>/<resource>[/<subresource>]. Input arrives validated by the
// typed decoder; the parse here reconstructs wire fields and is total over that grammar.
func parsePermissionCheck(canonical string) permissionCheck {
	verb, rest, _ := strings.Cut(canonical, "=")
	scope, groupResource, _ := strings.Cut(rest, ":")
	group, resourcePath, _ := strings.Cut(groupResource, "/")
	resource, subresource, hasSub := strings.Cut(resourcePath, "/")
	check := permissionCheck{
		canonical:  canonical,
		verb:       verb,
		namespaced: scope == "ns",
		group:      group,
		resource:   resource,
	}
	if hasSub {
		check.subresource = subresource
	}
	return check
}

// apiGroup translates the core sentinel to the empty API group the API server expects.
func (c permissionCheck) apiGroup() string {
	if c.group == "core" {
		return ""
	}
	return c.group
}
