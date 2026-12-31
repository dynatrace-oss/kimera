package credclosure

import (
	"regexp"
	"slices"
	"strings"
)

// rule accepts the value found at one allowed, unmodeled path.
type rule func(any) bool

// table maps a path (list indices written as []) to the rule for the value there.
type table map[string]rule

func exact(want any) rule { return func(v any) bool { return sameJSON(v, want) } }

func matching(pattern string) rule {
	re := regexp.MustCompile(pattern)
	return func(v any) bool { s, ok := v.(string); return ok && re.MatchString(s) }
}

func number(v any) bool {
	switch v.(type) {
	case int64, float64:
		return true
	}
	return false
}

func text(v any) bool { s, ok := v.(string); return ok && s != "" }
func list(v any) bool { _, ok := v.([]any); return ok }

func oneContainerStatus(v any) bool {
	statuses, ok := v.([]any)
	if !ok || len(statuses) != 1 {
		return false
	}
	status, ok := statuses[0].(map[string]any)
	return ok && status["name"] == ContainerName
}

func replicaSetOwner(v any) bool {
	owners, ok := v.([]any)
	if !ok || len(owners) != 1 {
		return false
	}
	o, ok := owners[0].(map[string]any)
	if !ok {
		return false
	}
	name, _ := o["name"].(string)
	uid, _ := o["uid"].(string)
	return sameJSON(o, map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": name, "uid": uid,
		"controller": true, "blockOwnerDeletion": true}) && uid != "" && strings.HasPrefix(name, Name+"-")
}

func defaultTolerations(v any) bool {
	toleration := func(key string) map[string]any {
		return map[string]any{"key": key, "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300}
	}
	return sameJSON(v, []any{toleration("node.kubernetes.io/not-ready"), toleration("node.kubernetes.io/unreachable")})
}

func merge(tables ...table) table {
	out := table{}
	for _, t := range tables {
		for path, r := range t {
			out[path] = r
		}
	}
	return out
}

func prefixed(prefix string, t table) table {
	out := table{}
	for path, r := range t {
		out[prefix+path] = r
	}
	return out
}

// Desired-manifest paths outside the projection, with pinned values.
func deploymentManifestPaths() table {
	labels := exact(map[string]any{nameLabel: Name})
	return table{
		"apiVersion":                    exact("apps/v1"),
		"kind":                          exact("Deployment"),
		"metadata.name":                 exact(Name),
		"metadata.namespace":            exact(Namespace),
		"metadata.labels":               labels,
		"metadata.creationTimestamp":    exact(nil),
		"spec.replicas":                 exact(1),
		"spec.selector":                 exact(map[string]any{"matchLabels": map[string]any{nameLabel: Name}}),
		"spec.strategy":                 exact(map[string]any{"type": "Recreate"}),
		"spec.template.metadata.labels": labels,
		"spec.template.metadata.creationTimestamp":         exact(nil),
		"spec.template.spec.terminationGracePeriodSeconds": exact(30),
		"spec.template.spec.containers[].resources":        exact(map[string]any{}),
		"status": exact(map[string]any{}),
	}
}

// requiredManifestPaths must be present; exact rules alone only constrain present values.
var requiredManifestPaths = []string{"metadata.name", "metadata.namespace", "metadata.labels", "spec.replicas",
	"spec.selector", "spec.strategy", "spec.template.metadata.labels"}

// Server metadata common to every live object.
func liveMetadata() table {
	return table{
		"metadata.uid":               text,
		"metadata.resourceVersion":   text,
		"metadata.creationTimestamp": text,
		"metadata.managedFields":     list,
	}
}

// Effective pod-spec values at Kubernetes 1.30 and 1.35.
func podSpecDefaults() table {
	return table{
		"restartPolicy":                         exact("Always"),
		"terminationGracePeriodSeconds":         exact(30),
		"dnsPolicy":                             exact("ClusterFirst"),
		"schedulerName":                         exact("default-scheduler"),
		"serviceAccount":                        exact(ServiceAccountName),
		"containers[].terminationMessagePath":   exact("/dev/termination-log"),
		"containers[].terminationMessagePolicy": exact("File"),
		"containers[].resources":                exact(map[string]any{}),
	}
}

func liveDeploymentPaths() table {
	status := table{}
	for _, field := range []string{"observedGeneration", "replicas", "updatedReplicas", "readyReplicas",
		"availableReplicas", "unavailableReplicas", "terminatingReplicas", "collisionCount"} {
		status["status."+field] = number
	}
	status["status.conditions"] = list
	manifest := deploymentManifestPaths()
	delete(manifest, "status")
	return merge(manifest, liveMetadata(), prefixed("spec.template.spec.", podSpecDefaults()), status,
		table{
			"metadata.generation": number,
			"metadata.annotations.deployment.kubernetes.io/revision": matching(`^[0-9]+$`),
			"spec.revisionHistoryLimit":                              exact(10),
			"spec.progressDeadlineSeconds":                           exact(600),
		})
}

func livePodPaths() table {
	status := table{
		"status.containerStatuses":  oneContainerStatus,
		"status.observedGeneration": number,
		"status.phase":              text,
		"status.qosClass":           text,
		"status.startTime":          text,
		"status.hostIP":             text,
		"status.podIP":              text,
		"status.hostIPs":            list,
		"status.podIPs":             list,
		"status.conditions":         list,
	}
	return merge(liveMetadata(), prefixed("spec.", podSpecDefaults()), status, table{
		"apiVersion":                        exact("v1"),
		"kind":                              exact("Pod"),
		"metadata.name":                     matching("^" + Name + "-[a-z0-9]+-[a-z0-9]{5}$"),
		"metadata.generateName":             matching("^" + Name + "-[a-z0-9]+-$"),
		"metadata.namespace":                exact(Namespace),
		"metadata.generation":               number,
		"metadata.labels." + nameLabel:      exact(Name),
		"metadata.labels.pod-template-hash": matching(`^[a-z0-9]+$`),
		"metadata.ownerReferences":          replicaSetOwner,
		"spec.nodeName":                     text,
		"spec.priority":                     exact(0),
		"spec.preemptionPolicy":             exact("PreemptLowerPriority"),
		"spec.tolerations":                  defaultTolerations,
		"spec.containers[].resources":       exact(map[string]any{}),
	})
}

var requiredPodPaths = []string{"metadata.name", "metadata.namespace", "metadata.labels." + nameLabel, "metadata.ownerReferences"}

func serviceAccountPaths() table {
	return merge(liveMetadata(), table{"apiVersion": exact("v1"), "kind": exact("ServiceAccount")})
}

var indexPattern = regexp.MustCompile(`\[[0-9]+\]`)

func generalize(path string) string { return indexPattern.ReplaceAllString(path, "[]") }

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
