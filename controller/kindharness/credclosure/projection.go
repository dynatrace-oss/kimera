package credclosure

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"
)

const (
	schemaVersion   = "kimera-kindharness/operator-deployment-credential/v1"
	dockerfilePath  = "controller/kindharness/image/Dockerfile.operator"
	imageReference  = "harness-local"
	kubeSystemToken = "{kube-system-uid}"
	unguardToken    = "{unguard-uid}"
	absent          = "absent"
)

// ImageMode records how the operator image was obtained.
type ImageMode string

// Image modes. ExternalUnproven is invalid as captured-log comparison or measurement evidence.
const (
	HarnessBuild     ImageMode = "harness-build"
	ExternalUnproven ImageMode = "external-unproven"
)

// Build is the image input; Dockerfile is read only in HarnessBuild mode.
type Build struct {
	Mode       ImageMode
	Dockerfile []byte
}

var dockerInstructions = []string{
	"FROM scratch",
	"COPY " + binaryPath + " " + binaryPath,
	"USER 65532",
	`ENTRYPOINT ["` + binaryPath + `"]`,
}

func imageBuildClosure(b Build) (map[string]any, error) {
	switch b.Mode {
	case ExternalUnproven:
		return map[string]any{"mode": b.Mode}, nil
	case HarnessBuild:
	default:
		return nil, fmt.Errorf("unknown image mode %q", b.Mode)
	}
	instructions := []string{}
	for _, line := range strings.Split(string(b.Dockerfile), "\n") {
		// Comments are rejected because parser directives hide in them.
		if line != "" {
			instructions = append(instructions, line)
		}
	}
	if !slices.Equal(instructions, dockerInstructions) {
		return nil, fmt.Errorf("check Dockerfile: want exactly %q, got %q", dockerInstructions, instructions)
	}
	sum := sha256.Sum256(b.Dockerfile)
	return map[string]any{
		"mode":                   b.Mode,
		"dockerfilePath":         dockerfilePath,
		"dockerfileSHA256":       hex.EncodeToString(sum[:]),
		"base":                   "scratch",
		"copiedEntries":          []string{binaryPath},
		"imageEnvironmentKeys":   []string{},
		"numericUser":            65532,
		"entrypoint":             []string{binaryPath},
		"additionalInstructions": 0,
	}, nil
}

// walker records the modeled paths of one unstructured object while it is projected.
type walker struct {
	modeled map[string]bool // true: consumed whole, false: container to descend into
	err     error
}

type node struct {
	w    *walker
	path string
	m    map[string]any
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// take consumes a field whole and returns its value, or fallback when absent or null.
func (n node) take(key string, fallback any) any {
	v, ok := n.m[key]
	if !ok {
		return fallback
	}
	n.w.modeled[join(n.path, key)] = true
	if v == nil {
		return fallback
	}
	return v
}

func (n node) child(path string, v any) node {
	m, ok := v.(map[string]any)
	if !ok && v != nil {
		n.w.err = errors.Join(n.w.err, fmt.Errorf("field %s is not an object", path))
	}
	return node{w: n.w, path: path, m: m}
}

func (n node) object(key string) node {
	path := join(n.path, key)
	if _, ok := n.m[key]; ok {
		n.w.modeled[path] = false
	}
	return n.child(path, n.m[key])
}

func (n node) list(key string) []node {
	path := join(n.path, key)
	v, ok := n.m[key]
	if !ok {
		return nil
	}
	n.w.modeled[path] = false
	items, isList := v.([]any)
	if !isList && v != nil {
		n.w.err = errors.Join(n.w.err, fmt.Errorf("field %s is not a list", path))
	}
	out := make([]node, 0, len(items))
	for i, item := range items {
		itemPath := path + "[" + strconv.Itoa(i) + "]"
		n.w.modeled[itemPath] = false
		out = append(out, n.child(itemPath, item))
	}
	return out
}

// unmodeled fails on every path that is neither modeled nor allowed with a valid value.
func (w *walker) unmodeled(path string, v any, allowed table) error {
	consumed, known := w.modeled[path]
	if consumed {
		return nil
	}
	if r := allowed[generalize(path)]; r != nil {
		if !r(v) {
			return fmt.Errorf("field %s: value not allowed", path)
		}
		return nil
	}
	var errs []error
	switch t := v.(type) {
	case map[string]any:
		for _, key := range sortedKeys(t) {
			errs = append(errs, w.unmodeled(join(path, key), t[key], allowed))
		}
		if len(t) > 0 || known || path == "" {
			return errors.Join(errs...)
		}
	case []any:
		for i, item := range t {
			errs = append(errs, w.unmodeled(path+"["+strconv.Itoa(i)+"]", item, allowed))
		}
		if len(t) > 0 || known {
			return errors.Join(errs...)
		}
	}
	return fmt.Errorf("unmodeled field %s", path)
}

func present(object map[string]any, paths []string) error {
	for _, path := range paths {
		// Label keys contain dots, so they are one segment.
		parts := strings.Split(path, ".")
		if label, ok := strings.CutPrefix(path, "metadata.labels."); ok {
			parts = []string{"metadata", "labels", label}
		}
		var v any = object
		for _, part := range parts {
			m, _ := v.(map[string]any)
			v = m[part]
		}
		if v == nil {
			return fmt.Errorf("required field %s is absent", path)
		}
	}
	return nil
}

func items(n node) []any {
	out := []any{}
	for _, item := range n.list("items") {
		out = append(out, map[string]any{"key": item.take("key", ""), "path": item.take("path", "")})
	}
	return out
}

func projectVolume(v node) map[string]any {
	out := map[string]any{"name": v.take("name", "")}
	if _, ok := v.m["configMap"]; ok {
		c := v.object("configMap")
		out["configMap"] = map[string]any{"name": c.take("name", ""), "defaultMode": c.take("defaultMode", absent),
			"items": items(c), "optional": c.take("optional", absent)}
	}
	if _, ok := v.m["projected"]; ok {
		p := v.object("projected")
		sources := []any{}
		for _, s := range p.list("sources") {
			source := map[string]any{}
			if _, ok := s.m["serviceAccountToken"]; ok {
				t := s.object("serviceAccountToken")
				source["serviceAccountToken"] = map[string]any{"path": t.take("path", ""),
					"expirationSeconds": t.take("expirationSeconds", absent), "audience": t.take("audience", absent)}
			}
			if _, ok := s.m["configMap"]; ok {
				c := s.object("configMap")
				source["configMap"] = map[string]any{"name": c.take("name", ""), "items": items(c),
					"optional": c.take("optional", absent)}
			}
			sources = append(sources, source)
		}
		out["projected"] = map[string]any{"defaultMode": p.take("defaultMode", absent), "sources": sources}
	}
	return out
}

func projectEnvironment(c node, p Params) map[string]any {
	symbolic := map[string][2]string{
		"KIMERA_CLUSTER_UID":        {p.KubeSystemUID, kubeSystemToken},
		"KIMERA_MANAGED_NAMESPACES": {managedNamespace + "=" + p.UnguardUID, managedNamespace + "=" + unguardToken},
	}
	type entry struct {
		Name  any `json:"name"`
		Value any `json:"value"`
	}
	entries := []entry{}
	for _, e := range c.list("env") {
		name, value := e.take("name", ""), e.take("value", "")
		key, _ := name.(string)
		if s, ok := symbolic[key]; ok {
			// A stale runtime value must never equal the symbolic marker.
			if value == s[0] {
				value = s[1]
			} else {
				value = "mismatch"
			}
		}
		entries = append(entries, entry{Name: name, Value: value})
	}
	slices.SortStableFunc(entries, func(a, b entry) int { return strings.Compare(fmt.Sprint(a.Name), fmt.Sprint(b.Name)) })
	allowlist := []string{}
	for _, e := range environment("", "") {
		allowlist = append(allowlist, e.Name)
	}
	return map[string]any{"allowlist": allowlist, "entries": entries}
}

func projectContainer(c node, p Params) map[string]any {
	security := c.object("securityContext")
	capabilities := security.object("capabilities")
	mounts := []any{}
	for _, m := range c.list("volumeMounts") {
		mounts = append(mounts, map[string]any{"name": m.take("name", ""), "mountPath": m.take("mountPath", ""),
			"readOnly": m.take("readOnly", false), "subPath": m.take("subPath", ""),
			"subPathExpr": m.take("subPathExpr", ""), "mountPropagation": m.take("mountPropagation", absent)})
	}
	image := c.take("image", "")
	if image == p.Image && p.Image != "" {
		image = imageReference
	}
	presence := func(key string) any {
		if c.take(key, nil) == nil {
			return absent
		}
		return "present"
	}
	return map[string]any{
		"container": map[string]any{
			"name":                     c.take("name", ""),
			"imageReference":           image,
			"imagePullPolicy":          c.take("imagePullPolicy", ""),
			"command":                  c.take("command", []any{}),
			"args":                     c.take("args", []any{}), // the API omits an empty list
			"readOnlyRootFilesystem":   security.take("readOnlyRootFilesystem", absent),
			"allowPrivilegeEscalation": security.take("allowPrivilegeEscalation", absent),
			"capabilitiesDrop":         capabilities.take("drop", []any{}),
			"capabilitiesAdd":          capabilities.take("add", []any{}),
			"envFrom":                  c.take("envFrom", []any{}),
			"lifecycle":                presence("lifecycle"),
			"startupProbe":             presence("startupProbe"),
			"readinessProbe":           presence("readinessProbe"),
			"livenessProbe":            presence("livenessProbe"),
		},
		"environment":  projectEnvironment(c, p),
		"volumeMounts": mounts,
	}
}

// encode writes canonical JSON: sorted object keys, no HTML escaping, no trailing newline.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("encode canonical JSON: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func sameJSON(a, b any) bool {
	left, errA := encode(a)
	right, errB := encode(b)
	return errA == nil && errB == nil && bytes.Equal(left, right)
}

type source struct {
	object   map[string]any
	specPath []string
	allowed  table
	required []string
}

// project walks one workload object and the ServiceAccount into the canonical encoding.
func project(src source, serviceAccount map[string]any, p Params, b Build) ([]byte, error) {
	closure, err := imageBuildClosure(b)
	if err != nil {
		return nil, fmt.Errorf("close image build: %w", err)
	}
	w := &walker{modeled: map[string]bool{}}
	spec := node{w: w, m: src.object}
	for _, key := range src.specPath {
		spec = spec.object(key)
	}
	saWalker := &walker{modeled: map[string]bool{}}
	sa := node{w: saWalker, m: serviceAccount}
	meta := sa.object("metadata")

	containers := spec.list("containers")
	container := node{w: w, m: map[string]any{}}
	if len(containers) > 0 {
		container = containers[0] // further containers stay unmodeled and fail
	}
	out := projectContainer(container, p)
	volumes := []any{}
	for _, v := range spec.list("volumes") {
		volumes = append(volumes, projectVolume(v))
	}
	automount := spec.take("automountServiceAccountToken", absent)
	pullSecrets := spec.take("imagePullSecrets", []any{})
	security := spec.object("securityContext")
	seccomp := security.object("seccompProfile")
	optional := func(key string) any { return spec.take(key, absent) }
	out["schemaVersion"] = schemaVersion
	out["serviceAccount"] = map[string]any{
		"name":                         meta.take("name", ""),
		"namespace":                    meta.take("namespace", ""),
		"podServiceAccountName":        spec.take("serviceAccountName", ""),
		"podAutomountToken":            automount,
		"objectAutomountKey":           sa.take("automountServiceAccountToken", absent),
		"objectSecretReferences":       sa.take("secrets", []any{}),
		"objectImagePullSecretEntries": sa.take("imagePullSecrets", []any{}),
	}
	out["pod"] = map[string]any{
		"enableServiceLinks":           spec.take("enableServiceLinks", absent),
		"imagePullSecrets":             pullSecrets,
		"automountServiceAccountToken": automount,
		"applicationContainers":        len(containers),
		"initContainers":               len(spec.list("initContainers")),
		"ephemeralContainers":          len(spec.list("ephemeralContainers")),
		"shareProcessNamespace":        optional("shareProcessNamespace"),
		"hostNetwork":                  optional("hostNetwork"),
		"hostPID":                      optional("hostPID"),
		"hostIPC":                      optional("hostIPC"),
		"securityContext": map[string]any{"runAsNonRoot": security.take("runAsNonRoot", absent),
			"seccompProfile": map[string]any{"type": seccomp.take("type", absent)}},
	}
	out["imageBuildClosure"] = closure
	out["volumes"] = volumes
	out["systemEnvironmentKeys"] = systemKeys()

	if err := errors.Join(w.err, saWalker.err, present(src.object, src.required),
		w.unmodeled("", src.object, src.allowed), saWalker.unmodeled("", serviceAccount, serviceAccountPaths())); err != nil {
		return nil, err
	}
	return encode(out)
}

var templatePath = []string{"spec", "template", "spec"}

// ProjectDesired encodes the desired Deployment; values are recorded as found.
func ProjectDesired(deployment, serviceAccount map[string]any, p Params, b Build) ([]byte, error) {
	out, err := project(source{deployment, templatePath, deploymentManifestPaths(), requiredManifestPaths}, serviceAccount, p, b)
	if err != nil {
		return nil, fmt.Errorf("project desired Deployment: %w", err)
	}
	return out, nil
}

// ProjectLiveDeployment encodes the live Deployment pod template.
func ProjectLiveDeployment(deployment, serviceAccount map[string]any, p Params, b Build) ([]byte, error) {
	out, err := project(source{deployment, templatePath, liveDeploymentPaths(), requiredManifestPaths}, serviceAccount, p, b)
	if err != nil {
		return nil, fmt.Errorf("project live Deployment: %w", err)
	}
	return out, nil
}

// ProjectLivePod encodes one live operator Pod.
func ProjectLivePod(pod, serviceAccount map[string]any, p Params, b Build) ([]byte, error) {
	out, err := project(source{pod, []string{"spec"}, livePodPaths(), requiredPodPaths}, serviceAccount, p, b)
	if err != nil {
		return nil, fmt.Errorf("project live Pod: %w", err)
	}
	return out, nil
}

// StaticProjection is the cluster-independent encoding of the pinned manifest.
func StaticProjection(b Build) ([]byte, error) {
	p := Params{Image: "image", KubeSystemUID: "kube-system", UnguardUID: "unguard"}
	deployment, err := runtime.DefaultUnstructuredConverter.ToUnstructured(Manifest(p))
	if err != nil {
		return nil, fmt.Errorf("convert manifest: %w", err)
	}
	account := map[string]any{"metadata": map[string]any{"name": ServiceAccountName, "namespace": Namespace}}
	return ProjectDesired(deployment, account, p, b)
}

// VerifyLive requires all live and desired projections to equal the static encoding.
func VerifyLive(desired, liveDeployment, livePod, liveServiceAccount map[string]any, p Params, b Build) ([]byte, error) {
	want, err := StaticProjection(b)
	if err != nil {
		return nil, err
	}
	for _, step := range []struct {
		name    string
		object  map[string]any
		project func(_, _ map[string]any, _ Params, _ Build) ([]byte, error)
	}{
		{"desired Deployment", desired, ProjectDesired},
		{"live Deployment", liveDeployment, ProjectLiveDeployment},
		{"live Pod", livePod, ProjectLivePod},
	} {
		got, err := step.project(step.object, liveServiceAccount, p, b)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(got, want) {
			return nil, fmt.Errorf("%s: credential projection differs in %s", step.name, differingKeys(got, want))
		}
	}
	return want, nil
}

// differingKeys names top-level keys only, so no observed value reaches an error.
func differingKeys(got, want []byte) string {
	var a, b map[string]json.RawMessage
	if err := errors.Join(json.Unmarshal(got, &a), json.Unmarshal(want, &b)); err != nil {
		return "unreadable encoding"
	}
	keys := []string{}
	for _, key := range sortedKeys(b) {
		if !bytes.Equal(a[key], b[key]) {
			keys = append(keys, key)
		}
	}
	return strings.Join(keys, ",")
}
