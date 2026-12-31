//go:build envtest

package apimatrix

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/pruning"
	"sigs.k8s.io/yaml"
)

const crdVersion = "v1alpha1"

// sample is one object from controller/config/samples with the CRD that serves its kind.
type sample struct {
	name   string
	object obj
	crd    *apiextensionsv1.CustomResourceDefinition
}

func (s sample) objectName() string {
	return metadataOf(s.object)["name"].(string)
}

func (s sample) objectNamespace() string {
	ns, _ := metadataOf(s.object)["namespace"].(string)
	return ns
}

func (s sample) collection() string {
	base := "/apis/" + s.crd.Spec.Group + "/" + crdVersion
	if ns := s.objectNamespace(); ns != "" {
		base += "/namespaces/" + ns
	}
	return base + "/" + s.crd.Spec.Names.Plural
}

func (s sample) path() string { return s.collection() + "/" + s.objectName() }

func metadataOf(o obj) obj {
	m, _ := o["metadata"].(map[string]any)
	return m
}

// loadCRDs reads every CRD file in dir, keyed by kind.
func loadCRDs(t *testing.T, dir string) map[string]*apiextensionsv1.CustomResourceDefinition {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	check(t, err)
	if len(files) == 0 {
		t.Fatalf("no CRD files in %s", dir)
	}
	crds := map[string]*apiextensionsv1.CustomResourceDefinition{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		check(t, err)
		crd := &apiextensionsv1.CustomResourceDefinition{}
		check(t, yaml.Unmarshal(data, crd))
		crds[crd.Spec.Names.Kind] = crd
	}
	return crds
}

// loadSamples reads every sample object and pairs it with the CRD for its kind.
func loadSamples(t *testing.T, crds map[string]*apiextensionsv1.CustomResourceDefinition) []sample {
	t.Helper()
	dir := filepath.Join(repoRoot(t), "controller", "config", "samples")
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	check(t, err)
	samples := []sample{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		check(t, err)
		object := obj{}
		check(t, yaml.Unmarshal(data, &object))
		kind, _ := object["kind"].(string)
		crd, ok := crds[kind]
		if !ok {
			t.Fatalf("sample %s: no CRD for kind %q", filepath.Base(file), kind)
		}
		name := strings.TrimSuffix(filepath.Base(file), ".yaml")
		samples = append(samples, sample{name: kind + "_" + name, object: object, crd: crd})
	}
	if len(samples) == 0 {
		t.Fatalf("no samples in %s", dir)
	}
	return samples
}

// structuralOf returns the structural schema the CRD serves for crdVersion.
func structuralOf(t *testing.T, crd *apiextensionsv1.CustomResourceDefinition) *structuralschema.Structural {
	t.Helper()
	for _, v := range crd.Spec.Versions {
		if v.Name != crdVersion {
			continue
		}
		internal := &apiextensions.JSONSchemaProps{}
		check(t, apiextensionsv1.Convert_v1_JSONSchemaProps_To_apiextensions_JSONSchemaProps(v.Schema.OpenAPIV3Schema, internal, nil))
		s, err := structuralschema.NewStructural(internal)
		check(t, err)
		return s
	}
	t.Fatalf("CRD %s serves no %s", crd.Name, crdVersion)
	return nil
}

// pruned applies the CRD's structural pruning to a copy of o and returns the copy and the
// removed field paths.
func pruned(t *testing.T, s *structuralschema.Structural, o obj) (obj, []string) {
	t.Helper()
	out := cloneObj(o)
	paths := pruning.PruneWithOptions(out, s, true, structuralschema.UnknownFieldPathOptions{TrackUnknownFieldPaths: true})
	sort.Strings(paths)
	return out, paths
}

// lostFields lists the paths present in want and absent or different in got.
func lostFields(want, got any, path string) []string {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return []string{path}
		}
		lost := []string{}
		for key, value := range w {
			child, present := g[key]
			if !present {
				lost = append(lost, path+"."+key)
				continue
			}
			lost = append(lost, lostFields(value, child, path+"."+key)...)
		}
		return lost
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return []string{path}
		}
		lost := []string{}
		for i := range w {
			lost = append(lost, lostFields(w[i], g[i], fmt.Sprintf("%s[%d]", path, i))...)
		}
		return lost
	default:
		if !reflect.DeepEqual(want, got) {
			return []string{path}
		}
		return []string{}
	}
}

// ensureNamespaces creates every namespace the samples live in.
func ensureNamespaces(t *testing.T, admin caller, samples []sample) {
	t.Helper()
	seen := map[string]bool{}
	for _, s := range samples {
		ns := s.objectNamespace()
		if ns == "" || seen[ns] {
			continue
		}
		seen[ns] = true
		r := admin("POST", "/api/v1/namespaces"+strictQuery, jsonType,
			obj{"apiVersion": "v1", "kind": "Namespace", "metadata": obj{"name": ns}})
		if r.Code != 201 {
			t.Fatalf("namespace %s: HTTP %d: %v", ns, r.Code, r.Body["message"])
		}
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	check(t, err)
	return data
}

func decode(t *testing.T, data []byte) obj {
	t.Helper()
	out := obj{}
	check(t, json.Unmarshal(data, &out))
	return out
}

func TestRoundTrip(t *testing.T) {
	for _, version := range matrixVersions {
		t.Run("v"+version, func(t *testing.T) {
			_, admin := startAPI(t, version)
			crds := loadCRDs(t, filepath.Join(repoRoot(t), "controller", "config", "crd", "bases"))
			samples := loadSamples(t, crds)
			ensureNamespaces(t, admin, samples)
			for _, s := range samples {
				t.Run(s.name, func(t *testing.T) {
					first := encode(t, s.object)
					second := encode(t, decode(t, first))
					if !bytes.Equal(first, second) {
						t.Fatalf("client encoding is not stable:\n%s\n%s", first, second)
					}

					_, removed := pruned(t, structuralOf(t, s.crd), s.object)
					if len(removed) != 0 {
						t.Fatalf("sample carries fields outside the CRD schema: %v", removed)
					}

					created := admin("POST", s.collection()+strictQuery, jsonType, s.object)
					if created.Code != 201 {
						t.Fatalf("create: HTTP %d: %v", created.Code, created.Body["message"])
					}
					got := admin("GET", s.path(), jsonType, nil)
					if got.Code != 200 {
						t.Fatalf("get: HTTP %d: %v", got.Code, got.Body["message"])
					}
					if lost := lostFields(s.object["spec"], got.Body["spec"], "spec"); len(lost) != 0 {
						t.Fatalf("stored object lost or changed fields: %v", lost)
					}
					stored := encode(t, got.Body)
					if again := encode(t, decode(t, stored)); !bytes.Equal(stored, again) {
						t.Fatalf("stored encoding is not stable:\n%s\n%s", stored, again)
					}
				})
			}
		})
	}
}
