package runexec

import (
	"context"
	"fmt"
	"sort"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

// ResidualObject is one run-labeled target-side object observed by the scanner.
type ResidualObject struct {
	Kind        string
	Namespace   string
	Name        string
	UID         string
	OperationID string
}

// ResidualScanner lists run-labeled objects for exactly the registry-declared owned object
// kinds. It contains no hard-coded kind list: revision-1 entries declare no target-side
// owned kinds, so a revision-1 scan is empty by construction.
type ResidualScanner struct {
	reader client.Reader
	kinds  []operations.OwnedObjectKind
}

// NewResidualScanner constructs the scanner from the owned object kinds of the bound plan
// entries. Shared kinds are deduplicated at construction.
func NewResidualScanner(reader client.Reader, entries []operations.Entry) *ResidualScanner {
	seen := map[string]bool{}
	kinds := []operations.OwnedObjectKind{}
	for _, entry := range entries {
		for _, kind := range entry.Observation.OwnedObjectKinds {
			key := kind.APIGroup + "/" + kind.Version + "/" + kind.Kind + "/" + kind.Resource + "/" + kind.Scope
			if seen[key] {
				continue
			}
			seen[key] = true
			kinds = append(kinds, kind)
		}
	}
	return &ResidualScanner{reader: reader, kinds: kinds}
}

// Scan lists run-labeled objects of every declared kind across the target namespaces.
// Namespace-scoped kinds list once per namespace; cluster-scoped kinds list once total.
func (s *ResidualScanner) Scan(ctx context.Context, namespaces []string, runUID string) ([]ResidualObject, error) {
	objects := []ResidualObject{}
	for _, kind := range s.kinds {
		group := kind.APIGroup
		if group == "core" {
			group = ""
		}
		gvk := schema.GroupVersionKind{Group: group, Version: kind.Version, Kind: kind.Kind}
		scopes := []string{""}
		if kind.Scope != "cluster" {
			scopes = namespaces
		}
		for _, namespace := range scopes {
			list := &unstructured.UnstructuredList{}
			list.SetGroupVersionKind(gvk)
			options := []client.ListOption{client.MatchingLabels{LabelRunID: runUID}}
			if namespace != "" {
				options = append(options, client.InNamespace(namespace))
			}
			if err := s.reader.List(ctx, list, options...); err != nil {
				return nil, fmt.Errorf("list run-labeled %s: %w", kind.Resource, err)
			}
			for _, item := range list.Items {
				objects = append(objects, ResidualObject{
					Kind:        kind.Kind,
					Namespace:   item.GetNamespace(),
					Name:        item.GetName(),
					UID:         string(item.GetUID()),
					OperationID: item.GetLabels()[LabelOperationID],
				})
			}
		}
	}
	sort.Slice(objects, func(i, j int) bool {
		return residualSortKey(objects[i]) < residualSortKey(objects[j])
	})
	return objects, nil
}

func residualSortKey(object ResidualObject) string {
	return object.Kind + "\x00" + object.Namespace + "\x00" + object.Name + "\x00" + object.UID + "\x00" + object.OperationID
}
