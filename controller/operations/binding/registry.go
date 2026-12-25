// Package binding is the production-only construction point that binds immutable registry
// entries to concrete handlers. It is the only package importing both the operations
// metadata and the handlers package, which avoids an import cycle and hidden registration.
package binding

import (
	"fmt"
	"slices"

	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/operations"
	"github.com/dynatrace-oss/kimera/controller/operations/handlers"
	"github.com/dynatrace-oss/kimera/controller/operations/opoutwrite"
)

// Registry is the immutable constructed binding. After New returns, no mutation path
// exists: the factory table is copied, handlers are constructed once, and lookups are
// read-only against the closed embedded document.
type Registry struct {
	entries  map[string]operations.Entry
	handlers map[string]operations.Handler
	types    []string
}

// New validates exact correspondence between the embedded registry entries and the
// factory table — no missing, extra or duplicate registration — then constructs every
// handler once.
func New(client kubernetes.Interface, factories []handlers.Factory) (*Registry, error) {
	if client == nil {
		return nil, fmt.Errorf("binding construction requires a client")
	}
	document, err := operations.LoadEmbedded()
	if err != nil {
		return nil, fmt.Errorf("load embedded registry: %w", err)
	}
	seen := map[string]bool{}
	byType := map[string]handlers.Factory{}
	for _, factory := range factories {
		if factory.OperationType == "" || factory.New == nil {
			return nil, fmt.Errorf("factory table carries a malformed entry")
		}
		if seen[factory.OperationType] {
			return nil, fmt.Errorf("operation type %q is registered twice", factory.OperationType)
		}
		seen[factory.OperationType] = true
		byType[factory.OperationType] = factory
	}
	entries := map[string]operations.Entry{}
	handlersByType := map[string]operations.Handler{}
	types := []string{}
	for _, entry := range document.Entries {
		factory, ok := byType[entry.OperationType]
		if !ok {
			return nil, fmt.Errorf("registry entry %q has no handler binding", entry.OperationType)
		}
		delete(byType, entry.OperationType)
		entries[entry.OperationType] = entry
		handlersByType[entry.OperationType] = factory.New(client)
		types = append(types, entry.OperationType)
	}
	for extra := range byType {
		return nil, fmt.Errorf("handler registered for unregistered operation type %q", extra)
	}
	slices.Sort(types)
	return &Registry{entries: entries, handlers: handlersByType, types: types}, nil
}

// Handler resolves the constructed handler for one registered operation type.
func (r *Registry) Handler(operationType string) (operations.Handler, bool) {
	handler, ok := r.handlers[operationType]
	return handler, ok
}

// Entry resolves the immutable registry entry for one registered operation type.
func (r *Registry) Entry(operationType string) (operations.Entry, bool) {
	entry, ok := r.entries[operationType]
	return entry, ok
}

// OperationTypes returns the registered operation types sorted ascending.
func (r *Registry) OperationTypes() []string {
	return slices.Clone(r.types)
}

// Production is the immutable production construction value: the metadata catalog, the
// exact handler map and the output-backed evidence-evaluator factory, all derived from the
// same embedded registry bytes. It never imports runexec.
type Production struct {
	registry *Registry
	catalog  *operations.Document
}

// NewProduction constructs the production binding from the embedded registry and the
// explicit handler factory table.
func NewProduction(client kubernetes.Interface) (*Production, error) {
	registry, err := New(client, handlers.Table())
	if err != nil {
		return nil, err
	}
	document, err := operations.LoadEmbedded()
	if err != nil {
		return nil, fmt.Errorf("load production catalog: %w", err)
	}
	return &Production{registry: registry, catalog: document}, nil
}

// Catalog returns the immutable metadata catalog.
func (p *Production) Catalog() *operations.Document {
	return p.catalog
}

// Handler resolves the constructed handler for one registered operation type.
func (p *Production) Handler(operationType string) (operations.Handler, bool) {
	return p.registry.Handler(operationType)
}

// Entry resolves the immutable registry entry for one registered operation type.
func (p *Production) Entry(operationType string) (operations.Entry, bool) {
	return p.registry.Entry(operationType)
}

// OperationTypes returns the registered operation types sorted ascending.
func (p *Production) OperationTypes() []string {
	return p.registry.OperationTypes()
}

// NewEvidenceEvaluator is the output-backed evidence-evaluator factory.
func (p *Production) NewEvidenceEvaluator(reader client.Reader, operatorNamespace string) *opoutwrite.EvidenceEvaluator {
	return opoutwrite.NewEvidenceEvaluator(reader, operatorNamespace)
}
