package runexec

import (
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/dynatrace-oss/kimera/controller/operations/binding"
)

// NewClosedRegistry adapts the exact production handler map into the closed executor
// registry. There is no empty production-registry shortcut: every immutable registry entry
// resolves to its adapted executor and nothing else resolves.
func NewClosedRegistry(production *binding.Production, c client.Client, operatorNamespace string) (*Registry, error) {
	if production == nil {
		return nil, fmt.Errorf("construct closed executor registry: production binding is nil")
	}
	executors := map[string]Executor{}
	for _, operationType := range production.OperationTypes() {
		entry, ok := production.Entry(operationType)
		if !ok {
			return nil, fmt.Errorf("construct closed executor registry: entry %q absent", operationType)
		}
		handler, ok := production.Handler(operationType)
		if !ok {
			return nil, fmt.Errorf("construct closed executor registry: handler %q absent", operationType)
		}
		adapter, err := NewOperationAdapter(entry, handler, c, operatorNamespace)
		if err != nil {
			return nil, fmt.Errorf("construct closed executor registry: %w", err)
		}
		executors[operationType] = adapter
	}
	return NewRegistry(executors)
}
