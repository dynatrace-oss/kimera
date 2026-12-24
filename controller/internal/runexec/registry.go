package runexec

import (
	"errors"
	"fmt"
)

var ErrUnknownOperationType = errors.New("operation type is not registered")

type Registry struct {
	executors map[string]Executor
}

func NewRegistry(entries map[string]Executor) (*Registry, error) {
	copied := make(map[string]Executor, len(entries))
	for operationType, executor := range entries {
		if operationType == "" || executor == nil {
			return nil, fmt.Errorf("construct executor registry: invalid entry")
		}
		copied[operationType] = executor
	}
	return &Registry{executors: copied}, nil
}

func ProductionRegistry() *Registry {
	return &Registry{executors: map[string]Executor{}}
}

func (r *Registry) Resolve(operationType string) (Executor, error) {
	executor, ok := r.executors[operationType]
	if !ok {
		return nil, fmt.Errorf("resolve operation type: %w", ErrUnknownOperationType)
	}
	return executor, nil
}

func (r *Registry) Registered(operationType string) bool {
	_, ok := r.executors[operationType]
	return ok
}
