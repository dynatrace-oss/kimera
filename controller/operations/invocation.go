package operations

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
)

var lowercaseUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// NamespaceIdentity is live pinned namespace identity supplied by the reconciler.
type NamespaceIdentity struct {
	Name string
	UID  string
}

// WorkloadIdentity is live pinned workload identity supplied by the reconciler.
type WorkloadIdentity struct {
	Namespace string
	Kind      string
	Name      string
	UID       string
}

// CanonicalTarget is the exact target identity embedded in the invocation digest.
type CanonicalTarget struct {
	Kind         string `json:"kind"`
	Name         string `json:"name,omitempty"`
	UID          string `json:"uid,omitempty"`
	Namespace    string `json:"namespace,omitempty"`
	NamespaceUID string `json:"namespace_uid,omitempty"`
	WorkloadKind string `json:"workload_kind,omitempty"`
}

// ValidateTarget validates registry-v1 singular target scope and returns canonical identity.
func ValidateTarget(entry Entry, namespaces []NamespaceIdentity, workloads []WorkloadIdentity) (CanonicalTarget, error) {
	switch entry.Target.Kind {
	case TargetNamespace:
		if len(namespaces) != 1 || len(workloads) != 0 {
			return CanonicalTarget{}, fmt.Errorf("namespace operation requires exactly one namespace and no workloads: %w", ErrInvalid)
		}
		if err := validateNamespaceIdentity(namespaces[0]); err != nil {
			return CanonicalTarget{}, err
		}
		return CanonicalTarget{Kind: TargetNamespace, Name: namespaces[0].Name, UID: namespaces[0].UID}, nil
	case TargetWorkload:
		if len(namespaces) != 1 || len(workloads) != 1 {
			return CanonicalTarget{}, fmt.Errorf("workload operation requires exactly one namespace and one workload: %w", ErrInvalid)
		}
		if err := validateNamespaceIdentity(namespaces[0]); err != nil {
			return CanonicalTarget{}, err
		}
		workload := workloads[0]
		if workload.Namespace != namespaces[0].Name || workload.Kind == "" || workload.Name == "" || !lowercaseUUID.MatchString(workload.UID) {
			return CanonicalTarget{}, fmt.Errorf("workload identity is malformed or outside the target namespace: %w", ErrInvalid)
		}
		if !slices.Contains(entry.Target.WorkloadKinds, workload.Kind) {
			return CanonicalTarget{}, fmt.Errorf("workload kind %q is outside the registry entry: %w", workload.Kind, ErrInvalid)
		}
		return CanonicalTarget{
			Kind:         TargetWorkload,
			Namespace:    namespaces[0].Name,
			NamespaceUID: namespaces[0].UID,
			WorkloadKind: workload.Kind,
			Name:         workload.Name,
			UID:          workload.UID,
		}, nil
	case TargetCluster, TargetNone:
		return CanonicalTarget{}, fmt.Errorf("target kind %q is not executable in registry v1: %w", entry.Target.Kind, ErrInvalid)
	default:
		return CanonicalTarget{}, fmt.Errorf("unknown target kind %q: %w", entry.Target.Kind, ErrInvalid)
	}
}

func validateNamespaceIdentity(namespace NamespaceIdentity) error {
	if namespace.Name == "" || !lowercaseUUID.MatchString(namespace.UID) {
		return fmt.Errorf("namespace identity lacks a name or lowercase UUID: %w", ErrInvalid)
	}
	return nil
}

// InvocationDigest computes the semantic content digest of one typed operation invocation.
func InvocationDigest(operationType string, parameters map[string]any, target CanonicalTarget) (string, error) {
	if !lowerSnake.MatchString(operationType) {
		return "", fmt.Errorf("operation type %q is not lower snake case: %w", operationType, ErrInvalid)
	}
	canonicalParameters, err := canonicalParameterMap(parameters)
	if err != nil {
		return "", err
	}
	targetDocument, err := invocationTargetDocument(target)
	if err != nil {
		return "", err
	}
	document := map[string]any{
		"version":          "operation-invocation/v1",
		"registry_version": RegistryVersion,
		"operation_type":   operationType,
		"parameters":       canonicalParameters,
		"target":           targetDocument,
	}
	canonical, err := canonicalJSON(document)
	if err != nil {
		return "", fmt.Errorf("canonicalize invocation document: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func invocationTargetDocument(target CanonicalTarget) (map[string]any, error) {
	switch target.Kind {
	case TargetNamespace:
		if target.Name == "" || !lowercaseUUID.MatchString(target.UID) {
			return nil, fmt.Errorf("namespace target identity is malformed: %w", ErrInvalid)
		}
		return map[string]any{"kind": "namespace", "name": target.Name, "uid": target.UID}, nil
	case TargetWorkload:
		if target.Namespace == "" || !lowercaseUUID.MatchString(target.NamespaceUID) || target.WorkloadKind == "" || target.Name == "" || !lowercaseUUID.MatchString(target.UID) {
			return nil, fmt.Errorf("workload target identity is malformed: %w", ErrInvalid)
		}
		return map[string]any{
			"kind":          "workload",
			"namespace":     target.Namespace,
			"namespace_uid": target.NamespaceUID,
			"workload_kind": target.WorkloadKind,
			"name":          target.Name,
			"uid":           target.UID,
		}, nil
	case TargetCluster:
		if !lowercaseUUID.MatchString(target.UID) {
			return nil, fmt.Errorf("cluster target identity is malformed: %w", ErrInvalid)
		}
		return map[string]any{"kind": "cluster", "uid": target.UID}, nil
	case TargetNone:
		return map[string]any{"kind": "none"}, nil
	default:
		return nil, fmt.Errorf("unknown canonical target kind %q: %w", target.Kind, ErrInvalid)
	}
}

func canonicalParameterMap(parameters map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(parameters))
	for name, value := range parameters {
		if !lowerSnake.MatchString(name) {
			return nil, fmt.Errorf("canonical parameter name %q is invalid: %w", name, ErrInvalid)
		}
		canonical, err := validateCanonicalValue(value)
		if err != nil {
			return nil, fmt.Errorf("canonical parameter %q: %w", name, err)
		}
		out[name] = canonical
	}
	return out, nil
}

func validateCanonicalValue(value any) (any, error) {
	switch typed := value.(type) {
	case bool, string:
		return typed, nil
	case int64:
		if typed < MinSafeInteger || typed > MaxSafeInteger {
			return nil, fmt.Errorf("integer outside RFC 8785 safe range: %w", ErrInvalid)
		}
		return typed, nil
	case []string:
		out := append([]string(nil), typed...)
		slices.Sort(out)
		for index, item := range out {
			if index > 0 && out[index-1] == item {
				return nil, fmt.Errorf("canonical set contains duplicate item %q: %w", item, ErrInvalid)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported canonical typed value %T: %w", value, ErrInvalid)
	}
}

func canonicalJSON(document any) ([]byte, error) {
	encoded, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("encode canonical document: %w", err)
	}
	canonical := jsontext.Value(append([]byte(nil), encoded...))
	if err := canonical.Canonicalize(); err != nil {
		return nil, fmt.Errorf("canonicalize JSON: %w", errorsJoinInvalid(err))
	}
	return append([]byte(nil), canonical...), nil
}

// PlanStepTarget is the positional receipt target shape. Namespace UIDs are deliberately absent.
type PlanStepTarget struct {
	Namespaces []PlanStepNamespace `json:"namespaces"`
}

type PlanStepNamespace struct {
	Name      string             `json:"name"`
	Workloads []PlanStepWorkload `json:"workloads"`
}

type PlanStepWorkload struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// PlanStepDigest computes the positional receipt digest of one bound plan step.
func PlanStepDigest(ordinal int, operationType string, parameters map[string]any, target PlanStepTarget) (string, error) {
	if ordinal < 0 {
		return "", fmt.Errorf("negative plan ordinal: %w", ErrInvalid)
	}
	if !lowerSnake.MatchString(operationType) {
		return "", fmt.Errorf("operation type %q is not lower snake case: %w", operationType, ErrInvalid)
	}
	canonicalParameters, err := canonicalParameterMap(parameters)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(canonicalParameters))
	for name := range canonicalParameters {
		names = append(names, name)
	}
	slices.Sort(names)
	parameterRows := make([]map[string]any, 0, len(names))
	for _, name := range names {
		parameterRows = append(parameterRows, map[string]any{"name": name, "value": canonicalParameters[name]})
	}
	namespaces := append([]PlanStepNamespace(nil), target.Namespaces...)
	slices.SortFunc(namespaces, func(left, right PlanStepNamespace) int {
		switch {
		case left.Name < right.Name:
			return -1
		case left.Name > right.Name:
			return 1
		default:
			return 0
		}
	})
	namespaceRows := make([]map[string]any, 0, len(namespaces))
	for _, namespace := range namespaces {
		if namespace.Name == "" {
			return "", fmt.Errorf("plan-step namespace lacks a name: %w", ErrInvalid)
		}
		workloads := append([]PlanStepWorkload(nil), namespace.Workloads...)
		slices.SortFunc(workloads, func(left, right PlanStepWorkload) int {
			switch {
			case left.UID < right.UID:
				return -1
			case left.UID > right.UID:
				return 1
			default:
				return 0
			}
		})
		workloadRows := make([]map[string]any, 0, len(workloads))
		for _, workload := range workloads {
			if workload.Kind == "" || workload.Name == "" || workload.UID == "" {
				return "", fmt.Errorf("plan-step workload lacks kind, name or UID: %w", ErrInvalid)
			}
			workloadRows = append(workloadRows, map[string]any{"kind": workload.Kind, "name": workload.Name, "uid": workload.UID})
		}
		namespaceRows = append(namespaceRows, map[string]any{"name": namespace.Name, "workloads": workloadRows})
	}
	document := map[string]any{
		"version":        "plan-step/v1",
		"ordinal":        ordinal,
		"operation_type": operationType,
		"parameters":     parameterRows,
		"target":         map[string]any{"namespaces": namespaceRows},
	}
	canonical, err := canonicalJSON(document)
	if err != nil {
		return "", fmt.Errorf("canonicalize plan-step document: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
