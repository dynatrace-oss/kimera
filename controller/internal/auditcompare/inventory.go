package auditcompare

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	yamlv3 "go.yaml.in/yaml/v3"
	"sigs.k8s.io/yaml"
)

const (
	admissionAPIVersion = "admissionregistration.k8s.io/v1"
	policyKind          = "ValidatingAdmissionPolicy"
	bindingKind         = "ValidatingAdmissionPolicyBinding"
	denyAction          = "Deny"
)

// InventoryEntry is one policy with its single Deny binding.
type InventoryEntry struct {
	PolicyName        string   `json:"policyName"`
	BindingName       string   `json:"bindingName"`
	ValidationActions []string `json:"validationActions"`
	PolicyDigest      string   `json:"policyDigest"`
	BindingDigest     string   `json:"bindingDigest"`
}

// CausePrefix is the policy-identifying prefix of the apiserver denial cause.
func (e InventoryEntry) CausePrefix() string {
	return fmt.Sprintf("%s '%s' with binding '%s' denied request: ", policyKind, e.PolicyName, e.BindingName)
}

// Inventory is the admission inventory of state.json.
type Inventory struct {
	Entries []InventoryEntry `json:"admissionInventory"`
	Digest  string           `json:"admissionInventoryDigest"`
}

func (inv Inventory) covers(cause string) bool {
	return slices.ContainsFunc(inv.Entries, func(e InventoryEntry) bool {
		return len(cause) >= len(e.CausePrefix()) && cause[:len(e.CausePrefix())] == e.CausePrefix()
	})
}

// CanonicalYAML decodes exactly one YAML document into the canonical JSON data model.
func CanonicalYAML(raw []byte) (map[string]any, error) {
	decoder := yamlv3.NewDecoder(bytes.NewReader(raw))
	var node, extra yamlv3.Node
	if err := decoder.Decode(&node); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("more than one yaml document")
	}
	if err := checkNode(&node); err != nil {
		return nil, err
	}
	converted, err := yaml.YAMLToJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("convert yaml: %w", err)
	}
	jsonDecoder := json.NewDecoder(bytes.NewReader(converted))
	jsonDecoder.UseNumber()
	var object map[string]any
	if err := jsonDecoder.Decode(&object); err != nil {
		return nil, fmt.Errorf("decode document: %w", err)
	}
	return object, nil
}

func checkNode(node *yamlv3.Node) error {
	if node.Kind == yamlv3.AliasNode {
		return fmt.Errorf("line %d: yaml alias", node.Line)
	}
	if node.Kind == yamlv3.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			switch {
			case key.Kind != yamlv3.ScalarNode:
				return fmt.Errorf("line %d: non-scalar mapping key", key.Line)
			case key.Value == "<<":
				return fmt.Errorf("line %d: yaml merge key", key.Line)
			case seen[key.Value]:
				return fmt.Errorf("line %d: duplicate key %q", key.Line, key.Value)
			}
			seen[key.Value] = true
		}
	}
	for _, child := range node.Content {
		if err := checkNode(child); err != nil {
			return err
		}
	}
	return nil
}

type admissionDocument struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		PolicyName        string   `json:"policyName"`
		ValidationActions []string `json:"validationActions"`
	} `json:"spec"`
	digest string
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func readAdmissionDocument(path string) (admissionDocument, error) {
	var document admissionDocument
	raw, err := os.ReadFile(path)
	if err != nil {
		return document, fmt.Errorf("read %s: %w", path, err)
	}
	object, err := CanonicalYAML(raw)
	if err != nil {
		return document, fmt.Errorf("%s: %w", path, err)
	}
	compact, err := json.Marshal(object)
	if err != nil {
		return document, fmt.Errorf("%s: encode: %w", path, err)
	}
	if err := json.Unmarshal(compact, &document); err != nil {
		return document, fmt.Errorf("%s: decode: %w", path, err)
	}
	if document.APIVersion != admissionAPIVersion || document.Metadata.Name == "" {
		return document, fmt.Errorf("%s: apiVersion %q or empty name", path, document.APIVersion)
	}
	document.digest = sha256Hex(compact)
	return document, nil
}

// ParseAdmissionInventory pairs every policy of dir/*.yaml with its single Deny binding.
// Any other document, binding action or unpaired object fails the parse.
func ParseAdmissionInventory(dir string) (Inventory, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return Inventory{}, fmt.Errorf("list %s: %w", dir, err)
	}
	policies := map[string]admissionDocument{}
	bindings := map[string]admissionDocument{}
	for _, path := range paths {
		document, err := readAdmissionDocument(path)
		if err != nil {
			return Inventory{}, err
		}
		target := policies
		switch document.Kind {
		case policyKind:
		case bindingKind:
			target = bindings
			if !slices.Contains(document.Spec.ValidationActions, denyAction) {
				return Inventory{}, fmt.Errorf("%s: binding without %s action", path, denyAction)
			}
		default:
			return Inventory{}, fmt.Errorf("%s: unexpected kind %q", path, document.Kind)
		}
		if _, ok := target[document.Metadata.Name]; ok {
			return Inventory{}, fmt.Errorf("%s: duplicate %s %q", path, document.Kind, document.Metadata.Name)
		}
		target[document.Metadata.Name] = document
	}
	if len(policies) == 0 {
		return Inventory{}, fmt.Errorf("%s: no admission policy", dir)
	}
	return pairInventory(policies, bindings)
}

func pairInventory(policies, bindings map[string]admissionDocument) (Inventory, error) {
	paired := map[string]admissionDocument{}
	for name, binding := range bindings {
		policy := binding.Spec.PolicyName
		if _, ok := policies[policy]; !ok {
			return Inventory{}, fmt.Errorf("binding %q references unknown policy %q", name, policy)
		}
		if _, ok := paired[policy]; ok {
			return Inventory{}, fmt.Errorf("policy %q has more than one Deny binding", policy)
		}
		paired[policy] = binding
	}
	type encoded struct {
		data  []byte
		entry InventoryEntry
	}
	sorted := []encoded{}
	for name, policy := range policies {
		binding, ok := paired[name]
		if !ok {
			return Inventory{}, fmt.Errorf("policy %q has no Deny binding", name)
		}
		entry := InventoryEntry{
			PolicyName: name, BindingName: binding.Metadata.Name, ValidationActions: binding.Spec.ValidationActions,
			PolicyDigest: policy.digest, BindingDigest: binding.digest,
		}
		// A map, so that key order never depends on the struct declaration.
		data, err := json.Marshal(map[string]any{
			"policyName": entry.PolicyName, "bindingName": entry.BindingName, "validationActions": entry.ValidationActions,
			"policyDigest": entry.PolicyDigest, "bindingDigest": entry.BindingDigest,
		})
		if err != nil {
			return Inventory{}, fmt.Errorf("encode entry %q: %w", name, err)
		}
		sorted = append(sorted, encoded{data, entry})
	}
	slices.SortFunc(sorted, func(a, b encoded) int { return bytes.Compare(a.data, b.data) })
	inventory := Inventory{}
	list := []json.RawMessage{}
	for _, e := range sorted {
		inventory.Entries = append(inventory.Entries, e.entry)
		list = append(list, e.data)
	}
	data, err := json.Marshal(list)
	if err != nil {
		return Inventory{}, fmt.Errorf("encode inventory: %w", err)
	}
	inventory.Digest = sha256Hex(data)
	return inventory, nil
}
