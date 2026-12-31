package settle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"reflect"
	"strconv"
)

type canonicalJSONNumber string

func normalizeCanonicalJSON(value any) (any, error) {
	switch typed := value.(type) {
	case json.Number:
		rat, ok := new(big.Rat).SetString(typed.String())
		if !ok {
			return nil, fmt.Errorf("JSON number %q is not exact decimal", typed.String())
		}
		return canonicalJSONNumber(rat.RatString()), nil
	case float64:
		rat, ok := new(big.Rat).SetString(strconv.FormatFloat(typed, 'g', -1, 64))
		if !ok {
			return nil, fmt.Errorf("JSON number %v is not exact decimal", typed)
		}
		return canonicalJSONNumber(rat.RatString()), nil
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, member := range typed {
			normalized, err := normalizeCanonicalJSON(member)
			if err != nil {
				return nil, err
			}
			out[key] = normalized
		}
		return out, nil
	case []any:
		out := make([]any, len(typed))
		for index, member := range typed {
			normalized, err := normalizeCanonicalJSON(member)
			if err != nil {
				return nil, err
			}
			out[index] = normalized
		}
		return out, nil
	default:
		return value, nil
	}
}

// CanonicalJSONValue projects one JSON-marshalable value into the exact-decimal semantic model.
func CanonicalJSONValue(value any) (any, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode canonical JSON: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode canonical JSON: %w", err)
	}
	return normalizeCanonicalJSON(decoded)
}

// CanonicalJSONEqual compares object members unordered, arrays ordered and numbers as exact decimal values.
func CanonicalJSONEqual(first, second any) (bool, error) {
	left, err := CanonicalJSONValue(first)
	if err != nil {
		return false, err
	}
	right, err := CanonicalJSONValue(second)
	if err != nil {
		return false, err
	}
	return reflect.DeepEqual(left, right), nil
}
