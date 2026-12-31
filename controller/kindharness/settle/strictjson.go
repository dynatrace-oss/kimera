package settle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
)

func parseStrictJSONValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, fmt.Errorf("object key is not a string")
			}
			if _, exists := object[key]; exists {
				return nil, fmt.Errorf("duplicate key %q", key)
			}
			value, err := parseStrictJSONValue(decoder)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			object[key] = value
		}
		end, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim('}') {
			return nil, fmt.Errorf("object closes with %v", end)
		}
		return object, nil
	case '[':
		array := []any{}
		for decoder.More() {
			value, err := parseStrictJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		end, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim(']') {
			return nil, fmt.Errorf("array closes with %v", end)
		}
		return array, nil
	default:
		return nil, fmt.Errorf("unexpected delimiter %v", delim)
	}
}

func parseStrictJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := parseStrictJSONValue(decoder)
	if err != nil {
		return nil, fmt.Errorf("decode strict JSON: %w", err)
	}
	if token, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("strict JSON has trailing data %v %v", token, err)
	}
	return value, nil
}

var jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

func splitJSONField(field reflect.StructField) (name string, optional, skip bool) {
	tag := field.Tag.Get("json")
	name, options, _ := strings.Cut(tag, ",")
	if name == "-" {
		return "", false, true
	}
	if name == "" {
		name = field.Name
	}
	for option := range strings.SplitSeq(options, ",") {
		if option == "omitempty" {
			optional = true
		}
	}
	return name, optional, false
}

func strictShape(value any, typ reflect.Type, path string) error {
	if value == nil {
		return fmt.Errorf("%s is null", path)
	}
	if typ.Kind() == reflect.Pointer {
		return strictShape(value, typ.Elem(), path)
	}
	if typ.Implements(jsonUnmarshalerType) || reflect.PointerTo(typ).Implements(jsonUnmarshalerType) {
		return nil
	}
	if typ == reflect.TypeOf([]byte(nil)) {
		if _, ok := value.(string); !ok {
			return fmt.Errorf("%s is %T, not a base64 string", path, value)
		}
		return nil
	}
	switch typ.Kind() {
	case reflect.Struct:
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s is %T, not an object", path, value)
		}
		fields := map[string]reflect.StructField{}
		for index := range typ.NumField() {
			field := typ.Field(index)
			if !field.IsExported() {
				continue
			}
			name, optional, skip := splitJSONField(field)
			if skip {
				continue
			}
			fields[name] = field
			member, present := object[name]
			if !present {
				if !optional {
					return fmt.Errorf("%s.%s is missing", path, name)
				}
				continue
			}
			if err := strictShape(member, field.Type, path+"."+name); err != nil {
				return err
			}
		}
		for key := range object {
			if _, ok := fields[key]; !ok {
				return fmt.Errorf("%s.%s is unknown", path, key)
			}
		}
	case reflect.Slice, reflect.Array:
		array, ok := value.([]any)
		if !ok {
			return fmt.Errorf("%s is %T, not an array", path, value)
		}
		for index, member := range array {
			if err := strictShape(member, typ.Elem(), fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	case reflect.Map:
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s is %T, not an object", path, value)
		}
		for key, member := range object {
			if err := strictShape(member, typ.Elem(), path+"."+key); err != nil {
				return err
			}
		}
	}
	return nil
}

// DecodeStrictJSON decodes one JSON document, rejecting duplicate, unknown and missing object keys.
func DecodeStrictJSON(data []byte, out any) error {
	model, err := parseStrictJSON(data)
	if err != nil {
		return err
	}
	value := reflect.ValueOf(out)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return fmt.Errorf("strict JSON output is not a non-nil pointer")
	}
	if err := strictShape(model, value.Elem().Type(), "$"); err != nil {
		return err
	}
	encoded, err := json.Marshal(model)
	if err != nil {
		return fmt.Errorf("re-encode strict JSON: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("decode typed strict JSON: %w", err)
	}
	return nil
}
