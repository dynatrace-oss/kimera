package operations

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
)

const (
	MaxSafeInteger int64 = 9007199254740991
	MinSafeInteger int64 = -9007199254740991
)

var (
	parameterWireName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)
	enumToken         = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	dnsLabel          = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	dnsSubdomain      = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	permissionItem    = regexp.MustCompile(`^(get|list|watch|create|update|patch|delete|deletecollection|impersonate|bind|escalate|use)=(ns|cluster):(core|[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*)/[a-z][a-z0-9]{0,62}(/[a-z][a-z0-9]{0,62})?$`)
	canonicalInteger  = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)
	semverText        = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

var parameterTypes = setOf(
	"boolean", "integer", "duration_seconds", "enum", "token_set", "permission_check_set",
	"dns_label", "dns_subdomain", "host", "port", "absolute_path", "http_path", "semver",
)

var reservedParameterNames = setOf(
	"command", "argv", "args", "shell", "script", "executable", "binary", "image", "manifest", "env", "environment", "url",
)

// DecodeParameters decodes the flat CR parameter list into canonical typed values. It never
// trims, coerces, defaults, interpolates or reorders scalar meaning. Set values are sorted
// because wire order carries no meaning for a set.
func DecodeParameters(specifications []ParameterSpec, input []apicommon.Parameter) (map[string]any, error) {
	if len(input) > 32 {
		return nil, fmt.Errorf("parameter count %d exceeds 32: %w", len(input), ErrInvalid)
	}
	for index, parameter := range input {
		if len(parameter.Name) == 0 || len(parameter.Name) > 64 || !parameterWireName.MatchString(parameter.Name) {
			return nil, fmt.Errorf("parameter %d malformed name: %w", index, ErrInvalid)
		}
		if len(parameter.Value) > 1024 {
			return nil, fmt.Errorf("parameter %q value exceeds 1024 characters: %w", parameter.Name, ErrInvalid)
		}
		for prior := range input[:index] {
			if input[prior].Name == parameter.Name {
				return nil, fmt.Errorf("duplicate parameter %q: %w", parameter.Name, ErrInvalid)
			}
		}
	}
	specByName := make(map[string]ParameterSpec, len(specifications))
	for _, specification := range specifications {
		if err := ValidateParameterSpec(specification); err != nil {
			return nil, err
		}
		if _, exists := specByName[specification.Name]; exists {
			return nil, fmt.Errorf("duplicate parameter specification %q: %w", specification.Name, ErrInvalid)
		}
		specByName[specification.Name] = specification
	}
	inputByName := make(map[string]string, len(input))
	for _, parameter := range input {
		if _, exists := specByName[parameter.Name]; !exists {
			return nil, fmt.Errorf("unknown parameter %q: %w", parameter.Name, ErrInvalid)
		}
		inputByName[parameter.Name] = parameter.Value
	}
	for name, specification := range specByName {
		if specification.Required {
			if _, present := inputByName[name]; !present {
				return nil, fmt.Errorf("missing required parameter %q: %w", name, ErrInvalid)
			}
		}
	}
	decoded := make(map[string]any, len(inputByName))
	for name, wire := range inputByName {
		value, err := decodeParameterValue(specByName[name], wire)
		if err != nil {
			return nil, fmt.Errorf("decode parameter %q: %w", name, err)
		}
		decoded[name] = value
	}
	return decoded, nil
}

// ValidateParameterSpec validates the registry-owned typed parameter specification shape.
func ValidateParameterSpec(specification ParameterSpec) error {
	if !lowerSnake.MatchString(specification.Name) {
		return fmt.Errorf("parameter specification name %q is not lower snake case: %w", specification.Name, ErrInvalid)
	}
	if member(reservedParameterNames, specification.Name) {
		return fmt.Errorf("parameter specification name %q is reserved: %w", specification.Name, ErrInvalid)
	}
	if !member(parameterTypes, specification.Type) {
		return fmt.Errorf("parameter specification type %q is not a closed typed input: %w", specification.Type, ErrInvalid)
	}
	if err := validateValuesField(specification); err != nil {
		return err
	}
	if err := validateNumericBounds(specification); err != nil {
		return err
	}
	if err := validateSetBounds(specification); err != nil {
		return err
	}
	if err := validateMaxLength(specification); err != nil {
		return err
	}
	return nil
}

func validateValuesField(specification ParameterSpec) error {
	requiresValues := specification.Type == "enum" || specification.Type == "token_set"
	if !requiresValues && specification.Values != nil {
		return fmt.Errorf("parameter %q values are forbidden for %s: %w", specification.Name, specification.Type, ErrInvalid)
	}
	if !requiresValues {
		return nil
	}
	minimum := 1
	if specification.Type == "enum" {
		minimum = 2
	}
	if len(specification.Values) < minimum || len(specification.Values) > 16 {
		return fmt.Errorf("parameter %q values cardinality is invalid: %w", specification.Name, ErrInvalid)
	}
	if !slices.IsSorted(specification.Values) {
		return fmt.Errorf("parameter %q values are not sorted ascending ASCII: %w", specification.Name, ErrInvalid)
	}
	seen := map[string]struct{}{}
	for _, value := range specification.Values {
		if !enumToken.MatchString(value) {
			return fmt.Errorf("parameter %q value %q is malformed: %w", specification.Name, value, ErrInvalid)
		}
		if _, exists := seen[value]; exists {
			return fmt.Errorf("parameter %q value %q is duplicated: %w", specification.Name, value, ErrInvalid)
		}
		seen[value] = struct{}{}
	}
	return nil
}

func validateNumericBounds(specification ParameterSpec) error {
	numeric := specification.Type == "integer" || specification.Type == "duration_seconds" || specification.Type == "port"
	if !numeric && (specification.Min != nil || specification.Max != nil) {
		return fmt.Errorf("parameter %q numeric bounds are forbidden for %s: %w", specification.Name, specification.Type, ErrInvalid)
	}
	if !numeric {
		return nil
	}
	hardMin, hardMax := integerHardBounds(specification.Type)
	if specification.Min != nil && (*specification.Min < hardMin || *specification.Min > hardMax) {
		return fmt.Errorf("parameter %q minimum is outside the safe range: %w", specification.Name, ErrInvalid)
	}
	if specification.Max != nil && (*specification.Max < hardMin || *specification.Max > hardMax) {
		return fmt.Errorf("parameter %q maximum is outside the safe range: %w", specification.Name, ErrInvalid)
	}
	if specification.Min != nil && specification.Max != nil && *specification.Min > *specification.Max {
		return fmt.Errorf("parameter %q minimum exceeds maximum: %w", specification.Name, ErrInvalid)
	}
	return nil
}

func validateSetBounds(specification ParameterSpec) error {
	setType := specification.Type == "token_set" || specification.Type == "permission_check_set"
	if !setType && (specification.MinItems != nil || specification.MaxItems != nil || specification.ExactItems != nil) {
		return fmt.Errorf("parameter %q set fields are forbidden for %s: %w", specification.Name, specification.Type, ErrInvalid)
	}
	if !setType {
		return nil
	}
	for name, value := range map[string]*int{"min_items": specification.MinItems, "max_items": specification.MaxItems} {
		if value != nil && (*value < 0 || *value > 16) {
			return fmt.Errorf("parameter %q %s is outside 0..16: %w", specification.Name, name, ErrInvalid)
		}
	}
	minimum := defaultMinItems(specification)
	maximum := 16
	if specification.MaxItems != nil {
		maximum = *specification.MaxItems
	}
	if minimum > maximum {
		return fmt.Errorf("parameter %q minimum item count exceeds maximum: %w", specification.Name, ErrInvalid)
	}
	if specification.ExactItems == nil {
		return nil
	}
	if len(specification.ExactItems) > 16 || len(specification.ExactItems) < minimum || len(specification.ExactItems) > maximum {
		return fmt.Errorf("parameter %q exact item cardinality violates its bounds: %w", specification.Name, ErrInvalid)
	}
	if !slices.IsSorted(specification.ExactItems) {
		return fmt.Errorf("parameter %q exact items are not sorted ascending ASCII: %w", specification.Name, ErrInvalid)
	}
	seen := map[string]struct{}{}
	for _, item := range specification.ExactItems {
		if err := validateSetItem(specification, item); err != nil {
			return err
		}
		if _, exists := seen[item]; exists {
			return fmt.Errorf("parameter %q exact item %q is duplicated: %w", specification.Name, item, ErrInvalid)
		}
		seen[item] = struct{}{}
	}
	return nil
}

func validateMaxLength(specification ParameterSpec) error {
	allowed := map[string]struct{}{"dns_label": {}, "dns_subdomain": {}, "host": {}, "absolute_path": {}, "http_path": {}, "semver": {}}
	_, permitted := allowed[specification.Type]
	if !permitted && specification.MaxLength != nil {
		return fmt.Errorf("parameter %q max_length is forbidden for %s: %w", specification.Name, specification.Type, ErrInvalid)
	}
	if permitted && specification.MaxLength != nil && (*specification.MaxLength < 1 || *specification.MaxLength > 1024) {
		return fmt.Errorf("parameter %q max_length is outside 1..1024: %w", specification.Name, ErrInvalid)
	}
	return nil
}

func decodeParameterValue(specification ParameterSpec, wire string) (any, error) {
	switch specification.Type {
	case "boolean":
		if wire == "true" {
			return true, nil
		}
		if wire == "false" {
			return false, nil
		}
		return nil, fmt.Errorf("boolean is not exactly true or false: %w", ErrInvalid)
	case "integer", "duration_seconds", "port":
		return decodeIntegerType(specification, wire)
	case "enum":
		if !slices.Contains(specification.Values, wire) {
			return nil, fmt.Errorf("enum value is outside the declared set: %w", ErrInvalid)
		}
		return wire, nil
	case "token_set", "permission_check_set":
		return decodeSetType(specification, wire)
	case "dns_label":
		return decodeBoundedString(specification, wire, 63, func(value string) bool { return dnsLabel.MatchString(value) })
	case "dns_subdomain":
		return decodeBoundedString(specification, wire, 253, func(value string) bool { return dnsSubdomain.MatchString(value) })
	case "host":
		return decodeHost(specification, wire)
	case "absolute_path":
		return decodePath(specification, wire, false)
	case "http_path":
		return decodePath(specification, wire, true)
	case "semver":
		return decodeSemver(specification, wire)
	default:
		return nil, fmt.Errorf("unsupported typed input %q: %w", specification.Type, ErrInvalid)
	}
}

func decodeIntegerType(specification ParameterSpec, wire string) (any, error) {
	if wire == "" || !canonicalInteger.MatchString(wire) {
		return nil, fmt.Errorf("integer is not canonical decimal text: %w", ErrInvalid)
	}
	value, err := strconv.ParseInt(wire, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse integer: %w", errorsJoinInvalid(err))
	}
	hardMin, hardMax := integerHardBounds(specification.Type)
	minimum, maximum := hardMin, hardMax
	if specification.Min != nil {
		minimum = *specification.Min
	}
	if specification.Max != nil {
		maximum = *specification.Max
	}
	if value < minimum || value > maximum {
		return nil, fmt.Errorf("integer is outside declared bounds: %w", ErrInvalid)
	}
	return value, nil
}

func integerHardBounds(typ string) (int64, int64) {
	switch typ {
	case "duration_seconds":
		return 1, 3600
	case "port":
		return 1, 65535
	default:
		return MinSafeInteger, MaxSafeInteger
	}
}

func decodeSetType(specification ParameterSpec, wire string) (any, error) {
	items := []string{}
	if wire != "" {
		items = strings.Split(wire, ",")
	}
	minimum := defaultMinItems(specification)
	maximum := 16
	if specification.MaxItems != nil {
		maximum = *specification.MaxItems
	}
	if len(items) < minimum || len(items) > maximum {
		return nil, fmt.Errorf("set cardinality violates declared bounds: %w", ErrInvalid)
	}
	seen := map[string]struct{}{}
	for _, item := range items {
		if item == "" {
			return nil, fmt.Errorf("set contains an empty item: %w", ErrInvalid)
		}
		if err := validateSetItem(specification, item); err != nil {
			return nil, err
		}
		if _, exists := seen[item]; exists {
			return nil, fmt.Errorf("set item %q is duplicated: %w", item, ErrInvalid)
		}
		seen[item] = struct{}{}
	}
	slices.Sort(items)
	if specification.ExactItems != nil && !slices.Equal(items, specification.ExactItems) {
		return nil, fmt.Errorf("set does not equal exact_items: %w", ErrInvalid)
	}
	return items, nil
}

func defaultMinItems(specification ParameterSpec) int {
	if specification.MinItems != nil {
		return *specification.MinItems
	}
	if specification.Type == "permission_check_set" {
		return 1
	}
	return 0
}

func validateSetItem(specification ParameterSpec, item string) error {
	switch specification.Type {
	case "token_set":
		if !slices.Contains(specification.Values, item) {
			return fmt.Errorf("token set item %q is outside declared values: %w", item, ErrInvalid)
		}
	case "permission_check_set":
		if len(item) > 406 || !permissionItem.MatchString(item) {
			return fmt.Errorf("permission check %q is not canonical: %w", item, ErrInvalid)
		}
	}
	return nil
}

func decodeBoundedString(specification ParameterSpec, wire string, hardMax int, valid func(string) bool) (any, error) {
	maximum := hardMax
	if specification.MaxLength != nil && *specification.MaxLength < maximum {
		maximum = *specification.MaxLength
	}
	if wire == "" || len(wire) > maximum || !valid(wire) {
		return nil, fmt.Errorf("%s is outside its exact grammar: %w", specification.Type, ErrInvalid)
	}
	return wire, nil
}

func decodeHost(specification ParameterSpec, wire string) (any, error) {
	maximum := 253
	if specification.MaxLength != nil && *specification.MaxLength < maximum {
		maximum = *specification.MaxLength
	}
	if wire == "" || len(wire) > maximum || strings.ContainsAny(wire, "[]%") {
		return nil, fmt.Errorf("host is outside its exact grammar: %w", ErrInvalid)
	}
	if dnsSubdomain.MatchString(wire) && !isDottedNumeric(wire) {
		return wire, nil
	}
	address, err := netip.ParseAddr(wire)
	if err != nil || address.Zone() != "" || address.String() != wire {
		return nil, fmt.Errorf("host is neither canonical DNS text nor canonical IP text: %w", ErrInvalid)
	}
	if strings.Contains(wire, ".") && !address.Is4() {
		return nil, fmt.Errorf("dotted all-numeric host is not canonical IPv4: %w", ErrInvalid)
	}
	return wire, nil
}

func isDottedNumeric(value string) bool {
	for _, r := range value {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return strings.Contains(value, ".")
}

func decodePath(specification ParameterSpec, wire string, http bool) (any, error) {
	maximum := 256
	if specification.MaxLength != nil && *specification.MaxLength < maximum {
		maximum = *specification.MaxLength
	}
	if wire == "" || len(wire) > maximum || !strings.HasPrefix(wire, "/") {
		return nil, fmt.Errorf("path does not begin at the root: %w", ErrInvalid)
	}
	for _, r := range wire {
		if r < 0x21 || r > 0x7e {
			return nil, fmt.Errorf("path contains invisible or non-ASCII text: %w", ErrInvalid)
		}
	}
	if http && strings.ContainsAny(wire, "%?#") {
		return nil, fmt.Errorf("HTTP path contains percent, query or fragment text: %w", ErrInvalid)
	}
	if wire != "/" {
		for _, segment := range strings.Split(strings.TrimPrefix(wire, "/"), "/") {
			if segment == "" || segment == "." || segment == ".." {
				return nil, fmt.Errorf("path contains an empty or relative segment: %w", ErrInvalid)
			}
		}
	}
	return wire, nil
}

func decodeSemver(specification ParameterSpec, wire string) (any, error) {
	maximum := 64
	if specification.MaxLength != nil && *specification.MaxLength < maximum {
		maximum = *specification.MaxLength
	}
	if len(wire) == 0 || len(wire) > maximum || !semverText.MatchString(wire) {
		return nil, fmt.Errorf("semver is outside its strict grammar: %w", ErrInvalid)
	}
	for _, component := range strings.Split(wire, ".") {
		value, err := strconv.ParseInt(component, 10, 64)
		if err != nil || value > MaxSafeInteger {
			return nil, fmt.Errorf("semver component is outside the safe integer range: %w", ErrInvalid)
		}
	}
	return wire, nil
}

func errorsJoinInvalid(err error) error {
	return errors.Join(ErrInvalid, err)
}
