package assert

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	comparatorToken      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	comparatorPermission = regexp.MustCompile(`^(get|list|watch|create|update|patch|delete|deletecollection|impersonate|bind|escalate|use)=(ns|cluster):(core|[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*)/[a-z][a-z0-9]{0,62}(/[a-z][a-z0-9]{0,62})?$`)
	comparatorSemver     = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

const maxSafeInteger int64 = 9007199254740991

// ValidateComparator validates comparator-to-type compatibility and the exact wanted shape.
func ValidateComparator(factType, comparator string, want jsontext.Value) error {
	if len(want) == 0 {
		return fmt.Errorf("comparator %q lacks a wanted value", comparator)
	}
	_, err := decodeWant(factType, comparator, want)
	return err
}

func decodeWant(factType, comparator string, raw jsontext.Value) (any, error) {
	if !compatibleComparator(factType, comparator) {
		return nil, fmt.Errorf("comparator %q is incompatible with fact type %q", comparator, factType)
	}
	switch factType {
	case "boolean":
		var value bool
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, fmt.Errorf("decode boolean wanted value: %w", err)
		}
		return value, nil
	case "integer":
		var value int64
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil, fmt.Errorf("decode integer wanted value: %w", err)
		}
		if value < -maxSafeInteger || value > maxSafeInteger {
			return nil, fmt.Errorf("integer wanted value outside safe range")
		}
		return value, nil
	case "token":
		var value string
		if err := json.Unmarshal(raw, &value); err != nil || !comparatorToken.MatchString(value) {
			return nil, fmt.Errorf("decode token wanted value")
		}
		return value, nil
	case "semver":
		var value string
		if err := json.Unmarshal(raw, &value); err != nil || !validSemver(value) {
			return nil, fmt.Errorf("decode semver wanted value")
		}
		return value, nil
	case "token_set", "permission_check_set":
		var values []string
		if err := json.Unmarshal(raw, &values); err != nil {
			return nil, fmt.Errorf("decode set wanted value: %w", err)
		}
		if comparator == "contains_all" && len(values) == 0 {
			return nil, fmt.Errorf("contains_all wanted set is vacuous")
		}
		if !slices.IsSorted(values) {
			return nil, fmt.Errorf("wanted set is not sorted ascending ASCII")
		}
		for index, value := range values {
			if index > 0 && values[index-1] == value {
				return nil, fmt.Errorf("wanted set contains duplicate %q", value)
			}
			if factType == "token_set" && !comparatorToken.MatchString(value) {
				return nil, fmt.Errorf("wanted token %q is malformed", value)
			}
			if factType == "permission_check_set" && (len(value) > 406 || !comparatorPermission.MatchString(value)) {
				return nil, fmt.Errorf("wanted permission check %q is malformed", value)
			}
		}
		return values, nil
	default:
		return nil, fmt.Errorf("unknown fact type %q", factType)
	}
}

func compatibleComparator(factType, comparator string) bool {
	switch comparator {
	case "equals", "not_equals":
		return factType == "boolean" || factType == "integer" || factType == "token" || factType == "semver"
	case "at_least", "at_most":
		return factType == "integer"
	case "set_equals", "contains_all":
		return factType == "token_set" || factType == "permission_check_set"
	case "semver_less_than":
		return factType == "semver"
	default:
		return false
	}
}

func validSemver(value string) bool {
	if len(value) > 64 || !comparatorSemver.MatchString(value) {
		return false
	}
	for _, component := range strings.Split(value, ".") {
		parsed, err := strconv.ParseInt(component, 10, 64)
		if err != nil || parsed > maxSafeInteger {
			return false
		}
	}
	return true
}

func compareSemver(left, right string) (int, error) {
	if !validSemver(left) || !validSemver(right) {
		return 0, fmt.Errorf("compare malformed semver")
	}
	leftParts := strings.Split(left, ".")
	rightParts := strings.Split(right, ".")
	for index := range 3 {
		leftNumber, _ := strconv.ParseInt(leftParts[index], 10, 64)
		rightNumber, _ := strconv.ParseInt(rightParts[index], 10, 64)
		switch {
		case leftNumber < rightNumber:
			return -1, nil
		case leftNumber > rightNumber:
			return 1, nil
		}
	}
	return 0, nil
}
