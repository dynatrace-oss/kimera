package operations_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

func param(name, value string) apicommon.Parameter {
	return apicommon.Parameter{Name: name, Value: value}
}

func spec(name, typ string, required bool) operations.ParameterSpec {
	return operations.ParameterSpec{Name: name, Type: typ, Required: required}
}

func decodeOne(t *testing.T, specification operations.ParameterSpec, value string) (map[string]any, error) {
	t.Helper()
	return operations.DecodeParameters([]operations.ParameterSpec{specification}, []apicommon.Parameter{param(specification.Name, value)})
}

func TestDecodeValidTypes(t *testing.T) {
	tokenValues := []string{"alpha", "beta"}
	cases := []struct {
		name  string
		spec  operations.ParameterSpec
		value string
		want  any
	}{
		{"boolean-true", spec("x", "boolean", true), "true", true},
		{"boolean-false", spec("x", "boolean", true), "false", false},
		{"integer", spec("x", "integer", true), "-42", int64(-42)},
		{"duration", spec("x", "duration_seconds", true), "30", int64(30)},
		{"enum", operations.ParameterSpec{Name: "x", Type: "enum", Required: true, Values: tokenValues}, "alpha", "alpha"},
		{"token-set", operations.ParameterSpec{Name: "x", Type: "token_set", Required: true, Values: tokenValues}, "beta,alpha", []string{"alpha", "beta"}},
		{"permission-set", spec("x", "permission_check_set", true), "get=ns:core/pods,create=cluster:apps/deployments", []string{"create=cluster:apps/deployments", "get=ns:core/pods"}},
		{"dns-label", spec("x", "dns_label", true), "a-b1", "a-b1"},
		{"dns-subdomain", spec("x", "dns_subdomain", true), "one.two-example", "one.two-example"},
		{"host-ipv4", spec("x", "host", true), "192.0.2.1", "192.0.2.1"},
		{"host-ipv6", spec("x", "host", true), "2001:db8::1", "2001:db8::1"},
		{"host-name", spec("x", "host", true), "service.example", "service.example"},
		{"port", spec("x", "port", true), "8080", int64(8080)},
		{"absolute-path", spec("x", "absolute_path", true), "/var/run/x", "/var/run/x"},
		{"absolute-root", spec("x", "absolute_path", true), "/", "/"},
		{"http-path", spec("x", "http_path", true), "/healthz/ready", "/healthz/ready"},
		{"semver", spec("x", "semver", true), "1.2.3", "1.2.3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeOne(t, tc.spec, tc.value)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !reflect.DeepEqual(got[tc.spec.Name], tc.want) {
				t.Fatalf("value = %#v, want %#v", got[tc.spec.Name], tc.want)
			}
		})
	}
}

func TestDecodeRejectsMalformedInputList(t *testing.T) {
	specification := spec("x", "boolean", true)
	cases := []struct {
		name  string
		input []apicommon.Parameter
	}{
		{"too-many", make([]apicommon.Parameter, 33)},
		{"bad-name-empty", []apicommon.Parameter{{Name: "", Value: "true"}}},
		{"bad-name-leading-digit", []apicommon.Parameter{{Name: "1x", Value: "true"}}},
		{"overlong-name", []apicommon.Parameter{{Name: "x" + string(make([]byte, 64)), Value: "true"}}},
		{"overlong-value", []apicommon.Parameter{{Name: "x", Value: string(make([]byte, 1025))}}},
		{"duplicate", []apicommon.Parameter{param("x", "true"), param("x", "false")}},
		{"unknown", []apicommon.Parameter{param("z", "true")}},
		{"missing-required", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := operations.DecodeParameters([]operations.ParameterSpec{specification}, tc.input)
			if !errors.Is(err, operations.ErrInvalid) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestDecodeRejectsNoncanonicalScalars(t *testing.T) {
	cases := []struct {
		typ   string
		value string
	}{
		{"boolean", "TRUE"}, {"boolean", "1"}, {"boolean", ""},
		{"integer", "01"}, {"integer", "+1"}, {"integer", "1.0"}, {"integer", ""}, {"integer", "-0"},
		{"duration_seconds", "0"}, {"duration_seconds", "01"}, {"duration_seconds", "30s"}, {"duration_seconds", "3601"},
		{"port", "0"}, {"port", "65536"}, {"port", "080"},
		{"dns_label", "Upper"}, {"dns_label", "-bad"}, {"dns_label", "bad-"}, {"dns_label", ""},
		{"dns_subdomain", "bad_underscore"}, {"dns_subdomain", "a..b"}, {"dns_subdomain", ".a"},
		{"host", "192.0.2.01"}, {"host", "[2001:db8::1]"}, {"host", "2001:0DB8::1"}, {"host", "fe80::1%eth0"}, {"host", "999.1.1.1"},
		{"absolute_path", "relative"}, {"absolute_path", "/a//b"}, {"absolute_path", "/a/./b"}, {"absolute_path", "/a/../b"}, {"absolute_path", "/a b"},
		{"http_path", "/a%20b"}, {"http_path", "/a?x=1"}, {"http_path", "/a#fragment"}, {"http_path", "/a/"},
		{"semver", "1.2"}, {"semver", "01.2.3"}, {"semver", "1.2.3-rc.1"}, {"semver", "1.2.3+build"},
	}
	for _, tc := range cases {
		t.Run(tc.typ+"/"+tc.value, func(t *testing.T) {
			specification := spec("x", tc.typ, true)
			if tc.typ == "enum" {
				specification.Values = []string{"yes", "no"}
			}
			_, err := decodeOne(t, specification, tc.value)
			if !errors.Is(err, operations.ErrInvalid) {
				t.Fatalf("%q accepted as %s", tc.value, tc.typ)
			}
		})
	}
}

func TestSafeIntegerBoundaries(t *testing.T) {
	for _, value := range []string{"9007199254740991", "-9007199254740991", "0"} {
		got, err := decodeOne(t, spec("x", "integer", true), value)
		if err != nil {
			t.Fatalf("boundary %s: %v", value, err)
		}
		if got["x"] != mustParseInt(t, value) {
			t.Fatalf("boundary %s decoded as %#v", value, got["x"])
		}
	}
	for _, value := range []string{"9007199254740992", "-9007199254740992", "9007199254740993"} {
		_, err := decodeOne(t, spec("x", "integer", true), value)
		if !errors.Is(err, operations.ErrInvalid) {
			t.Fatalf("unsafe integer %s accepted", value)
		}
	}
}

func mustParseInt(t *testing.T, value string) int64 {
	t.Helper()
	switch value {
	case "9007199254740991":
		return 9007199254740991
	case "-9007199254740991":
		return -9007199254740991
	case "0":
		return 0
	default:
		t.Fatalf("fixture %s", value)
		return 0
	}
}

func TestSetSemantics(t *testing.T) {
	tokenSpec := operations.ParameterSpec{Name: "x", Type: "token_set", Required: true, Values: []string{"a", "b"}}
	got, err := decodeOne(t, tokenSpec, "b,a")
	if err != nil || !reflect.DeepEqual(got["x"], []string{"a", "b"}) {
		t.Fatalf("canonical set = %#v, %v", got["x"], err)
	}
	for _, value := range []string{"a,a", "a,c", "a,,b", ",", " a"} {
		_, err := decodeOne(t, tokenSpec, value)
		if !errors.Is(err, operations.ErrInvalid) {
			t.Fatalf("token set %q accepted", value)
		}
	}
	minItems := 0
	tokenSpec.MinItems = &minItems
	got, err = decodeOne(t, tokenSpec, "")
	if err != nil || !reflect.DeepEqual(got["x"], []string{}) {
		t.Fatalf("empty set = %#v, %v", got["x"], err)
	}
	minItems = 1
	tokenSpec.MinItems = &minItems
	if _, err := decodeOne(t, tokenSpec, ""); !errors.Is(err, operations.ErrInvalid) {
		t.Fatal("empty minimum-one token set accepted")
	}
}

func TestPermissionCheckGrammarAndExactItems(t *testing.T) {
	exact := []string{"create=ns:core/pods", "get=ns:core/secrets"}
	specification := operations.ParameterSpec{Name: "x", Type: "permission_check_set", Required: true, ExactItems: exact}
	for _, value := range []string{"get=ns:core/secrets,create=ns:core/pods", "create=ns:core/pods,get=ns:core/secrets"} {
		if _, err := decodeOne(t, specification, value); err != nil {
			t.Fatalf("exact profile order rejected: %v", err)
		}
	}
	for _, value := range []string{
		"create=ns:core/pods",
		"create=ns:core/pods,get=ns:core/secrets,list=ns:core/secrets",
		"create=ns:core/pods,list=ns:core/secrets",
		"get=core/pods",
		"get=ns:core/*",
		"get=bad:core/pods",
		"get=ns:pods",
		"get=ns:core/pods/",
		"fly=ns:core/pods",
	} {
		_, err := decodeOne(t, specification, value)
		if !errors.Is(err, operations.ErrInvalid) {
			t.Fatalf("permission set %q accepted", value)
		}
	}
}

func TestOptionalAbsenceDiffersFromPresentEmpty(t *testing.T) {
	minItems := 0
	specification := operations.ParameterSpec{Name: "x", Type: "token_set", Required: false, Values: []string{"a"}, MinItems: &minItems}
	absent, err := operations.DecodeParameters([]operations.ParameterSpec{specification}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := absent["x"]; exists {
		t.Fatalf("absent optional decoded as present: %#v", absent)
	}
	present, err := operations.DecodeParameters([]operations.ParameterSpec{specification}, []apicommon.Parameter{param("x", "")})
	if err != nil {
		t.Fatal(err)
	}
	if value, exists := present["x"]; !exists || !reflect.DeepEqual(value, []string{}) {
		t.Fatalf("present empty = %#v", present)
	}
}

func TestReservedExecutableInputNamesAndTypesRejected(t *testing.T) {
	for _, name := range []string{"command", "argv", "args", "shell", "script", "executable", "binary", "image", "manifest", "env", "environment", "url"} {
		_, err := operations.DecodeParameters([]operations.ParameterSpec{{Name: name, Type: "boolean", Required: true}}, []apicommon.Parameter{param(name, "true")})
		if !errors.Is(err, operations.ErrInvalid) {
			t.Fatalf("reserved name %s accepted", name)
		}
	}
	for _, typ := range []string{"string", "json", "object", "manifest", "command", "argv", "env", "url", "image"} {
		_, err := operations.DecodeParameters([]operations.ParameterSpec{{Name: "x", Type: typ, Required: true}}, []apicommon.Parameter{param("x", "true")})
		if !errors.Is(err, operations.ErrInvalid) {
			t.Fatalf("reserved type %s accepted", typ)
		}
	}
}
