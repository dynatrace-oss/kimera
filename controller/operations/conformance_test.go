package operations_test

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/api/apicommon"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

type conformanceFile struct {
	Version string              `json:"version"`
	Vectors []conformanceVector `json:"vectors"`
}

type conformanceVector struct {
	ID             string                     `json:"id"`
	Kind           string                     `json:"kind"`
	ParameterSpecs []operations.ParameterSpec `json:"parameter_specs"`
	Input          []apicommon.Parameter      `json:"input"`
	CanonicalJSON  string                     `json:"canonical_json"`
	ExpectedError  string                     `json:"expected_error"`
	Ordinal        int                        `json:"ordinal"`
	OperationType  string                     `json:"operation_type"`
	Target         operations.CanonicalTarget `json:"target"`
	PlanTarget     operations.PlanStepTarget  `json:"plan_target"`
	ExpectedDigest string                     `json:"expected_digest"`
}

func TestRegistryConformanceVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/registry-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file conformanceFile
	if err := json.Unmarshal(data, &file, json.RejectUnknownMembers(true)); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if file.Version != "operation-registry-conformance/v1" {
		t.Fatalf("vector version = %q", file.Version)
	}
	seen := map[string]bool{}
	for _, vector := range file.Vectors {
		if seen[vector.ID] {
			t.Fatalf("duplicate vector id %q", vector.ID)
		}
		seen[vector.ID] = true
		t.Run(vector.ID, func(t *testing.T) {
			runConformanceVector(t, vector)
		})
	}
}

func runConformanceVector(t *testing.T, vector conformanceVector) {
	t.Helper()
	parameters, err := operations.DecodeParameters(vector.ParameterSpecs, vector.Input)
	assertConformanceError(t, vector, err)
	if vector.ExpectedError != "" {
		return
	}
	if err != nil {
		t.Fatalf("decode parameters: %v", err)
	}
	switch vector.Kind {
	case "parameter_decode":
		encoded, err := json.Marshal(parameters)
		if err != nil {
			t.Fatalf("marshal parameters: %v", err)
		}
		canonical := jsontext.Value(encoded)
		if err := canonical.Canonicalize(); err != nil {
			t.Fatalf("canonicalize parameters: %v", err)
		}
		if string(canonical) != vector.CanonicalJSON {
			t.Fatalf("canonical JSON = %s, want %s", canonical, vector.CanonicalJSON)
		}
	case "invocation_digest":
		digest, err := operations.InvocationDigest(vector.OperationType, parameters, vector.Target)
		if err != nil {
			t.Fatalf("invocation digest: %v", err)
		}
		if digest != vector.ExpectedDigest {
			t.Fatalf("digest = %q, want %q", digest, vector.ExpectedDigest)
		}
	case "plan_step_digest":
		digest, err := operations.PlanStepDigest(vector.Ordinal, vector.OperationType, parameters, vector.PlanTarget)
		if err != nil {
			t.Fatalf("plan-step digest: %v", err)
		}
		if digest != vector.ExpectedDigest {
			t.Fatalf("digest = %q, want %q", digest, vector.ExpectedDigest)
		}
	default:
		t.Fatalf("unknown vector kind %q", vector.Kind)
	}
}

func assertConformanceError(t *testing.T, vector conformanceVector, err error) {
	t.Helper()
	if vector.ExpectedError == "" {
		return
	}
	var sentinel error
	switch vector.ExpectedError {
	case "invalid":
		sentinel = operations.ErrInvalid
	case "skew":
		sentinel = operations.ErrSkew
	case "limit":
		sentinel = operations.ErrLimit
	default:
		t.Fatalf("unknown expected error token %q", vector.ExpectedError)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want conformance token %q", err, vector.ExpectedError)
	}
}
