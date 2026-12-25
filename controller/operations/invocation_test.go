package operations_test

import (
	"errors"
	"testing"

	"github.com/dynatrace-oss/kimera/controller/operations"
)

const (
	testNamespaceUID = "11111111-1111-1111-1111-111111111111"
	testWorkloadUID  = "22222222-2222-2222-2222-222222222222"
)

func namespaceTarget(t *testing.T) operations.CanonicalTarget {
	t.Helper()
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	entry := document.Entries[1]
	target, err := operations.ValidateTarget(entry, []operations.NamespaceIdentity{{Name: "unguard", UID: testNamespaceUID}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestValidateNamespaceTarget(t *testing.T) {
	target := namespaceTarget(t)
	if target.Kind != "namespace" || target.Name != "unguard" || target.UID != testNamespaceUID {
		t.Fatalf("target = %#v", target)
	}
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	entry := document.Entries[1]
	for _, mutation := range []struct {
		name       string
		namespaces []operations.NamespaceIdentity
		workloads  []operations.WorkloadIdentity
	}{
		{"zero-namespaces", nil, nil},
		{"two-namespaces", []operations.NamespaceIdentity{{Name: "a", UID: testNamespaceUID}, {Name: "b", UID: testNamespaceUID}}, nil},
		{"workload-present", []operations.NamespaceIdentity{{Name: "unguard", UID: testNamespaceUID}}, []operations.WorkloadIdentity{{Namespace: "unguard", Kind: "Deployment", Name: "x", UID: testWorkloadUID}}},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			_, err := operations.ValidateTarget(entry, mutation.namespaces, mutation.workloads)
			if !errors.Is(err, operations.ErrInvalid) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestValidateWorkloadTarget(t *testing.T) {
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	entry := document.Entries[1]
	entry.Target.Kind = "workload"
	entry.Target.WorkloadKinds = []string{"Deployment"}
	target, err := operations.ValidateTarget(entry,
		[]operations.NamespaceIdentity{{Name: "unguard", UID: testNamespaceUID}},
		[]operations.WorkloadIdentity{{Namespace: "unguard", Kind: "Deployment", Name: "shop", UID: testWorkloadUID}})
	if err != nil {
		t.Fatal(err)
	}
	if target.Kind != "workload" || target.WorkloadKind != "Deployment" || target.Name != "shop" || target.UID != testWorkloadUID || target.NamespaceUID != testNamespaceUID {
		t.Fatalf("target = %#v", target)
	}
	entry.Target.WorkloadKinds = []string{"StatefulSet"}
	if _, err := operations.ValidateTarget(entry,
		[]operations.NamespaceIdentity{{Name: "unguard", UID: testNamespaceUID}},
		[]operations.WorkloadIdentity{{Namespace: "unguard", Kind: "Deployment", Name: "shop", UID: testWorkloadUID}}); !errors.Is(err, operations.ErrInvalid) {
		t.Fatalf("kind mismatch error = %v", err)
	}
}

func TestInvocationDigestKnownAnswers(t *testing.T) {
	target := namespaceTarget(t)
	got, err := operations.InvocationDigest("assess_namespace", map[string]any{}, target)
	if err != nil {
		t.Fatal(err)
	}
	want := "ee57ef5e38bebcf977647198472c283f9d3330fe16b8f7ed6087d44dcfc1bddf"
	if got != want {
		t.Fatalf("invocation digest = %q, want %q", got, want)
	}
	parameters := map[string]any{
		"dangerous_checks":  []string{"create=ns:core/pods", "get=ns:core/secrets"},
		"additional_checks": []string{},
	}
	got, err = operations.InvocationDigest("permission_probe", parameters, target)
	if err != nil {
		t.Fatal(err)
	}
	want = "d9b1114c556b9a5cb1741b1eb9024f14826816e9ae2bc549745db7b4c39bb3b8"
	if got != want {
		t.Fatalf("permission invocation digest = %q, want %q", got, want)
	}
}

func TestInvocationDigestIdentitySensitivity(t *testing.T) {
	target := namespaceTarget(t)
	base, err := operations.InvocationDigest("assess_namespace", map[string]any{}, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []operations.CanonicalTarget{
		{Kind: "namespace", Name: "other", UID: target.UID},
		{Kind: "namespace", Name: target.Name, UID: "33333333-3333-3333-3333-333333333333"},
	} {
		got, err := operations.InvocationDigest("assess_namespace", map[string]any{}, mutation)
		if err != nil {
			t.Fatal(err)
		}
		if got == base {
			t.Fatalf("target mutation %#v did not change digest", mutation)
		}
	}
	integerDigest, err := operations.InvocationDigest("x", map[string]any{"v": int64(1)}, target)
	if err != nil {
		t.Fatal(err)
	}
	stringDigest, err := operations.InvocationDigest("x", map[string]any{"v": "1"}, target)
	if err != nil {
		t.Fatal(err)
	}
	boolDigest, err := operations.InvocationDigest("x", map[string]any{"v": true}, target)
	if err != nil {
		t.Fatal(err)
	}
	if integerDigest == stringDigest || integerDigest == boolDigest || stringDigest == boolDigest {
		t.Fatal("typed representation collapsed distinct values")
	}
}

func TestPlanStepDigestKnownAnswersAndOrdinal(t *testing.T) {
	planTarget := operations.PlanStepTarget{Namespaces: []operations.PlanStepNamespace{{Name: "unguard", Workloads: []operations.PlanStepWorkload{}}}}
	got, err := operations.PlanStepDigest(0, "assess_namespace", map[string]any{}, planTarget)
	if err != nil {
		t.Fatal(err)
	}
	if want := "2079c7500e878e184db5336257734e4d0b4548e0772d8f60eb90b88fdc0c224d"; got != want {
		t.Fatalf("plan digest = %q, want %q", got, want)
	}
	repeated, err := operations.PlanStepDigest(0, "assess_namespace", map[string]any{}, planTarget)
	if err != nil {
		t.Fatal(err)
	}
	if repeated != got {
		t.Fatal("same semantic content at same ordinal changed digest")
	}
	ordinalOne, err := operations.PlanStepDigest(1, "assess_namespace", map[string]any{}, planTarget)
	if err != nil {
		t.Fatal(err)
	}
	if want := "fd956395d0d2cdbd8ba0ce006f10249012c26552a16fde00a86aa7b8dd9c3905"; ordinalOne != want {
		t.Fatalf("ordinal-one plan digest = %q, want %q", ordinalOne, want)
	}
	if ordinalOne == got {
		t.Fatal("ordinal did not change plan-step digest")
	}
	workloadTarget := operations.PlanStepTarget{Namespaces: []operations.PlanStepNamespace{{Name: "unguard", Workloads: []operations.PlanStepWorkload{{Kind: "Deployment", Name: "shop", UID: testWorkloadUID}}}}}
	workloadDigest, err := operations.PlanStepDigest(0, "assess_namespace", map[string]any{}, workloadTarget)
	if err != nil {
		t.Fatal(err)
	}
	if want := "0cf3f50b34dcaa9460ff3fe1ad9cca12efbd255113563a09ae9947d978d842b1"; workloadDigest != want {
		t.Fatalf("workload plan digest = %q, want %q", workloadDigest, want)
	}
}
