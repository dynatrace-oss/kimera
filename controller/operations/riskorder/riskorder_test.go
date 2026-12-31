package riskorder_test

import (
	"testing"

	"github.com/dynatrace-oss/kimera/controller/operations/riskorder"
)

func TestTotalOrder(t *testing.T) {
	tokens := riskorder.Tokens()
	want := []string{"read_only", "ephemeral_workload", "mutate_owned", "mutate_preexisting", "destructive"}
	if len(tokens) != len(want) {
		t.Fatalf("tokens = %#v", tokens)
	}
	for i := range want {
		if tokens[i] != want[i] {
			t.Fatalf("token %d = %q, want %q", i, tokens[i], want[i])
		}
	}
	for i, left := range want {
		for j, right := range want {
			got, err := riskorder.Compare(left, right)
			if err != nil {
				t.Fatalf("compare %q/%q: %v", left, right, err)
			}
			wantCmp := 0
			if i < j {
				wantCmp = -1
			} else if i > j {
				wantCmp = 1
			}
			if got != wantCmp {
				t.Errorf("compare %q/%q = %d, want %d", left, right, got, wantCmp)
			}
		}
	}
}

func TestUnknownToken(t *testing.T) {
	if _, err := riskorder.Compare("read_only", "privileged"); err == nil {
		t.Fatal("unknown right token accepted")
	}
	if _, err := riskorder.Compare("privileged", "read_only"); err == nil {
		t.Fatal("unknown left token accepted")
	}
	if riskorder.AtMost("mutate_owned", "read_only") {
		t.Fatal("mutate_owned incorrectly within read_only ceiling")
	}
	if !riskorder.AtMost("mutate_owned", "mutate_preexisting") {
		t.Fatal("mutate_owned not within mutate_preexisting ceiling")
	}
	if riskorder.AtMost("mutate_owned", "unknown") {
		t.Fatal("unknown ceiling accepted")
	}
}
