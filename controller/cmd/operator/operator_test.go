package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/approval"
	"github.com/dynatrace-oss/kimera/controller/approval/approvaltest"
)

type absentNonceLookup struct{}

func (absentNonceLookup) LookupNonce(context.Context, string) (approval.NonceState, error) {
	return approval.NonceAbsent, nil
}

func TestSchemeContainsLifecycleTypes(t *testing.T) {
	scheme, err := buildScheme()
	if err != nil {
		t.Fatalf("build scheme: %v", err)
	}
	for _, obj := range []runtime.Object{
		&validationv1alpha1.ValidationRun{},
		&validationv1alpha1.ValidationRecipe{},
		&validationv1alpha1.ValidationApproval{},
		&validationv1alpha1.ApprovalNonce{},
	} {
		gvks, _, err := scheme.ObjectKinds(obj)
		if err != nil || len(gvks) == 0 {
			t.Fatalf("scheme does not recognize %T: %v", obj, err)
		}
	}
}

func TestManagerOptionsRestrictCacheToOperatorNamespace(t *testing.T) {
	scheme, err := buildScheme()
	if err != nil {
		t.Fatal(err)
	}
	options := managerOptions(scheme, "kimera-system")
	if len(options.Cache.DefaultNamespaces) != 1 {
		t.Fatalf("cached namespaces %v, want exactly one", options.Cache.DefaultNamespaces)
	}
	if _, ok := options.Cache.DefaultNamespaces["kimera-system"]; !ok {
		t.Fatalf("cached namespaces %v, want the operator namespace kimera-system", options.Cache.DefaultNamespaces)
	}
	if !options.Cache.ReaderFailOnMissingInformer {
		t.Fatal("ReaderFailOnMissingInformer is false: an unplanned object type can silently create an unscoped informer")
	}
}

func TestInvalidTrustBundleFailsStartupClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(path, []byte(`{"version":"wrong","audience":"kimera","keys":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := verifierFromFile(path, absentNonceLookup{}, func() time.Time {
		return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	})
	if err == nil {
		t.Fatal("invalid trust bundle accepted")
	}
	if !errors.Is(err, approval.ErrInvalidBundle) {
		t.Fatalf("got %v, want ErrInvalidBundle", err)
	}
}

func TestValidTrustBundleConstructsVerifier(t *testing.T) {
	key := approvaltest.GenerateKey(t)
	bundle := approvaltest.BuildBundle(t, "kimera-operator", []approvaltest.BundleKey{{Key: key, Issuer: "issuer"}}, nil)
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	verifier, err := verifierFromFile(path, absentNonceLookup{}, time.Now)
	if err != nil {
		t.Fatalf("valid trust bundle rejected: %v", err)
	}
	if verifier == nil {
		t.Fatal("nil verifier")
	}
}
