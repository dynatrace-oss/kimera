package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/internal/auditcompare"
	"github.com/dynatrace-oss/kimera/controller/kindharness/harnesskit"
)

// createRecorder captures the object an activation canary creates. Any other client call panics.
type createRecorder struct {
	client.Client
	created []client.Object
}

func (r *createRecorder) Create(_ context.Context, obj client.Object, _ ...client.CreateOption) error {
	r.created = append(r.created, obj)
	return nil
}

func TestOperationRegistryCanaryType(t *testing.T) {
	recorder := &createRecorder{}
	for _, attempt := range (&installRun{}).activations() {
		if attempt.pair != "kimera-operation-registry" {
			continue
		}
		if err := attempt.attempt(context.Background(), recorder); err != nil {
			t.Fatal(err)
		}
	}
	if len(recorder.created) != 1 {
		t.Fatalf("operation-registry canary created %d objects, want 1", len(recorder.created))
	}
	recipe, ok := recorder.created[0].(*validationv1alpha1.ValidationRecipe)
	if !ok {
		t.Fatalf("operation-registry canary created %T, want ValidationRecipe", recorder.created[0])
	}
	if len(recipe.Spec.Operations) != 1 {
		t.Fatalf("canary has %d operations, want 1", len(recipe.Spec.Operations))
	}
	if got, want := recipe.Spec.Operations[0].Type, "kimera_canary_unregistered"; got != want {
		t.Fatalf("canary operation type = %q, want %q", got, want)
	}
}

// invalidDenial builds the apiserver 422 Invalid status with one cause message.
func invalidDenial(cause string) error {
	return &apierrors.StatusError{ErrStatus: metav1.Status{
		Status: metav1.StatusFailure, Code: 422, Reason: metav1.StatusReasonInvalid,
		Details: &metav1.StatusDetails{Causes: []metav1.StatusCause{{Message: cause}}},
	}}
}

func TestAdmissionActivationPlanControl(t *testing.T) {
	const admissionDir = "../../config/admission"
	inventory, err := auditcompare.ParseAdmissionInventory(admissionDir)
	if err != nil {
		t.Fatal(err)
	}
	// Six pairs: five pair canaries plus the run-deletion canary proven separately.
	covered := map[string]int{"kimera-run-deletion": 1}
	for _, attempt := range (&installRun{}).activations() {
		covered[attempt.pair]++
	}
	if len(inventory.Entries) != 6 {
		t.Fatalf("inventory has %d pairs, want 6", len(inventory.Entries))
	}
	for _, entry := range inventory.Entries {
		pair := strings.TrimSuffix(entry.PolicyName, ".validation.kimera.dev")
		if covered[pair] != 1 {
			t.Errorf("pair %s has %d activation canaries, want 1", pair, covered[pair])
		}
	}

	// The first four exemption checks in execution order. The Job check is not covered yet.
	probe := map[string]string{"kimera.dev/admission-probe": "true"}
	runLabeled := map[string]string{"kimera.dev/admission-probe": "true", "kimera.dev/run-id": "00000000-0000-4000-8000-000000000001"}
	want := []harnesskit.ExemptionCheck{
		{Name: "admission-exemption-labeled", Pair: "kimera-runner-admission", Identity: controllerUser, Labels: probe, DryRun: true, Outcome: harnesskit.ExemptionAllowed},
		{Name: "admission-exemption-unlabeled", Pair: "kimera-runner-admission", Identity: controllerUser, Labels: map[string]string{}, DryRun: true, Outcome: harnesskit.ExemptionDenied, Window: true},
		{Name: "admission-exemption-false-label", Pair: "kimera-runner-admission", Identity: controllerUser, Labels: map[string]string{"kimera.dev/admission-probe": "false"}, DryRun: true, Outcome: harnesskit.ExemptionDenied, Window: true},
		{Name: "admission-exemption-run-labeled", Pair: "kimera-runner-admission", Identity: "cluster-admin", Labels: runLabeled, DryRun: true, Outcome: harnesskit.ExemptionDenied},
	}
	if got := harnesskit.ExemptionChecks(); !reflect.DeepEqual(got, want) {
		t.Fatalf("exemption plan = %+v, want %+v", got, want)
	}

	// A 422 Invalid with the exact pair prefix is proof; a 403 is construction failure.
	prefix := inventory.Entries[0].CausePrefix()
	if proven, _ := denial(invalidDenial(prefix+"message"), prefix); !proven {
		t.Error("422 Invalid with the pair prefix not counted as proof")
	}
	if proven, _ := denial(invalidDenial("other denial"), prefix); proven {
		t.Error("422 Invalid without the pair prefix counted as proof")
	}
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", os.ErrPermission)
	if proven, _ := denial(forbidden, prefix); proven || !apierrors.IsForbidden(forbidden) {
		t.Error("403 not classified as construction failure")
	}

	// A duplicate Deny binding for one policy fails the inventory parse.
	dir := t.TempDir()
	entries, err := os.ReadDir(admissionDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(admissionDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, entry.Name()), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	duplicate := "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n  name: duplicate-runner-binding\nspec:\n  policyName: kimera-runner-admission.validation.kimera.dev\n  validationActions:\n  - Deny\n"
	if err := os.WriteFile(filepath.Join(dir, "zz-duplicate-binding.yaml"), []byte(duplicate), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auditcompare.ParseAdmissionInventory(dir); err == nil {
		t.Error("duplicate Deny binding accepted")
	}
}
