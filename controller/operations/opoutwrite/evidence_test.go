package opoutwrite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/operations"
)

func evidenceScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func evidenceEntry(t *testing.T) operations.Entry {
	t.Helper()
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := document.LookupOperation("assess_namespace")
	if !ok {
		t.Fatal("assess_namespace absent")
	}
	return entry
}

const evidenceDigest = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

func validOutputDocument(t *testing.T, entry operations.Entry) []byte {
	t.Helper()
	output, err := operations.BuildOutput(entry, evidenceDigest, []operations.FactInput{
		{Key: "inventory_error_count", State: "observed", Source: "derived", Value: int64(0), EvidenceRefs: []string{"fact:derived/" + evidenceDigest}},
		{Key: "workload_count", State: "observed", Source: "kubernetes_api", Value: int64(1), EvidenceRefs: []string{"k8s:list/apps/v1/deployments/ns/unguard"}},
		{Key: "service_count", State: "observed", Source: "kubernetes_api", Value: int64(0), EvidenceRefs: []string{"k8s:list/core/v1/services/ns/unguard"}},
		{Key: "network_policy_count", State: "observed", Source: "kubernetes_api", Value: int64(0), EvidenceRefs: []string{"k8s:list/networking.k8s.io/v1/networkpolicies/ns/unguard"}},
	})
	if err != nil {
		t.Fatalf("build output: %v", err)
	}
	return output.Canonical
}

func exactObject(t *testing.T, output []byte) (*validationv1alpha1.OperationOutput, ExpectedStep) {
	t.Helper()
	sum := sha256.Sum256(output)
	digest := hex.EncodeToString(sum[:])
	controller := true
	falseValue := false
	object := &validationv1alpha1.OperationOutput{
		ObjectMeta: metav1.ObjectMeta{
			Name:      Name("33333333-3333-4333-8333-333333333333"),
			Namespace: "kimera-system",
			UID:       types.UID("55555555-5555-4555-8555-555555555555"),
			OwnerReferences: []metav1.OwnerReference{
				{
					APIVersion:         "validation.kimera.dev/v1alpha1",
					Kind:               "ValidationRun",
					Name:               "run-alpha",
					UID:                types.UID("22222222-2222-4222-8222-222222222222"),
					Controller:         &controller,
					BlockOwnerDeletion: &falseValue,
				},
			},
		},
		Spec: validationv1alpha1.OperationOutputSpec{
			RunUID:       "22222222-2222-4222-8222-222222222222",
			OperationID:  "33333333-3333-4333-8333-333333333333",
			OutputDigest: digest,
			Output:       string(output),
		},
	}
	step := ExpectedStep{
		Entry:            evidenceEntry(t),
		RunName:          "run-alpha",
		RunUID:           "22222222-2222-4222-8222-222222222222",
		OperationID:      "33333333-3333-4333-8333-333333333333",
		InvocationDigest: evidenceDigest,
		HandleDigest:     digest,
	}
	return object, step
}

func evaluatorWith(t *testing.T, objects ...client.Object) *EvidenceEvaluator {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(evidenceScheme(t)).WithObjects(objects...).Build()
	return NewEvidenceEvaluator(c, "kimera-system")
}

func TestEvidenceExactObjectEvaluatesComplete(t *testing.T) {
	object, step := exactObject(t, validOutputDocument(t, evidenceEntry(t)))
	evaluator := evaluatorWith(t, object)
	if verdict := evaluator.EvaluateStep(context.Background(), step); verdict != StepExact {
		t.Fatalf("verdict %v, want StepExact", verdict)
	}
}

func TestEvidenceAbsentObject(t *testing.T) {
	_, step := exactObject(t, validOutputDocument(t, evidenceEntry(t)))
	evaluator := evaluatorWith(t)
	if verdict := evaluator.EvaluateStep(context.Background(), step); verdict != StepAbsent {
		t.Fatalf("verdict %v, want StepAbsent", verdict)
	}
}

func TestEvidenceMismatchMatrix(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(object *validationv1alpha1.OperationOutput)
	}{
		{"wrong run uid", func(o *validationv1alpha1.OperationOutput) { o.Spec.RunUID = "99999999-9999-4999-8999-999999999999" }},
		{"wrong operation uuid", func(o *validationv1alpha1.OperationOutput) {
			o.Spec.OperationID = "99999999-9999-4999-8999-999999999999"
		}},
		{"digest mismatch", func(o *validationv1alpha1.OperationOutput) {
			o.Spec.OutputDigest = "0000000000000000000000000000000000000000000000000000000000000000"
		}},
		{"output digest inconsistent with content", func(o *validationv1alpha1.OperationOutput) {
			o.Spec.Output = o.Spec.Output + " "
		}},
		{"owner reference missing", func(o *validationv1alpha1.OperationOutput) { o.OwnerReferences = nil }},
		{"owner reference wrong run", func(o *validationv1alpha1.OperationOutput) {
			o.OwnerReferences[0].Name = "other-run"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			object, step := exactObject(t, validOutputDocument(t, evidenceEntry(t)))
			tc.mutate(object)
			// Keep the declared digest consistent where the mutation does not target it,
			// so each row isolates exactly one mismatch dimension.
			evaluator := evaluatorWith(t, object)
			if verdict := evaluator.EvaluateStep(context.Background(), step); verdict != StepMismatch {
				t.Fatalf("verdict %v, want StepMismatch", verdict)
			}
		})
	}
}

func TestEvidenceEmbeddedInvocationDigestMismatch(t *testing.T) {
	entry := evidenceEntry(t)
	object, step := exactObject(t, validOutputDocument(t, entry))
	// Recompute the object digest for a valid document embedded under a different invocation
	// digest: schema-valid but bound to another invocation.
	otherDigest := "0000000000000000000000000000000000000000000000000000000000000000"
	other, err := operations.BuildOutput(entry, otherDigest, []operations.FactInput{
		{Key: "inventory_error_count", State: "observed", Source: "derived", Value: int64(0), EvidenceRefs: []string{"fact:derived/" + otherDigest}},
		{Key: "workload_count", State: "observed", Source: "kubernetes_api", Value: int64(1), EvidenceRefs: []string{"k8s:list/apps/v1/deployments/ns/unguard"}},
		{Key: "service_count", State: "observed", Source: "kubernetes_api", Value: int64(0), EvidenceRefs: []string{"k8s:list/core/v1/services/ns/unguard"}},
		{Key: "network_policy_count", State: "observed", Source: "kubernetes_api", Value: int64(0), EvidenceRefs: []string{"k8s:list/networking.k8s.io/v1/networkpolicies/ns/unguard"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(other.Canonical)
	object.Spec.Output = string(other.Canonical)
	object.Spec.OutputDigest = hex.EncodeToString(sum[:])
	step.HandleDigest = object.Spec.OutputDigest
	evaluator := evaluatorWith(t, object)
	if verdict := evaluator.EvaluateStep(context.Background(), step); verdict != StepMismatch {
		t.Fatalf("verdict %v, want StepMismatch for foreign invocation binding", verdict)
	}
}

func TestEvidenceSchemaInvalidStoredOutput(t *testing.T) {
	object, step := exactObject(t, validOutputDocument(t, evidenceEntry(t)))
	// Valid JSON of the wrong shape is never evidence.
	invalid := []byte(`{"version":"operation-output/v1","facts":"not-a-fact-set"}`)
	sum := sha256.Sum256(invalid)
	object.Spec.Output = string(invalid)
	object.Spec.OutputDigest = hex.EncodeToString(sum[:])
	step.HandleDigest = object.Spec.OutputDigest
	evaluator := evaluatorWith(t, object)
	if verdict := evaluator.EvaluateStep(context.Background(), step); verdict != StepMismatch {
		t.Fatalf("verdict %v, want StepMismatch for schema-invalid stored output", verdict)
	}
}

func TestEvidenceHandleDigestMismatch(t *testing.T) {
	object, step := exactObject(t, validOutputDocument(t, evidenceEntry(t)))
	step.HandleDigest = "1111111111111111111111111111111111111111111111111111111111111111"
	evaluator := evaluatorWith(t, object)
	if verdict := evaluator.EvaluateStep(context.Background(), step); verdict != StepMismatch {
		t.Fatalf("verdict %v, want StepMismatch — the immutable receipt handle governs", verdict)
	}
}

type failingReader struct {
	client.Client
	err error
}

func (r failingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return r.err
}

func TestEvidenceReadFailure(t *testing.T) {
	_, step := exactObject(t, validOutputDocument(t, evidenceEntry(t)))
	base := fake.NewClientBuilder().WithScheme(evidenceScheme(t)).Build()
	evaluator := NewEvidenceEvaluator(failingReader{Client: base, err: errors.New("transport reset")}, "kimera-system")
	if verdict := evaluator.EvaluateStep(context.Background(), step); verdict != StepReadFailure {
		t.Fatalf("verdict %v, want StepReadFailure — direct-read failure is never absence", verdict)
	}
}
