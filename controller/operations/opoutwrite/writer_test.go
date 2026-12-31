package opoutwrite_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	validationv1alpha1 "github.com/dynatrace-oss/kimera/controller/api/validation/v1alpha1"
	"github.com/dynatrace-oss/kimera/controller/operations"
	operationassert "github.com/dynatrace-oss/kimera/controller/operations/assert"
	"github.com/dynatrace-oss/kimera/controller/operations/opoutwrite"
)

const (
	writerRunUID      = "aaaaaaaa-1111-4111-8111-111111111111"
	writerOperationID = "bbbbbbbb-2222-4222-8222-222222222222"
	writerNamespace   = "kimera-system"
	writerRunName     = "run-one"
	invocationDigest  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

type verbs struct {
	mu    sync.Mutex
	calls []string
}

func (v *verbs) record(verb string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls = append(v.calls, verb)
}

func (v *verbs) forbidden() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for _, call := range v.calls {
		if call != "create" && call != "get" {
			out = append(out, call)
		}
	}
	return out
}

func auditInterceptor(v *verbs) interceptor.Funcs {
	return interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			v.record("create")
			return c.Create(ctx, obj, opts...)
		},
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			v.record("get")
			return c.Get(ctx, key, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			v.record("update")
			return c.Update(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			v.record("delete")
			return c.Delete(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			v.record("patch")
			return c.Patch(ctx, obj, patch, opts...)
		},
	}
}

func testEntry(t *testing.T) operations.Entry {
	t.Helper()
	document, err := operations.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	return document.Entries[1]
}

func writerFacts() []operations.FactInput {
	return []operations.FactInput{
		{Key: "inventory_error_count", State: operationassert.FactObserved, Value: int64(0), Source: "derived", EvidenceRefs: []string{"fact:derived/" + invocationDigest}},
		{Key: "network_policy_count", State: operationassert.FactObserved, Value: int64(1), Source: "kubernetes_api", EvidenceRefs: []string{"k8s:list/networking.k8s.io/v1/networkpolicies/ns/unguard"}},
		{Key: "service_count", State: operationassert.FactObserved, Value: int64(2), Source: "kubernetes_api", EvidenceRefs: []string{"k8s:list/core/v1/services/ns/unguard"}},
		{Key: "workload_count", State: operationassert.FactObserved, Value: int64(3), Source: "kubernetes_api", EvidenceRefs: []string{"k8s:list/apps/v1/deployments/ns/unguard"}},
	}
}

func buildOutput(t *testing.T, digest string) *operations.BuiltOutput {
	t.Helper()
	built, err := operations.BuildOutput(testEntry(t), digest, writerFacts())
	if err != nil {
		t.Fatal(err)
	}
	return built
}

func writerInput(t *testing.T, digest string) opoutwrite.WriteInput {
	t.Helper()
	return opoutwrite.WriteInput{
		RunName:          writerRunName,
		RunUID:           writerRunUID,
		OperationID:      writerOperationID,
		Entry:            testEntry(t),
		InvocationDigest: digest,
		Output:           buildOutput(t, digest).Canonical,
	}
}

func newFixture(t *testing.T, objects ...client.Object) (*opoutwrite.Writer, client.Client, *verbs) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	v := &verbs{}
	builder := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(auditInterceptor(v))
	if len(objects) > 0 {
		builder = builder.WithObjects(objects...)
	}
	c := builder.Build()
	return opoutwrite.NewWriter(c, writerNamespace), c, v
}

func existingOutputObject(t *testing.T, built *operations.BuiltOutput, runName, runUID, operationID string) *validationv1alpha1.OperationOutput {
	t.Helper()
	controller := true
	return &validationv1alpha1.OperationOutput{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "opout-" + operationID,
			Namespace: writerNamespace,
			UID:       "cccccccc-3333-4333-8333-333333333333",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         "validation.kimera.dev/v1alpha1",
				Kind:               "ValidationRun",
				Name:               runName,
				UID:                types.UID(runUID),
				Controller:         &controller,
				BlockOwnerDeletion: new(bool),
			}},
		},
		Spec: validationv1alpha1.OperationOutputSpec{
			RunUID:       runUID,
			OperationID:  operationID,
			OutputDigest: built.Digest,
			Output:       string(built.Canonical),
		},
	}
}

func TestWriteCreatesDeterministicObject(t *testing.T) {
	writer, c, v := newFixture(t)
	input := writerInput(t, invocationDigest)
	result, err := writer.WriteOrClassify(context.Background(), input)
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if result.Outcome != opoutwrite.OutcomeWritten {
		t.Fatalf("outcome = %v", result.Outcome)
	}
	sum := sha256.Sum256(input.Output)
	wantDigest := hex.EncodeToString(sum[:])
	if result.Digest != wantDigest || result.Handle != "opout-sha256:"+wantDigest {
		t.Fatalf("result digest/handle = %q/%q", result.Digest, result.Handle)
	}
	stored := &validationv1alpha1.OperationOutput{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: writerNamespace, Name: "opout-" + writerOperationID}, stored); err != nil {
		t.Fatalf("stored object: %v", err)
	}
	if stored.Spec.RunUID != writerRunUID || stored.Spec.OperationID != writerOperationID {
		t.Fatalf("stored identity = %q/%q", stored.Spec.RunUID, stored.Spec.OperationID)
	}
	if stored.Spec.Output != string(input.Output) || stored.Spec.OutputDigest != wantDigest {
		t.Fatal("stored output bytes or digest diverge")
	}
	if len(stored.OwnerReferences) != 1 {
		t.Fatalf("owner references = %#v", stored.OwnerReferences)
	}
	owner := stored.OwnerReferences[0]
	if owner.APIVersion != "validation.kimera.dev/v1alpha1" || owner.Kind != "ValidationRun" || owner.Name != writerRunName ||
		string(owner.UID) != writerRunUID || owner.Controller == nil || !*owner.Controller ||
		owner.BlockOwnerDeletion == nil || *owner.BlockOwnerDeletion {
		t.Fatalf("ownerReference shape = %#v", owner)
	}
	if forbidden := v.forbidden(); len(forbidden) != 0 {
		t.Fatalf("writer performed forbidden verbs: %v", forbidden)
	}
}

func TestWriteConflictAdoptsExactObject(t *testing.T) {
	built := buildOutput(t, invocationDigest)
	existing := existingOutputObject(t, built, writerRunName, writerRunUID, writerOperationID)
	writer, _, v := newFixture(t, existing)
	result, err := writer.WriteOrClassify(context.Background(), writerInput(t, invocationDigest))
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	if result.Outcome != opoutwrite.OutcomeAdopted {
		t.Fatalf("outcome = %v", result.Outcome)
	}
	if result.Digest != built.Digest {
		t.Fatalf("adopted digest = %q", result.Digest)
	}
	if forbidden := v.forbidden(); len(forbidden) != 0 {
		t.Fatalf("writer performed forbidden verbs: %v", forbidden)
	}
}

func TestWriteConflictForeignMismatchMatrix(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*validationv1alpha1.OperationOutput)
	}{
		{"run-uid", func(o *validationv1alpha1.OperationOutput) { o.Spec.RunUID = "dddddddd-4444-4444-8444-444444444444" }},
		{"operation-id", func(o *validationv1alpha1.OperationOutput) {
			o.Spec.OperationID = "eeeeeeee-5555-4555-8555-555555555555"
		}},
		{"output-digest", func(o *validationv1alpha1.OperationOutput) { o.Spec.OutputDigest = strings.Repeat("f", 64) }},
		{"owner-name", func(o *validationv1alpha1.OperationOutput) { o.OwnerReferences[0].Name = "other-run" }},
		{"owner-absent", func(o *validationv1alpha1.OperationOutput) { o.OwnerReferences = nil }},
		{"owner-controller-false", func(o *validationv1alpha1.OperationOutput) { flag := false; o.OwnerReferences[0].Controller = &flag }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			built := buildOutput(t, invocationDigest)
			existing := existingOutputObject(t, built, writerRunName, writerRunUID, writerOperationID)
			tc.mutate(existing)
			writer, c, v := newFixture(t, existing)
			_, err := writer.WriteOrClassify(context.Background(), writerInput(t, invocationDigest))
			var foreign *opoutwrite.ForeignError
			if !errors.As(err, &foreign) {
				t.Fatalf("error = %v, want ForeignError", err)
			}
			if foreign.Kind != "OperationOutput" || foreign.Namespace != writerNamespace || foreign.Name != existing.Name || foreign.UID != string(existing.UID) {
				t.Fatalf("foreign identity = %#v", foreign)
			}
			stored := &validationv1alpha1.OperationOutput{}
			if getErr := c.Get(context.Background(), client.ObjectKey{Namespace: writerNamespace, Name: existing.Name}, stored); getErr != nil {
				t.Fatal(getErr)
			}
			if stored.Spec.OutputDigest != existing.Spec.OutputDigest {
				t.Fatal("foreign object was corrected")
			}
			if forbidden := v.forbidden(); len(forbidden) != 0 {
				t.Fatalf("writer performed forbidden verbs: %v", forbidden)
			}
		})
	}
}

func TestWriteConflictForeignInvocationDigestMismatch(t *testing.T) {
	otherDigest := strings.Repeat("9", 64)
	foreignBuilt := buildOutput(t, otherDigest)
	existing := existingOutputObject(t, foreignBuilt, writerRunName, writerRunUID, writerOperationID)
	writer, _, _ := newFixture(t, existing)
	_, err := writer.WriteOrClassify(context.Background(), writerInput(t, invocationDigest))
	var foreign *opoutwrite.ForeignError
	if !errors.As(err, &foreign) {
		t.Fatalf("error = %v, want ForeignError", err)
	}
}

func TestWriteRejectsInvalidOutputBeforeCreate(t *testing.T) {
	writer, _, v := newFixture(t)
	input := writerInput(t, invocationDigest)
	input.Output = []byte(`{"version":"operation-output/v1"`)
	if _, err := writer.WriteOrClassify(context.Background(), input); err == nil {
		t.Fatal("malformed output accepted")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, call := range v.calls {
		if call == "create" {
			t.Fatal("create attempted for an invalid output document")
		}
	}
}

func TestWriteRejectsMalformedIdentity(t *testing.T) {
	writer, _, _ := newFixture(t)
	input := writerInput(t, invocationDigest)
	input.OperationID = strings.ToUpper(writerOperationID[:8]) + writerOperationID[8:]
	if _, err := writer.WriteOrClassify(context.Background(), input); err == nil {
		t.Fatal("uppercase operation UUID accepted")
	}
	input = writerInput(t, invocationDigest)
	input.RunUID = "not-a-uuid"
	if _, err := writer.WriteOrClassify(context.Background(), input); err == nil {
		t.Fatal("malformed run UID accepted")
	}
}

func TestCannotClassifyOnReadFailure(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	built := buildOutput(t, invocationDigest)
	existing := existingOutputObject(t, built, writerRunName, writerRunUID, writerOperationID)
	injected := errors.New("injected apiserver failure")
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			return injected
		},
	}).Build()
	writer := opoutwrite.NewWriter(c, writerNamespace)
	_, err := writer.WriteOrClassify(context.Background(), writerInput(t, invocationDigest))
	if err == nil {
		t.Fatal("read failure silently classified")
	}
	var foreign *opoutwrite.ForeignError
	if errors.As(err, &foreign) {
		t.Fatal("read failure misclassified as foreign evidence")
	}
	if !errors.Is(err, injected) {
		t.Fatalf("error = %v, want injected failure wrapped", err)
	}
}

func TestCreateFailureIsPropagatedUnclassified(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := validationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	injected := apierrors.NewForbidden(schema.GroupResource{Group: "validation.kimera.dev", Resource: "operationoutputs"}, "opout-x", fmt.Errorf("denied"))
	c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return injected
		},
	}).Build()
	writer := opoutwrite.NewWriter(c, writerNamespace)
	_, err := writer.WriteOrClassify(context.Background(), writerInput(t, invocationDigest))
	if !errors.Is(err, injected) {
		t.Fatalf("error = %v, want injected create failure", err)
	}
}
